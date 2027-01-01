"""`knight verify`: three replay calls of one send per distinct request of the replayable candidates, and a verdict
entry for every finding the request covers that cites all three.

The scan runs through the run loop on the Juice Shop baseline report, and each replay call through the same loop on a
fake Docker that prints one replay tool line per send the call's argv asks for, for the request its argv names. Nothing
reaches Docker, the network or a model.
"""

import base64
import copy
import dataclasses
import errno
import functools
import hashlib
import importlib.util
import inspect
import itertools
import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
import types
import typing
from collections import Counter
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

from knight import approval, audit, cli, container, credential, daemons, decision, dispatch, failure, findings, gate, modelpipe, modelshim, parse, paths, records, run, scope, verifier
from knight.verify import ai, web
from test_run import ZAP_JUICE_SHOP, ZAP_SCAN, docker, home, verified  # noqa: F401 - fixtures
from test_run import audience_profile, token_profile, token_world  # noqa: F401 - fixtures

ENGAGEMENT = "lab-001"
VERDICT_KINDS = tuple(findings.VERDICTS)
HAS_FAILURE = importlib.util.find_spec("knight.failure") is not None
# The replay image's name in a test, as images.ensure answers it below.
IMAGE = "knight-replay:test"
# The distinct replayable requests of the Juice Shop report, by the lowest finding id each covers: 10038 at five paths
# and 10098 at five, over eight paths. The five 10109 findings have no row in the table and are not replayed.
REQUESTS = ["/", "/assets/public/favicon_js.ico", "/styles.css", "/robots.txt", "/ftp/coupons_2013.md.bak", "/sitemap.xml", "/ftp/eastere.gg", "/ftp"]
# Replies that meet the criteria of both rows the report raises: no Content-Security-Policy, and any origin allowed.
OPEN = [["Server", "lab"], ["Access-Control-Allow-Origin", "*"]]
# Replies that miss both: a Content-Security-Policy header, and one named origin allowed.
CLOSED = [["Content-Security-Policy", "default-src 'self'"], ["Access-Control-Allow-Origin", "https://app.example.com"]]


def few_findings():
    """The recorded baseline cut to the two requests that each show all three of its alerts: six findings, four of them medium, so
    knight verify sends six fresh calls where the whole report takes 24. More than one request and more than one finding of a
    kind stay, so a test still tells one of them from all."""
    doc = json.loads(ZAP_JUICE_SHOP.read_bytes())
    (site,) = doc["site"]
    for alert in site["alerts"]:
        alert["instances"] = [i for i in alert["instances"] if i["uri"].endswith((":3000/", ":3000/sitemap.xml"))]
        alert["count"] = str(len(alert["instances"]))
    return json.dumps(doc).encode()


def scanned(verified, docker, monkeypatch, few=False):
    """Juice Shop's baseline, run through the loop; the candidates the chain then vouches for. With `few` it is few_findings', for
    a test whose claim does not rest on the number of requests."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = few_findings() if few else ZAP_JUICE_SHOP.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    found = findings.collect(ENGAGEMENT)
    assert len(found) == (6 if few else 15) and {f["status"] for f in found} == {"candidate"}
    return found


def answer(docker, monkeypatch, headers, returncode=0, before=None, log=None, status=200):
    """Answer every replay run with one reply per send its argv asks for, carrying `headers`, for the request its argv
    names; the requests sent, one per run. `headers` and `returncode` may be functions of the run's ordinal, so one
    call of a request's three can answer differently, and `log` gets (method, path, host, sends, ordinal) per run. Every
    reply has the status `status`."""
    sent = []

    def fake(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker" or IMAGE not in cmd:
            return docker(cmd, **kwargs)
        docker.calls.append(cmd)
        tail = cmd[cmd.index(IMAGE) + 1:]
        method, path, host, sends, ordinal = (tail[tail.index(flag) + 1] for flag in ("--method", "--path", "--host-header", "--sends", "--ordinal"))
        sent.append((method, path, host))
        if log is not None:
            log.append((method, path, host, sends, ordinal))
        if before is not None:
            before()
        _, sha256 = findings.request_bytes(method, path, host)
        said = headers(int(ordinal)) if callable(headers) else headers
        out = b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": status, "headers": said, "body_b64": "", "body_truncated": False,
                                   "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n" for n in range(1, int(sends) + 1))
        docker.last_replay_output = out  # the fake egress proxy frames the same reply the tool read
        code = returncode(int(ordinal)) if callable(returncode) else returncode
        # The State the docker fixture's inspect then reads for this container names the same exit.
        docker.exits[cmd[cmd.index("--name") + 1]] = code
        return subprocess.CompletedProcess(cmd, code, out, b"")

    monkeypatch.setattr(run.subprocess, "run", fake)
    return sent


def replay_calls(run_id="v1"):
    """The replay call entries of a run, in chain order."""
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "replay" and e["data"]["run_id"] == run_id]


def of_request(calls, f):
    """The chain entries of the replay calls that resent finding `f`'s request, in chain order."""
    loc = f["location"]
    _, sha256 = findings.request_bytes(loc["method"], loc["path"], findings.host_header(loc["host"], loc["scheme"], loc["port"]))
    return [e["seq"] for e in calls if e["data"]["replay_of"]["request_sha256"] == sha256]


def verify(verified, *extra):
    return cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", *extra])


def verdicts():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in VERDICT_KINDS]


def by_path(found, plugin):
    return {f["location"]["path"]: f for f in found if f["standards"]["zap_plugin_id"] == plugin}


def in_chain_order(results, by_record):
    """The chain entries of a group's three replay calls, in chain order."""
    return sorted((by_record[r.record.name] for r in results), key=lambda e: e["seq"])


@needs_opa
def test_knight_verify_replays_each_distinct_request_in_three_one_send_calls(verified, home, docker, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    assert verify(verified, "--workers", "1") == 0
    # Three calls per distinct request, each to the approved target: every request's first call, in the order of the
    # lowest finding id each covers, then the second and third of each in that order.
    target = "juice-shop.lab.test:3000"
    assert sent == [("GET", path, target) for path in REQUESTS] + [("GET", path, target) for path in REQUESTS for _ in (2, 3)]
    calls = replay_calls()
    assert [e["data"]["status"] for e in calls] == ["done"] * 3 * len(REQUESTS)
    at = {}
    for path in REQUESTS:
        covered = [f for f in found if f["location"]["path"] == path and f["standards"]["zap_plugin_id"] in (10038, 10098)]
        mine = of_request(calls, covered[0])
        assert len(mine) == 3
        assert {e["data"]["replay_of"]["finding"] for e in calls if e["seq"] in mine} == {min(f["id"] for f in covered)}
        at.update({f["id"]: mine for f in covered})
    # A verdict for each of the ten findings the calls cover, each judged on the three calls at its own request.
    got = verdicts()
    assert len(got) == 10 and {e["kind"] for e in got} == {"finding_replayed"}
    assert {e["data"]["finding"]: e["data"]["replay_entries"] for e in got} == at
    assert all(e["data"]["replay_entry"] == e["data"]["replay_entries"][-1] for e in got)
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert sorted(fid for fid, f in after.items() if f["status"] == "verified") == sorted(at)
    assert {f["standards"]["zap_plugin_id"] for f in after.values() if f["status"] == "candidate"} == {10109}
    assert all(findings.problems(f) == [] for f in after.values())
    out = capsys.readouterr().out
    assert "10 reproduced, 0 not reproduced, 0 inconclusive" in out
    # Each of the two dispatches issues its own run credential.
    assert issued() == 2
    # A second run finds no candidate left to replay, and makes no call.
    sent.clear()
    assert verify(verified) == 0
    assert sent == []


@needs_opa
def test_a_replay_that_misses_the_criteria_drops_its_findings_with_the_reason(verified, home, docker, monkeypatch):
    # Exit criterion, unit half: a finding the target no longer shows is dropped as not_reproduced, with its reason and replay evidence.
    found = scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED)
    assert verify(verified) == 0
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    csp = by_path(found, 10038)
    assert len(csp) == 5
    for f in csp.values():
        got = after[f["id"]]
        assert got["status"] == "dropped" and findings.problems(got) == []
        ver, rep = got["verification"], got["reproduce"]
        assert ver["result"] == "not_reproduced" and ver["by"] == {"kind": "verifier", "name": "knight verify"}
        assert "a content-security-policy header" in ver["reason"]
        assert ver["evidence_sha256"] == rep["evidence_sha256"]
        call = [e for e in audit.entries(ENGAGEMENT) if e["seq"] == rep["chain_seq"]][0]
        assert call["kind"] == "call" and call["data"]["status"] == "done" and call["data"]["evidence_sha256"] == rep["evidence_sha256"]
    assert all(e["kind"] == "finding_dropped" for e in verdicts())
    # Only the verdict that verifies holds its finding's severity (the campaign loop's goal check reads it there).
    assert verdicts() and all("severity" not in e["data"] for e in verdicts())


@needs_opa
@pytest.mark.parametrize("status", [403, 429, 503, 302, 406])
def test_a_target_that_blocks_every_replay_drops_no_finding(verified, home, docker, monkeypatch, status):
    # End to end. Before the fix knight verify dropped every one of these findings: three blocked
    # replies arrived, and none held what its row looks for.
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED, status=status)
    assert verify(verified) == 1
    got = verdicts()
    assert len(got) == 10 and {e["kind"] for e in got} == {"finding_replay_inconclusive"}
    assert all(e["data"]["reason"].startswith(f"send 1 got status {status}, and only a 2xx, a 404 or a 410 can say") for e in got)
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"candidate"}


def dropped_on_blocks(verified, docker, monkeypatch):
    """A chain as knight verify left it before the rule: the four medium findings of few_findings dropped on three 403s each. Their ids."""
    scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, CLOSED, status=403)
    with monkeypatch.context() as before:
        before.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict, raising=False)
        assert verify(verified) == 0
    dropped = {e["data"]["finding"] for e in verdicts()}
    assert len(dropped) == 4 and {e["kind"] for e in verdicts()} == {"finding_dropped"}
    return dropped


def states(ids, **kw):
    return {f["status"] for f in findings.collect(ENGAGEMENT, **kw) if f["id"] in ids}


def verify_as(verified, run_id):
    return cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", run_id])


@needs_opa
def test_a_drop_written_before_the_blocked_rule_still_reads_and_the_listing_names_it(verified, home, docker, monkeypatch, capsys):
    # Judged again by today's rule alone such a drop would not hold, and one would stop every listing, plan and report of
    # its engagement. It reads as it was written, and the listing says so on standard error; a filter names only its own.
    dropped = dropped_on_blocks(verified, docker, monkeypatch)
    assert states(dropped) == {"dropped"}
    for extra, named in (((), dropped), (("--json",), dropped), (("--status", "candidate"), set())):
        capsys.readouterr()
        assert cli.main(["findings", ENGAGEMENT, *extra]) == 0
        out, err = capsys.readouterr()
        said = [line for line in err.splitlines() if " on replies that do not settle it today" in line]
        assert {line.split()[1] for line in said} == named and len(said) == len(named) and "replies that do not settle it today" not in out, (extra, err)
        assert all(" is dropped on " in line and line.endswith("run knight verify, which replays it again") for line in said)


@needs_opa
@pytest.mark.parametrize("runs", [
    [(CLOSED, 403, 1, "candidate"), (OPEN, 200, 0, "verified")],
    [(OPEN, 200, 0, "verified")],
    [(CLOSED, 200, 0, "dropped")],
], ids=["still blocked, then shown", "shown", "gone"])
def test_a_finding_dropped_on_blocks_is_replayed_by_the_next_verify_with_no_new_scan(verified, home, docker, monkeypatch, runs):
    # A true finding a web filter hid is not left hidden until somebody scans again. The chain is never
    # rewritten, so what a report signed at the old head reads does not move.
    dropped = dropped_on_blocks(verified, docker, monkeypatch)
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    for n, (headers, status, code, state) in enumerate(runs, 2):
        assert {f["id"] for group in verifier.plan(ENGAGEMENT)[0] for f in group.findings} == dropped
        answer(docker, monkeypatch, headers, status=status)
        assert verify_as(verified, f"v{n}") == code
        older: list[str] = []
        assert states(dropped, older=older) == {state} and older == []
        assert states(dropped, upto=head) == {"dropped"}
    # The last verdict stands on replies that arrived: no further verify takes the finding, and a later scan reopens only a drop.
    assert verifier.plan(ENGAGEMENT)[0] == []
    docker.stdout = few_findings()
    assert run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status == "done"
    assert states(dropped) == {"candidate" if state == "dropped" else "verified"}


@needs_opa
def test_a_finding_the_tester_rejects_after_its_drop_reopened_is_never_replayed_again(verified, home, docker, monkeypatch):
    # The older drop, a verify the target still blocks, then the tester's own word, which stands over both.
    dropped = dropped_on_blocks(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED, status=403)
    assert verify_as(verified, "v2") == 1 and states(dropped) == {"candidate"}
    fid = min(dropped)
    assert cli.main(["findings", "reject", ENGAGEMENT, fid, "--reason", "a false positive", "--scope", str(verified[3]),
                     "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0
    resume: dict[str, int] = {}
    for kw in ({}, {"resume": resume}):
        (f,) = [f for f in findings.collect(ENGAGEMENT, public_key=verified[2], **kw) if f["id"] == fid]
        assert (f["status"], f["verification"]["result"]) == ("dropped", "rejected"), kw
    groups, _skipped = verifier.plan(ENGAGEMENT, public_key=verified[2])
    assert {f["id"] for group in groups for f in group.findings} == dropped - {fid}
    # Nor can a verdict judged before the rejection be written over it: the drop set aside is no longer the last move.
    before = len(audit.entries(ENGAGEMENT))
    calls = [e for e in replay_calls("v2") if e["data"]["replay_of"]["finding"] == fid] or replay_calls("v2")
    out = verifier._append(ENGAGEMENT, dict(f, status="candidate"), calls[-1], web.Verdict("not_reproduced", [], [], "late"), {}, calls,
                           listed={fid: f}, resumed=resume)
    assert out.result == "unrecorded" and "was already moved by audit entry" in out.reason and len(audit.entries(ENGAGEMENT)) == before


@needs_opa
def test_an_older_drop_written_over_a_rejection_that_counts_wakes_nothing(verified, home, docker, monkeypatch):
    """The rejection's signer was off the list when an older knight verify dropped the finding on
    blocked replies, and is listed again. knight verify sets such a drop aside, and the finding then stands as the person left it.
    Failed before: the walk left it in the state it has without the person's word, a candidate, and replayed it."""
    scanned(verified, docker, monkeypatch, few=True)
    fid = min(f["id"] for f in findings.collect(ENGAGEMENT) if f["standards"]["zap_plugin_id"] == 10038)
    assert cli.main(["findings", "reject", ENGAGEMENT, fid, "--reason", "a false positive", "--scope", str(verified[3]),
                     "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0
    real = findings._operator_signed
    answer(docker, monkeypatch, CLOSED, status=403)
    with monkeypatch.context() as before:
        before.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict, raising=False)
        before.setattr(findings, "_operator_signed", lambda chain, key, held_to=None, newer=(): (
            real(chain, key) if held_to is None else lambda entry: False))
        assert verify(verified) == 0
    assert fid in {e["data"]["finding"] for e in verdicts() if e["kind"] == "finding_dropped"}
    resume: dict[str, int] = {}
    (f,) = [f for f in findings.collect(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0], resume=resume) if f["id"] == fid]
    assert fid in resume and (f["status"], f["verification"]["result"]) == ("dropped", "rejected")
    groups, _skipped = verifier.plan(ENGAGEMENT, public_key=verified[2], verified_scope=verified[0])
    assert fid not in {f["id"] for group in groups for f in group.findings}


def test_the_listing_takes_what_it_sets_aside_and_the_scope_by_name_alone():
    """The firewall fix and part 8 each gave _listed a third argument, so one handed by its
    place would have been taken for the other, the scope written over with finding ids and no signer asked."""
    with pytest.raises(TypeError):
        verifier._listed(ENGAGEMENT, None, {})
    assert list(inspect.signature(verifier._listed).parameters)[2:] == ["resumed", "verified_scope"]


@needs_opa
def test_a_report_names_an_older_drop_that_a_no_of_a_signer_no_longer_listed_would_hide(verified, home, docker, monkeypatch, tmp_path, capsys):
    """Failed before: the report's own search for such drops had no scope, so it counted a no that the scope does not bear
    out, read the finding as dropped by a person and named nothing."""
    scanned(verified, docker, monkeypatch, few=True)
    fid = min(f["id"] for f in findings.collect(ENGAGEMENT) if f["standards"]["zap_plugin_id"] == 10038)
    assert cli.main(["findings", "reject", ENGAGEMENT, fid, "--reason", "a false positive", "--scope", str(verified[3]),
                     "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0
    real = findings._operator_signed
    monkeypatch.setattr(findings, "_operator_signed", lambda chain, key, held_to=None, newer=(): (
        real(chain, key) if held_to is None else lambda entry: False))
    answer(docker, monkeypatch, CLOSED, status=403)
    with monkeypatch.context() as before:
        before.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict, raising=False)
        assert verify(verified) == 0
    dropped = {e["data"]["finding"] for e in verdicts() if e["kind"] == "finding_dropped"}
    assert fid in dropped
    (tmp_path / "out").mkdir()
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    capsys.readouterr()
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--notes", str(notes),
                     "--tier", "full", "-o", str(tmp_path / "out")]) == 0
    err = capsys.readouterr().err
    assert {line.split()[1] for line in err.splitlines() if " on replies that do not settle it today" in line} == dropped


@needs_opa
def test_a_report_of_an_older_drop_names_it_on_standard_error_and_beside_the_drop(verified, home, docker, monkeypatch, tmp_path, capsys):
    dropped = dropped_on_blocks(verified, docker, monkeypatch)
    (tmp_path / "out").mkdir()
    notes = Path(__file__).parent / "fixtures" / "report" / "notes-lab.yaml"
    capsys.readouterr()
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--notes", str(notes),
                     "--tier", "full", "-o", str(tmp_path / "out")]) == 0
    out, err = capsys.readouterr()
    assert {line.split()[1] for line in err.splitlines() if " on replies that do not settle it today" in line} == dropped
    (kept,) = [path for path in (tmp_path / "out").iterdir() if path.suffix == ".md"]
    # From knight.report/14 on the report says it too, once for each. Before, a client read a drop on three refusals as one that held.
    assert "settle it today" not in out and kept.read_text(encoding="utf-8").count("do not settle it today") == len(dropped)


@needs_opa
def test_two_verifies_of_one_drop_on_blocks_write_one_verdict_that_moves_it(verified, home, docker, monkeypatch):
    # The second shell judged its replays before the first one's verdict landed: that verdict stands, as over any drop.
    dropped = dropped_on_blocks(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED)
    real, raced = verifier._judge_group, []

    def first_shell_wins(engagement, group, *args, **kwargs):
        if not raced:
            raced.append(group)
            real(engagement, group, *args, **kwargs)
        return real(engagement, group, *args, **kwargs)

    monkeypatch.setattr(verifier, "_judge_group", first_shell_wins)
    verify_as(verified, "v2")
    second = [e["data"]["finding"] for e in verdicts() if e["data"]["run_id"] == "v2"]
    assert sorted(second) == sorted(dropped)


@needs_opa
@pytest.mark.parametrize("part", ["reason", "met"])
def test_a_drop_on_blocked_replies_that_is_not_word_for_word_the_older_rules_stops_the_listing(verified, home, docker, monkeypatch, part):
    # The near forgery: a drop on three 403s, as the older rule gave, with one part of the verdict changed.
    scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, CLOSED, status=403)
    changed = {"reason": "three replies", "met": [False, False, None]}[part]
    with monkeypatch.context() as forged:
        forged.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict._replace(**{part: changed}), raising=False)
        verify(verified)
    with pytest.raises(findings.FindingError, match="does not hold when its replay is judged again"):
        findings.collect(ENGAGEMENT)


# A name can lead to another machine at the second look than at the scan. The scan saw its
# findings at 172.18.0.2, and the fake Docker answers a lookup with `docker.address`.
ANOTHER = b'<address addr="172.18.0.9" addrtype="ipv4"/>'


@needs_opa
@pytest.mark.parametrize("headers", [CLOSED, OPEN], ids=["would drop", "would verify"])
def test_a_replay_another_machine_answered_moves_no_finding(verified, home, docker, monkeypatch, headers):
    # Failed before the fix: three clean replies of a copy at another address dropped the finding, and three open ones verified it.
    scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, headers)
    docker.address = ANOTHER
    assert verify(verified) == 1
    got = verdicts()
    assert len(got) == 4 and {(e["kind"], e["data"]["reason"]) for e in got} == {("finding_replay_inconclusive", web.ELSEWHERE)}
    older = []
    assert {f["status"] for f in findings.collect(ENGAGEMENT, older=older)} == {"candidate"} and older == []


@needs_opa
def test_one_replay_call_of_three_at_another_address_is_enough_to_settle_nothing(verified, home, docker, monkeypatch):
    # A pool may answer one of the three. Only the last call of a request went elsewhere, so a rule that read the first alone fails here.
    scanned(verified, docker, monkeypatch)
    sent = []
    # Runs after a call's lookup, so it sets where the next call goes: the last of the three calls of the last request alone.
    answer(docker, monkeypatch, CLOSED, before=lambda: (sent.append(1), setattr(docker, "address", ANOTHER) if len(sent) == 3 * len(REQUESTS) - 1 else None))
    assert verify(verified, "--workers", "1") == 1
    last = replay_calls()[-1]
    away = [e["data"] for e in verdicts() if e["data"]["reason"] == web.ELSEWHERE]
    assert away and all(d["replay_entries"][-1] == last["seq"] and len(d["replay_entries"]) == 3 for d in away)
    assert {e["kind"] for e in verdicts() if e["data"]["finding"] not in {d["finding"] for d in away}} == {"finding_dropped"}


@needs_opa
def test_a_verdict_written_on_another_machines_replies_before_the_rule_still_reads_and_a_drop_is_replayed(verified, home, docker, monkeypatch):
    # An older chain must never stop its listing: such a verdict reads as it was written and is named, and a drop is open
    # to the next knight verify with no new scan, as one on replies that settle nothing is.
    scanned(verified, docker, monkeypatch, few=True)
    docker.address, here = ANOTHER, docker.address
    answer(docker, monkeypatch, CLOSED)
    with monkeypatch.context() as before:
        before.setattr(findings, "answered_elsewhere", lambda f, bodies, before=None: False)
        assert verify(verified) == 0
    dropped = {e["data"]["finding"] for e in verdicts()}
    older = []
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT, older=older) if f["id"] in dropped} == dict.fromkeys(dropped, "dropped")
    assert set(older) == dropped and len(dropped) == 4
    docker.address = here
    answer(docker, monkeypatch, OPEN)
    assert verify_as(verified, "v2") == 0
    older = []
    assert states(dropped, older=older) == {"verified"} and older == []


@needs_opa
def test_a_scan_that_lands_before_the_first_replay_counts_for_the_writer_as_for_the_reader(verified, home, docker, monkeypatch):
    # The writer plans on the scans it read, and the reader holds each one up to the first replay. Judged on the plan's scans
    # alone, the verdict written here would not hold when read, and would stop the engagement's listing for good.
    found = scanned(verified, docker, monkeypatch, few=True)
    real, scans = dispatch.execute_many, []

    def scan_first(calls, *args, **kwargs):
        if not scans:
            docker.address = ANOTHER
            scans.append(run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status)
            answer(docker, monkeypatch, CLOSED)
        return real(calls, *args, **kwargs)

    monkeypatch.setattr(dispatch, "execute_many", scan_first)
    assert verify(verified) == 0 and scans == ["done"]
    held = {f["id"] for f in by_path(found, 10038).values()}
    after = [f for f in findings.collect(ENGAGEMENT) if f["id"] in held]
    assert {f["status"] for f in after} == {"dropped"}
    assert {tuple(s["resolved_address"] for s in f["sources"]) for f in after} == {("172.18.0.2", "172.18.0.9")}


def test_an_address_counts_as_seen_by_what_it_is_and_only_from_a_scan_before_the_replay():
    f = {"sources": [{"chain_seq": 4, "resolved_address": "172.18.0.2"}, {"chain_seq": 9, "resolved_address": "172.18.0.9"}]}

    def went(*addresses, before=None):
        return findings.answered_elsewhere(f, [{"call": {"resolved_address": a}} for a in addresses], before)

    assert not went("172.18.0.2", "172.18.0.9") and not went("::ffff:172.18.0.2")
    assert went("172.18.0.3") and went("172.18.0.2", "172.18.0.3")
    # The scan at entry 9 is no scan yet for a replay whose first call is entry 9 or older.
    assert went("172.18.0.9", before=9) and not went("172.18.0.9", before=10)
    # Nothing is known of a call or a scan that names no address, two of them together included.
    assert went(None) and findings.answered_elsewhere(f, [{}])
    assert findings.answered_elsewhere({"sources": [{"chain_seq": 4, "resolved_address": None}]}, [{"call": {"resolved_address": None}}])


def test_a_verdict_that_settles_nothing_keeps_its_own_reason_when_the_replies_came_from_elsewhere():
    for retest, nothing, words in ((False, "inconclusive", web.ELSEWHERE), (True, "cannot_confirm", web.RETEST_ELSEWHERE)):
        kept = web.Verdict(nothing, [], [], "send 1 got status 403")
        assert web.held_to_place(kept, retest=retest) == kept
        for result in (("fixed",) if retest else ("reproduced", "not_reproduced")):
            assert web.held_to_place(web.Verdict(result, [1], [True], "why"), retest=retest) == (nothing, [1], [True], words)
        assert len(words) <= web.REASON_MAX
    # A retest that shows the finding again keeps its result: a fix needs the finding's own address, and bad news does not.
    seen = web.Verdict("reproduced", [1], [True], "why")
    assert web.held_to_place(seen, retest=True) == seen


@needs_opa
def test_a_finding_verified_on_a_filters_403_before_the_rule_still_reads_and_is_named(verified, home, docker, monkeypatch):
    # A verdict written before it stands as it was recorded and is named; today's judge writes none so.
    found = scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, OPEN, status=403)
    real = web.judge_replays
    with monkeypatch.context() as before:
        before.setattr(web, "judge_replays", lambda f, calls, **kw: real(f, calls, settled_only=False))
        verify(verified)
    held = {f["id"] for f in by_path(found, 10098).values()}
    older = []
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT, older=older)}
    assert held and {after[fid]["status"] for fid in held} == {"verified"} and held <= set(older)


@needs_opa
def test_verify_writes_no_verified_finding_on_a_403_that_holds_the_header(verified, home, docker, monkeypatch):
    # Failed before the fix: finding_replayed, on what may be a web filter's own page.
    found = scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, OPEN, status=403)
    verify(verified)
    held = {f["id"] for f in by_path(found, 10098).values()}
    kinds = {e["kind"] for e in verdicts() if e["data"]["finding"] in held}
    assert held and kinds == {"finding_replay_inconclusive"}, kinds
    assert {f["status"] for f in findings.collect(ENGAGEMENT) if f["id"] in held} == {"candidate"}


@needs_opa
def test_a_drop_neither_rule_gives_still_stops_the_listing(verified, home, docker, monkeypatch):
    # Reading an older verdict opens no way for one the replies never gave: a drop on replies that meet the row is refused.
    scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, OPEN, status=403)
    real = web.judge_replays
    with monkeypatch.context() as forged:
        forged.setattr(web, "judge_replays", lambda f, calls, **kw: real(f, calls, **kw)._replace(result="not_reproduced"))
        verify(verified)
    with pytest.raises(findings.FindingError, match="does not hold when its replay is judged again"):
        findings.collect(ENGAGEMENT)


@needs_opa
def test_a_drop_a_newer_scan_reopens_is_replayed_and_dropped_again(verified, home, docker, monkeypatch):
    # A scan newer than the drop verdict reopens the finding to candidate, as a stale replay
    # leaves a verdict moving nothing, so the next knight verify replays it and writes a second finding_dropped.
    # Before the reopen the drop was permanent: the second scan left it dropped and no replay ran again.
    found = scanned(verified, docker, monkeypatch, few=True)
    answer(docker, monkeypatch, CLOSED)
    assert verify(verified) == 0
    dropped = {f["id"] for f in by_path(found, 10038).values()}
    first = verdicts()
    assert dropped <= {e["data"]["finding"] for e in first} and all(e["kind"] == "finding_dropped" for e in first)
    # A second baseline, after the verdicts, reports the same findings again: each drop reopens as a candidate.
    assert run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status == "done"
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    for fid in dropped:
        got = after[fid]
        assert got["status"] == "candidate" and got["verification"] is None and got["reproduce"] == {} and len(got["sources"]) == 2
        assert findings.problems(got) == []
    groups, _skipped = verifier.plan(ENGAGEMENT)
    assert dropped <= {g["id"] for group in groups for g in group.findings}
    # The next knight verify replays the reopened findings and drops each again, a second finding_dropped per finding.
    # A second shell judging the same replays is refused on the re-drop, the move that stands, and not the first drop.
    real, seen = verifier._judge_group, []

    def twice(engagement, group, results, by_record, bodies, public_key=None, **scope):
        first = real(engagement, group, results, by_record, bodies, public_key, **scope)
        entries = in_chain_order(results, by_record)
        replies = [bodies[e["data"]["record"]]["responses"] for e in entries]
        seen.extend(verifier._append(engagement, f, entries[-1], web.judge_replays(f, replies), {}, entries) for f in group.findings)
        return first

    monkeypatch.setattr(verifier, "_judge_group", twice)
    assert verify(verified, "--run-id", "v2") == 0
    final = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    life = findings.lifecycle(ENGAGEMENT)
    for fid in dropped:
        got = final[fid]
        assert got["status"] == "dropped" and findings.problems(got) == []
        drops = [e["seq"] for e in life[fid] if e["kind"] == "finding_dropped"]
        assert len(drops) == 2 and got["verification"]["chain_seq"] == drops[-1]
    assert dropped <= {o.finding for o in seen}
    for o in seen:
        drops = [e["seq"] for e in life[o.finding] if e["kind"] == "finding_dropped"]
        assert o.result == "unrecorded" and o.reason == f"finding {o.finding} was already moved by audit entry {drops[-1]}, so no second verdict is written"


@needs_opa
def test_a_failed_or_refused_replay_drops_nothing(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # Exit criterion: a replay that fails for any reason but the target's answer moves no finding.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    one = ("--finding", root["id"])

    def inconclusive(status, failure):
        (e,) = verdicts()[-1:]
        d = e["data"]
        assert e["kind"] == "finding_replay_inconclusive" and d["result"] == "inconclusive" and d["finding"] == root["id"]
        assert "severity" not in d
        call = [c for c in audit.entries(ENGAGEMENT) if c["seq"] == d["replay_entry"]][0]
        assert call["kind"] == "call" and call["data"]["status"] == status and call["data"]["tool"] == "replay"
        assert d.get("failure") == failure
        if HAS_FAILURE:
            assert isinstance(d.get("failure_class"), str)
        else:
            assert "failure_class" not in d
        assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"
        return d

    # The tool exits 1. A first call that failed stops the request: its second and third calls are never made.
    sent = answer(docker, monkeypatch, CLOSED, returncode=1)
    assert verify(verified, *one) == 1
    assert len(sent) == 1 and len(replay_calls()) == 1
    inconclusive("failed", "tool_exit")
    # The gate refuses the replay.
    real = gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, sc, root=None, **k: gate.Decision(False, ["refused for this test"]) if call.get("tool") == "replay" else real(call, sc, root, **k))
    sent = answer(docker, monkeypatch, CLOSED)
    assert verify(verified, *one) == 1
    assert sent == []
    assert "refused for this test" in inconclusive("refused", None)["reason"]
    monkeypatch.setattr(run.gate, "ask", real)
    # The engagement is halted while the replay runs.
    answer(docker, monkeypatch, CLOSED, before=lambda: audit.halt(ENGAGEMENT, "drill", "tester"))
    assert verify(verified, *one) == 3
    inconclusive("halted", None)
    assert len(verdicts()) == 3 and {e["kind"] for e in verdicts()} == {"finding_replay_inconclusive"}


@needs_opa
def test_a_halt_inside_the_first_of_many_replays_leaves_every_finding_a_candidate(verified, home, docker, idle_daemons, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    halted = []

    def halt_once():
        if not halted:
            halted.append(True)
            audit.halt(ENGAGEMENT, "drill", "tester")

    sent = answer(docker, monkeypatch, CLOSED, before=halt_once)
    assert verify(verified, "--workers", "1") == 3
    # The first call ran and was halted; no later call reached Docker.
    assert sent == [("GET", REQUESTS[0], "juice-shop.lab.test:3000")]
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "replay"]
    assert [e["data"]["status"] for e in calls] == ["halted"]
    got = verdicts()
    assert len(got) == 10 and {e["kind"] for e in got} == {"finding_replay_inconclusive"}
    first = {f["id"] for f in found if f["location"]["path"] == REQUESTS[0] and f["standards"]["zap_plugin_id"] in (10038, 10098)}
    for e in got:
        d = e["data"]
        assert d["result"] == "inconclusive" and d["met"] == []
        # The groups after the halt made no call, so their verdicts cite no replay entry.
        assert d["replay_entry"] == (calls[0]["seq"] if d["finding"] in first else None)
    assert sum(e["data"]["replay_entry"] is None for e in got) == 10 - len(first) > 0
    after = findings.collect(ENGAGEMENT)
    assert len(after) == 15 and {f["status"] for f in after} == {"candidate"}
    life = findings.lifecycle(ENGAGEMENT)
    assert {e["seq"] for named in life.values() for e in named} >= {e["seq"] for e in got}
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0


@needs_opa
def test_a_scan_that_lands_between_a_replay_and_its_verdict_writes_no_verdict(verified, home, docker, monkeypatch, capsys):
    # A baseline that finishes in another shell after the replay calls and before their verdicts reports the findings
    # again. The reader refuses a verdict judged on a replay older than a report of its finding, so none is written,
    # every finding stays a candidate the next knight verify replays, and the listing keeps working.
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED)
    real, late = verifier._judge_group, []

    def scan_first(*args, **kwargs):
        if not late:
            late.append(run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]))
        return real(*args, **kwargs)

    monkeypatch.setattr(verifier, "_judge_group", scan_first)
    capsys.readouterr()
    assert verify(verified, "--workers", "1") == 1
    assert late[0].status == "done"
    assert verdicts() == []
    out = capsys.readouterr().out
    assert "0 reproduced, 0 not reproduced, 0 inconclusive, 10 unrecorded" in out
    scan_seq = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "z2"][0]["seq"]
    assert f"was reported again by audit entry {scan_seq}" in out
    after = findings.collect(ENGAGEMENT)
    assert {f["status"] for f in after} == {"candidate"} and {len(f["sources"]) for f in after} == {2}
    assert findings.lifecycle(ENGAGEMENT) and cli.main(["findings", ENGAGEMENT]) == 0


@needs_opa
def test_a_criteria_table_that_does_not_load_stops_the_verifier_and_not_the_kill_switch(verified, home, docker, idle_daemons, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    monkeypatch.setattr(web, "TABLE_PATH", "catalog/no-such-table.yaml")
    web.table.cache_clear()
    try:
        before = audit.entries(ENGAGEMENT)
        capsys.readouterr()
        # knight verify refuses with the table's problem, as a refusal and not a traceback, and makes no call.
        assert verify(verified) == 2
        assert "refuse: cannot read catalog/no-such-table.yaml" in capsys.readouterr().err
        assert sent == [] and audit.entries(ENGAGEMENT) == before
        # The kill switch still runs.
        assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 0
        assert audit.entries(ENGAGEMENT)[-1]["kind"] == "halt"
    finally:
        web.table.cache_clear()


@needs_opa
def test_a_second_verdict_on_three_replays_for_a_moved_finding_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    # Two shells judge the same three replays: the first verdict moves the finding, and the check under the lock refuses the second.
    real = verifier._judge_group
    seen = []

    def twice(engagement, group, results, by_record, bodies, public_key=None, **scope):
        first = real(engagement, group, results, by_record, bodies, public_key, **scope)
        entries = in_chain_order(results, by_record)
        replies = [bodies[e["data"]["record"]]["responses"] for e in entries]
        seen.extend(verifier._append(engagement, f, entries[-1], web.judge_replays(f, replies), {}, entries) for f in group.findings)
        return first

    monkeypatch.setattr(verifier, "_judge_group", twice)
    assert verify(verified, "--finding", root["id"]) == 0
    (first,) = verdicts()
    assert first["data"]["finding"] == root["id"] and first["kind"] == "finding_replayed"
    (again,) = seen
    assert again.result == "unrecorded" and again.reason == f"finding {root['id']} was already moved by audit entry {first['seq']}, so no second verdict is written"
    assert len(verdicts()) == 1


@needs_opa
def test_a_second_verdict_on_a_drop_no_newer_scan_reopened_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, CLOSED)
    # Only a drop a newer scan reported again takes a fresh verdict; a drop that still stands refuses the second shell's.
    real = verifier._judge_group
    seen = []

    def twice(engagement, group, results, by_record, bodies, public_key=None, **scope):
        first = real(engagement, group, results, by_record, bodies, public_key, **scope)
        entries = in_chain_order(results, by_record)
        replies = [bodies[e["data"]["record"]]["responses"] for e in entries]
        seen.extend(verifier._append(engagement, f, entries[-1], web.judge_replays(f, replies), {}, entries) for f in group.findings)
        return first

    monkeypatch.setattr(verifier, "_judge_group", twice)
    assert verify(verified, "--finding", root["id"]) == 0
    (first,) = verdicts()
    assert first["data"]["finding"] == root["id"] and first["kind"] == "finding_dropped"
    (again,) = seen
    assert again.result == "unrecorded" and again.reason == f"finding {root['id']} was already moved by audit entry {first['seq']}, so no second verdict is written"
    assert len(verdicts()) == 1


@needs_opa
def test_a_second_verdict_on_a_verified_finding_a_newer_scan_reported_again_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    # The first shell verifies the finding and a baseline then reports it again. Only a drop reopens on a newer source,
    # so the second shell's verdict, judged with the finding as the chain now reads it, is refused on the verdict.
    real, seen = verifier._judge_group, []

    def twice(engagement, group, results, by_record, bodies, public_key=None, **scope):
        first = real(engagement, group, results, by_record, bodies, public_key, **scope)
        assert run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status == "done"
        now = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
        entries = in_chain_order(results, by_record)
        replies = [bodies[e["data"]["record"]]["responses"] for e in entries]
        for f in group.findings:
            assert now[f["id"]]["status"] == "verified" and len(now[f["id"]]["sources"]) == 2
            seen.append(verifier._append(engagement, now[f["id"]], entries[-1], web.judge_replays(f, replies), {}, entries))
        return first

    monkeypatch.setattr(verifier, "_judge_group", twice)
    assert verify(verified, "--finding", root["id"]) == 0
    (first,) = verdicts()
    assert first["data"]["finding"] == root["id"] and first["kind"] == "finding_replayed"
    (again,) = seen
    assert again.result == "unrecorded" and again.reason == f"finding {root['id']} was already moved by audit entry {first['seq']}, so no second verdict is written"
    assert len(verdicts()) == 1


@needs_opa
def test_a_verdict_raced_past_a_drop_by_a_scan_that_does_not_report_the_finding_is_never_written(verified, home, docker, monkeypatch, capsys):
    # Two knight verify runs plan the same two findings of one request. The first run, for one of them, drops
    # it; a baseline on the same target that does not report it finishes; the second run's replays, which name the other
    # finding, then find the target answering. Only a newer source of this finding reopens a drop, so the second verdict
    # on the dropped one is refused on the drop, and a later scan that reports it again reopens it as a candidate. Before,
    # that verdict was written, and the later scan made it verify the finding on replays older than the scan.
    scanned(verified, docker, monkeypatch)
    (group,) = [g for g in verifier.plan(ENGAGEMENT)[0] if g.key[3] == "/"]
    named, dropped = group.findings
    full = docker.stdout
    other = json.loads(full)
    other["site"][0]["alerts"] = [a for a in other["site"][0]["alerts"] if int(a["pluginid"]) != dropped["standards"]["zap_plugin_id"]]
    answer(docker, monkeypatch, CLOSED)
    real, raced = verifier.plan, []

    def another_shell_first(engagement, only=None, *, public_key=None, **scope):
        groups = real(engagement, only, public_key=public_key, **scope)
        if not raced:
            raced.append(True)
            raced.append(verify(verified, "--finding", dropped["id"], "--run-id", "v2"))
            docker.stdout = json.dumps(other).encode()
            raced.append(run.execute(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]).status)
            answer(docker, monkeypatch, OPEN)
        return groups

    monkeypatch.setattr(verifier, "plan", another_shell_first)
    capsys.readouterr()
    assert verify(verified, "--finding", named["id"], "--finding", dropped["id"]) == 1
    assert raced == [True, 0, "done"]
    (drop,) = [e for e in verdicts() if e["data"]["finding"] == dropped["id"]]
    assert drop["kind"] == "finding_dropped" and drop["data"]["run_id"] == "v2"
    (replayed,) = [e for e in verdicts() if e["data"]["finding"] == named["id"]]
    assert replayed["kind"] == "finding_replayed" and replayed["data"]["run_id"] == "v1" and replayed["data"]["replay_entries"][0] > drop["seq"]
    assert f"finding {dropped['id']} was already moved by audit entry {drop['seq']}, so no second verdict is written" in capsys.readouterr().out
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert after[dropped["id"]]["status"] == "dropped" and len(after[dropped["id"]]["sources"]) == 1
    # A baseline that reports the finding again reopens the drop.
    docker.stdout = full
    assert run.execute(dict(ZAP_SCAN, run_id="z3"), verified[0], verified[2]).status == "done"
    got = {f["id"]: f for f in findings.collect(ENGAGEMENT)}[dropped["id"]]
    assert got["status"] == "candidate" and got["verification"] is None and len(got["sources"]) == 2


@needs_opa
def test_knight_verify_refuses_while_claimed_work_runs(verified, home, docker, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    claim = audit.append(ENGAGEMENT, decision.CLAIM, {"plan_entry": 1, "rank": 1, "plan_sha256": "a" * 64})
    sent = answer(docker, monkeypatch, OPEN)
    before = audit.entries(ENGAGEMENT)
    assert verify(verified) == 2
    err = capsys.readouterr().err
    assert f"claimed work is still running (entry {claim['seq']}); wait for it to finish, or halt once the Docker daemon it runs on answers, then plan again" in err
    assert sent == [] and audit.entries(ENGAGEMENT) == before


@needs_opa
def test_dry_run_names_every_call_and_every_skipped_finding_with_its_reason(verified, home, docker, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    before = audit.entries(ENGAGEMENT)
    capsys.readouterr()
    assert verify(verified, "--dry-run") == 0
    out = capsys.readouterr().out
    assert sent == [] and audit.entries(ENGAGEMENT) == before
    lines = out.splitlines()
    calls = [line for line in lines if line.startswith("call ")]
    assert [line.split()[3] for line in calls] == [f"http://juice-shop.lab.test:3000{path}" for path in REQUESTS]
    skipped = [f for f in found if f["standards"]["zap_plugin_id"] == 10109]
    assert len(skipped) == 5
    for f in skipped:
        assert f"skip {f['id']}: ZAP rule 10109 has no row in catalog/verification.yaml version 1, so no replay can judge it" in lines
    # The same chain gives the same calls.
    assert verify(verified, "--dry-run") == 0
    assert capsys.readouterr().out == out


@needs_opa
def test_a_finding_with_a_path_out_of_origin_form_is_skipped_with_its_reason_and_none_of_its_three_calls_is_planned(verified, home, docker, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    replayable = [f for f in found if web.replayable(f) is None]
    # A request only one finding covers, so skipping that finding leaves no call for its path.
    alone = sorted((f for f in replayable if sum(g["location"]["path"] == f["location"]["path"] for g in replayable) == 1), key=lambda f: f["id"])[0]
    path = alone["location"]["path"]
    # ZAP's parser writes every path in origin form, and the schema lets a second leading slash through, so the
    # finding is given one after it is read.
    real = findings.collect

    def collect(engagement, **kw):
        out = real(engagement, **kw)
        for f in out:
            if f["id"] == alone["id"]:
                f["location"] = {**f["location"], "path": "//evil"}
        return out

    monkeypatch.setattr(findings, "collect", collect)
    why = "its path is not in origin form, so the replay tool would refuse it"
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert [(f["id"], reason) for f, reason in skipped if reason == why] == [(alone["id"], why)]
    assert all(alone["id"] not in {f["id"] for f in g.findings} for g in groups)
    sent = answer(docker, monkeypatch, OPEN)
    capsys.readouterr()
    assert verify(verified, "--dry-run") == 0
    lines = capsys.readouterr().out.splitlines()
    assert f"skip {alone['id']}: {why}" in lines
    calls = [line.split()[3] for line in lines if line.startswith("call ")]
    assert calls == [f"http://juice-shop.lab.test:3000{p}" for p in REQUESTS if p != path]
    assert verify(verified, "--workers", "1") == 0
    assert sorted(p for _, p, _ in sent) == sorted(p for p in REQUESTS if p != path for _ in range(3))
    assert alone["id"] not in {e["data"]["finding"] for e in verdicts()}


@needs_opa
def test_knight_verify_refuses_an_engagement_halted_before_it_starts(verified, home, docker, idle_daemons, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    audit.halt(ENGAGEMENT, "drill", "tester")
    before = audit.entries(ENGAGEMENT)
    capsys.readouterr()
    # Refused before any call: no replay reaches the gate, and no inconclusive verdict is written for a halt.
    assert verify(verified) == 2
    assert f"engagement '{ENGAGEMENT}' is halted; resume it before verifying" in capsys.readouterr().err
    assert sent == [] and audit.entries(ENGAGEMENT) == before


@needs_opa
def test_a_halt_after_a_requests_third_call_exits_as_halted(verified, home, docker, idle_daemons, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    real = run.execute

    def halt_after_a_third(call, *args, **kwargs):
        result = real(call, *args, **kwargs)
        if call["inputs"].get("ordinal") == 3 and not audit.halted(ENGAGEMENT):
            audit.halt(ENGAGEMENT, "drill", "tester")
        return result

    monkeypatch.setattr(run, "execute", halt_after_a_third)
    # The first request's three calls finished before the halt, and every later call is refused by it: no result reads
    # halted, and the exit code still says the kill switch stopped the run.
    assert verify(verified, "--workers", "1") == 3
    target = "juice-shop.lab.test:3000"
    assert sent == [("GET", path, target) for path in REQUESTS] + [("GET", REQUESTS[0], target)] * 2
    calls = replay_calls()
    assert [e["data"]["status"] for e in calls[:len(REQUESTS) + 2]] == ["done"] * (len(REQUESTS) + 2)
    assert "halted" not in {e["data"]["status"] for e in calls}
    assert "finding_replayed" in {e["kind"] for e in verdicts()}


def held_back(verified, monkeypatch, *extra):
    """Run knight verify with its verdict step held back: what each group's call left for the judge, one tuple per group."""
    held = []
    # The judge's sixth argument, the operator's public key, is left out: each tuple is what the calls left.
    monkeypatch.setattr(verifier, "_judge_group", lambda *args, **scope: held.append(args[:5]) or [])
    assert verify(verified, *extra) == 0
    return held


@needs_opa
def test_a_verdict_citing_three_entries_that_would_break_the_schema_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, CLOSED)
    ((engagement, group, results, by_record, bodies),) = held_back(verified, monkeypatch, "--finding", root["id"])
    entries = in_chain_order(results, by_record)
    judged = web.judge_replays(root, [bodies[e["data"]["record"]]["responses"] for e in entries])
    assert judged.result == "not_reproduced"
    before = audit.entries(ENGAGEMENT)
    # The verdict itself is valid; only the first of the three replay entries it cites carries a run id the schema refuses.
    broken = {**entries[0], "data": {**entries[0]["data"], "run_id": "not a run id"}}
    got = verifier._append(engagement, root, entries[-1], judged, {}, [broken, *entries[1:]])
    assert got.result == "unrecorded"
    assert got.reason.startswith(f"finding {root['id']} would break config/schemas/finding.schema.json with this verdict")
    assert "not a run id" in got.reason
    assert audit.entries(ENGAGEMENT) == before
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"


@needs_opa
def test_a_verdict_whose_replay_entries_are_missing_or_replay_another_request_is_never_written(verified, home, docker, monkeypatch):
    # The reader would refuse any of these verdicts for good, so the check under the append lock refuses it first.
    found = scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    held = held_back(verified, monkeypatch, "--workers", "1")
    (_, first, results, by_record, bodies), (_, second, theirs, _, _) = held[:2]
    assert first.key[3] != second.key[3]
    entries, others = in_chain_order(results, by_record), in_chain_order(theirs, by_record)
    replies = [bodies[e["data"]["record"]]["responses"] for e in entries]
    f = second.findings[0]
    before = audit.entries(ENGAGEMENT)
    judged = web.judge_replays(f, replies)
    # The first group's calls cited for a finding of the second group, all three or one among the second group's own.
    for cited, foreign in ((entries, entries[0]), ([others[0], entries[1], others[2]], entries[1])):
        other = verifier._append(ENGAGEMENT, f, cited[-1], judged, {}, cited)
        assert (other.result, other.reason) == ("unrecorded", f"replay entry {foreign['seq']} is a replay of another request than finding {f['id']}'s, so no verdict is written")
    # A one-entry caller, which gives no replay entries, is held to the same check on the one entry it names.
    alone = verifier._append(ENGAGEMENT, f, entries[0], judged, {})
    assert (alone.result, alone.reason) == ("unrecorded", f"replay entry {entries[0]['seq']} is a replay of another request than finding {f['id']}'s, so no verdict is written")
    # A seq and record pair the chain does not hold, at any of the three places.
    f = first.findings[0]
    for n, planted in enumerate(({**entries[0], "data": {**entries[0]["data"], "record": "planted.json"}}, {**entries[1], "seq": entries[2]["seq"] + 100},
                                 {**entries[2], "data": {**entries[2]["data"], "record": "planted.json"}})):
        cited = [*entries[:n], planted, *entries[n + 1:]]
        missing = verifier._append(ENGAGEMENT, f, cited[-1], web.judge_replays(f, replies), {}, cited)
        assert (missing.result, missing.reason) == ("unrecorded", f"replay entry {planted['seq']} for finding {f['id']} is not in the audit chain, so no verdict is written")
    assert audit.entries(ENGAGEMENT) == before
    assert len(findings.collect(ENGAGEMENT)) == len(found)


@needs_opa
def test_a_get_and_a_head_at_one_path_are_two_requests_of_three_calls_each(verified, home, docker, monkeypatch):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    report = json.loads(ZAP_JUICE_SHOP.read_bytes())
    (csp,) = [a for a in report["site"][0]["alerts"] if a["pluginid"] == "10038"]
    csp["instances"].append({**csp["instances"][0], "method": "HEAD"})
    docker.stdout = json.dumps(report).encode()
    assert run.execute(dict(ZAP_SCAN), verified[0], verified[2]).status == "done"
    at_root = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/" and f["standards"]["zap_plugin_id"] == 10038]
    assert sorted(f["location"]["method"] for f in at_root) == ["GET", "HEAD"]
    groups, _skipped = verifier.plan(ENGAGEMENT)
    keys = [g.key for g in groups if g.key[3] == "/"]
    assert sorted(k[2] for k in keys) == ["GET", "HEAD"]
    (head,) = [g for g in groups if g.key[2] == "HEAD"]
    assert [f["location"]["method"] for f in head.findings] == ["HEAD"]
    sent = answer(docker, monkeypatch, OPEN)
    assert verify(verified, "--workers", "1") == 0
    assert sorted(s for s in sent if s[1] == "/") == [("GET", "/", "juice-shop.lab.test:3000")] * 3 + [("HEAD", "/", "juice-shop.lab.test:3000")] * 3
    ids = {f["id"] for f in at_root}
    assert {f["status"] for f in findings.collect(ENGAGEMENT) if f["id"] in ids} == {"verified"}


@needs_opa
def test_knight_verify_refuses_a_finding_that_is_not_a_candidate_and_a_scope_for_another_engagement(verified, home, docker, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    sent = answer(docker, monkeypatch, CLOSED)
    assert verify(verified, "--finding", root["id"]) == 0
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "dropped"
    sent.clear()
    before = audit.entries(ENGAGEMENT)
    capsys.readouterr()
    # An id no record reported, and the id of a finding a verdict already dropped: refused, so nothing reads as success.
    for fid in ("F-" + "0" * 24, root["id"]):
        assert verify(verified, "--finding", fid) == 2
        assert f"finding {fid} is not a candidate the audit chain vouches for in engagement {ENGAGEMENT}" in capsys.readouterr().err
    # A scope signed for one engagement never runs replay calls for another.
    other = "agent-0a1b2c3d4e5f"
    assert cli.main(["verify", other, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v2"]) == 2
    assert f"the scope is for engagement '{ENGAGEMENT}', not '{other}'" in capsys.readouterr().err
    assert sent == [] and audit.entries(ENGAGEMENT) == before and audit.entries(other) == []


# --- three one-send calls per request ---------------------------------------------------------------------------------


@needs_opa
def test_a_group_makes_three_calls_that_differ_only_in_sends_and_ordinal(verified, home, docker, monkeypatch):
    scanned(verified, docker, monkeypatch)
    groups, _skipped = verifier.plan(ENGAGEMENT)
    assert len(groups) == len(REQUESTS)
    for g in groups:
        scheme, port, _method, _path, host = g.key
        base = {"engagement": ENGAGEMENT, "run_id": "v1", "lane": "web", "tool": "replay", "profile": "request", "target": host}
        assert g.calls(ENGAGEMENT, "v1") == [{**base, "inputs": {"finding": g.findings[0]["id"], "scheme": scheme, "port": port, "sends": 1, "ordinal": n}}
                                             for n in (1, 2, 3)]


@needs_opa
def test_knight_verify_writes_three_replay_entries_and_one_verdict_citing_them(verified, home, docker, monkeypatch):
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    assert verify(verified) == 0
    calls = replay_calls()
    assert len(calls) == 3 * len(REQUESTS) and {e["data"]["status"] for e in calls} == {"done"}
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    got = verdicts()
    assert len(got) == 10
    for e in got:
        d, f = e["data"], after[e["data"]["finding"]]
        mine = of_request(calls, f)
        # One verdict per finding, after all three of its request's calls, citing them in chain order and the last as its replay entry.
        assert len(mine) == 3 and d["replay_entries"] == mine and d["replay_entry"] == mine[-1] and e["seq"] > mine[-1]
        assert f["status"] == "verified" and findings.problems(f) == []
        rep = f["reproduce"]
        assert rep["chain_seq"] == mine[-1]
        assert [(r["chain_seq"], r["sends"]) for r in rep["replays"]] == [(n, 1) for n in mine]


@needs_opa
def test_a_dropped_finding_cites_its_three_replay_entries_and_the_last_ones_evidence(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, CLOSED)
    assert verify(verified) == 0
    calls = {e["seq"]: e for e in replay_calls()}
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    csp = by_path(found, 10038)
    assert len(csp) == 5
    for f in csp.values():
        (e,) = [v for v in verdicts() if v["data"]["finding"] == f["id"]]
        got = after[f["id"]]
        ver, rep = got["verification"], got["reproduce"]
        assert e["kind"] == "finding_dropped" and got["status"] == "dropped" and ver["result"] == "not_reproduced"
        mine = e["data"]["replay_entries"]
        assert len(mine) == 3 and rep["chain_seq"] == mine[-1]
        assert ver["evidence_sha256"] == rep["evidence_sha256"] == calls[mine[-1]]["data"]["evidence_sha256"]
        assert [r["evidence_sha256"] for r in rep["replays"]] == [calls[n]["data"]["evidence_sha256"] for n in mine]


@needs_opa
def test_each_replay_call_asks_the_tool_for_one_send_and_its_ordinal(verified, home, docker, monkeypatch):
    scanned(verified, docker, monkeypatch)
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    assert verify(verified, "--workers", "1") == 0
    assert len(log) == 3 * len(REQUESTS)
    for path in REQUESTS:
        assert sorted((sends, ordinal) for _method, p, _host, sends, ordinal in log if p == path) == [("1", "1"), ("1", "2"), ("1", "3")]


@needs_opa
def test_a_verdict_is_inconclusive_and_moves_nothing_when_one_of_three_replays_failed(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    # The second call's tool exits 1; the first and third answer as a reproduced finding would.
    answer(docker, monkeypatch, OPEN, returncode=lambda ordinal: 1 if ordinal == 2 else 0)
    assert verify(verified, "--finding", root["id"]) == 1
    calls = replay_calls()
    assert sorted(e["data"]["status"] for e in calls) == ["done", "done", "failed"]
    (failed,) = [e for e in calls if e["data"]["status"] == "failed"]
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replay_inconclusive" and d["result"] == "inconclusive" and d["met"] == []
    assert d["reason"].startswith("replay call 2 of 3 was failed, so it gave no replies to judge")
    assert d["replay_entry"] == failed["seq"] and d["replay_entries"] == [e["seq"] for e in calls]
    assert d["failure"] == "tool_exit"
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"


@needs_opa
def test_a_second_call_that_disagrees_gives_an_inconclusive_verdict_never_a_confirmation(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    # Two calls of three say the header is missing and one says it is there, either way round: no verdict moves the finding.
    for run_id, odd, rest, met in (("v1", CLOSED, OPEN, 2), ("v2", OPEN, CLOSED, 1)):
        answer(docker, monkeypatch, lambda ordinal, odd=odd, rest=rest: odd if ordinal == 2 else rest)
        assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", run_id, "--finding", root["id"]]) == 1
        calls = replay_calls(run_id)
        assert [e["data"]["status"] for e in calls] == ["done"] * 3
        v = verdicts()[-1]
        assert v["kind"] == "finding_replay_inconclusive" and v["data"]["result"] == "inconclusive"
        assert v["data"]["reason"] == f"the replies disagree: {met} of 3 met the criteria"
        assert v["data"]["replay_entries"] == [e["seq"] for e in calls]
        assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"


@needs_opa
def test_the_verdict_names_the_three_entries_in_ascending_chain_order_with_four_workers(verified, home, docker, monkeypatch):
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    # The dispatcher does not promise that a request's calls finish in ordinal order, so the judge is handed them the
    # other way round: the verdict still names them in chain order.
    real = verifier._judge_group
    monkeypatch.setattr(verifier, "_judge_group", lambda engagement, group, results, *rest, **scope: real(engagement, group, list(reversed(results)), *rest, **scope))
    assert verify(verified, "--workers", "4") == 0
    calls = replay_calls()
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    got = verdicts()
    assert len(got) == 10 and {e["kind"] for e in got} == {"finding_replayed"}
    for e in got:
        mine = of_request(calls, after[e["data"]["finding"]])
        assert e["data"]["replay_entries"] == mine == sorted(mine) and e["data"]["replay_entry"] == mine[-1]
        assert after[e["data"]["finding"]]["status"] == "verified"


@needs_opa
def test_replays_of_one_target_never_overlap_with_four_workers(verified, home, docker, monkeypatch):
    # One slot per target: four workers never run two replay containers on one target at once, so the gap between a
    # request's calls spaces its sends and no target sees replays in parallel.
    #
    # The replay calls run the real gate (opa eval), the one wall clock in this test. Under a loaded box an eval that
    # answers in a tenth of a second alone can take longer than gate.ASK_SECONDS, and the gate then refuses a replay
    # call "did not answer within 10 seconds": one finding reads inconclusive and verify returns 1, not the no-overlap
    # property this test pins (a row 13 load flake, once under a whole suite). With no ASK_SECONDS the gate waits on the
    # condition that its eval returned, not a wall-clock bound a busy box can outrun; the verdict it then gives is the
    # real one, on the real policy, as every needs_opa test's is.
    monkeypatch.setattr(gate, "ASK_SECONDS", None)
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    inner, guard, open_now, most = run.subprocess.run, threading.Lock(), Counter(), Counter()

    def timed(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker" or IMAGE not in cmd:
            return inner(cmd, **kwargs)
        target = cmd[cmd.index("--target") + 1]
        with guard:
            open_now[target] += 1
            most[target] = max(most[target], open_now[target])
        try:
            # Long enough that a second worker given the same target's slot would start while this one runs.
            time.sleep(0.05)
            return inner(cmd, **kwargs)
        finally:
            with guard:
                open_now[target] -= 1

    monkeypatch.setattr(run.subprocess, "run", timed)
    assert verify(verified, "--workers", "4") == 0
    assert len(replay_calls()) == 3 * len(REQUESTS)
    assert dict(most) == {"juice-shop.lab.test": 1}


@needs_opa
def test_a_scan_between_the_first_and_third_replay_writes_no_verdict(verified, home, docker, monkeypatch, capsys):
    # A baseline that finishes after a request's first replay call and before its third reports the finding again. The
    # reader holds staleness to the first entry, so no verdict is written and the finding stays a candidate.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, CLOSED)
    real, late = run.execute, []

    def scan_before_the_third(call, *args, **kwargs):
        if call["inputs"].get("ordinal") == 3 and not late:
            late.append(real(dict(ZAP_SCAN, run_id="z2"), verified[0], verified[2]))
        return real(call, *args, **kwargs)

    monkeypatch.setattr(run, "execute", scan_before_the_third)
    capsys.readouterr()
    assert verify(verified, "--finding", root["id"], "--workers", "1") == 1
    assert late[0].status == "done"
    assert verdicts() == []
    mine = of_request(replay_calls(), root)
    scan_seq = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "z2"][0]["seq"]
    assert len(mine) == 3 and mine[0] < scan_seq < mine[-1]
    out = capsys.readouterr().out
    assert f"was reported again by audit entry {scan_seq}, after its replay entry {mine[0]}" in out
    (after,) = [f for f in findings.collect(ENGAGEMENT) if f["id"] == root["id"]]
    assert after["status"] == "candidate" and len(after["sources"]) == 2


@needs_opa
def test_a_one_entry_caller_of_append_still_writes_the_old_verdict_shape(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    # One replay call of three sends, as knight run --call makes it, judged and appended with no replay entries given.
    lane, tool, prof = findings.REPLAY_CALL
    loc = root["location"]
    call = {"engagement": ENGAGEMENT, "run_id": "v1", "lane": lane, "tool": tool, "profile": prof, "target": loc["host"],
            "inputs": {"finding": root["id"], "scheme": loc["scheme"], "port": loc["port"]}}
    assert run.execute(call, verified[0], verified[2], reader=run.replay_reader([call], ENGAGEMENT)).status == "done"
    (entry,) = replay_calls()
    _head, vouched = records.open(ENGAGEMENT).vouched_records(statuses=("done",), run_id="v1")
    (body,) = [b for _e, d, b in vouched if d["record"] == entry["data"]["record"]]
    assert len(body["responses"]) == 3
    got = verifier._append(ENGAGEMENT, root, entry, web.judge(root, body["responses"]), {})
    assert got.result == "reproduced"
    assert "replay_entries" not in got.entry["data"] and got.entry["data"]["replay_entry"] == entry["seq"]
    (after,) = [f for f in findings.collect(ENGAGEMENT) if f["id"] == root["id"]]
    assert after["status"] == "verified" and findings.problems(after) == []
    assert after["reproduce"]["replays"] == [{"chain_seq": entry["seq"], "run_id": "v1", "evidence_sha256": entry["data"]["evidence_sha256"], "sends": 3}]


@needs_opa
def test_a_request_the_gate_refuses_is_refused_once_and_does_not_pause_the_run(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # Each refusal counts toward the dispatcher's injection pause, so a request the gate refuses stops at its first call.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    real = gate.ask
    monkeypatch.setattr(run.gate, "ask", lambda call, sc, root=None, **k: gate.Decision(False, ["refused for this test"]) if call.get("tool") == "replay" else real(call, sc, root, **k))
    sent = answer(docker, monkeypatch, CLOSED)
    for n in (1, 2):
        # The same run id twice: the second run is refused by the gate again, and never as paused.
        assert verify(verified, "--finding", root["id"]) == 1
        assert sent == []
        assert [e["data"]["status"] for e in replay_calls()] == ["refused"] * n
        assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "injection_suspected"] == []
        # No first call finished, so the second dispatch never starts and each run issues one credential.
        assert issued() == n
        v = verdicts()[-1]
        d = v["data"]
        assert v["kind"] == "finding_replay_inconclusive" and d["replay_entry"] == replay_calls()[-1]["seq"] and d["replay_entries"] == [d["replay_entry"]]
        assert d["reason"].startswith("replay call 1 of 3 was refused, so it gave no replies to judge") and "refused for this test" in d["reason"]
    assert "paused" not in capsys.readouterr().err
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"


# --- what the first calls leave for the second and third --------------------------------------------------------------


def leads():
    """The finding id each request's calls name, by path."""
    groups, _skipped = verifier.plan(ENGAGEMENT)
    return {g.key[3]: g.findings[0]["id"] for g in groups}


def gate_refuses(monkeypatch, refused, **decision):
    """The gate refuses each replay call whose (finding, ordinal) is in `refused`, and asks the real gate for every other call."""
    real = gate.ask

    def ask(call, sc, root=None, **k):
        inputs = call.get("inputs") or {}
        if call.get("tool") == "replay" and (inputs.get("finding"), inputs.get("ordinal")) in refused:
            return gate.Decision(False, ["refused for this test"], **decision)
        return real(call, sc, root, **k)

    monkeypatch.setattr(run.gate, "ask", ask)


def kept(monkeypatch):
    """The reports knight verify gets back from verifier.verify, one per run."""
    real, got = verifier.verify, []
    monkeypatch.setattr(verifier, "verify", lambda *a, **k: got.append(real(*a, **k)) or got[-1])
    return got


def issued():
    return sum(e["kind"] == "credential_issue" for e in audit.entries(ENGAGEMENT))


def not_made(found, path, why):
    """Each verdict for a finding at `path` names call 2 as not made, for `why`, and cites the first call alone."""
    at = {f["id"] for f in found if f["location"]["path"] == path and f["standards"]["zap_plugin_id"] in (10038, 10098)}
    got = [e for e in verdicts() if e["data"]["finding"] in at]
    assert len(got) == len(at) > 0
    (first,) = of_request(replay_calls(), found[[f["id"] for f in found].index(min(at))])
    for e in got:
        d = e["data"]
        assert e["kind"] == "finding_replay_inconclusive" and d["met"] == []
        assert d["reason"].startswith("replay call 2 of 3 was not made, so it gave no replies to judge: ") and why in d["reason"]
        assert d["replay_entry"] is None and d["replay_entries"] == [first]


@needs_opa
def test_a_lane_a_decoy_stopped_among_the_first_calls_gets_no_second_or_third_call(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # The dispatcher's lane stop lasts one batch, so a second batch would start the lane again after a decoy.
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    gate_refuses(monkeypatch, {(lead[REQUESTS[1]], 1)}, stop_lane=True)
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    reports = kept(monkeypatch)
    assert verify(verified, "--workers", "1") == 1
    # The first request's first call ran before the decoy; nothing ran in the lane after it.
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(REQUESTS[0], "1")]
    # The report holds the calls that were made, one first call per request, and nothing for the calls that were not.
    (report,) = reports
    assert [r.call["inputs"]["ordinal"] for r in report.results] == [1] * len(REQUESTS) and report.paused is None
    calls = replay_calls()
    # The calls after the decoy were refused by the stopped lane before they reached the run loop, so only the decoy's has an entry.
    assert [e["data"]["status"] for e in calls] == ["done", "refused"]
    assert calls[1]["data"]["decoy"] is True
    assert [e["data"]["lane"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "lane_stopped"] == ["web"]
    not_made(found, REQUESTS[0], "a first call reached a flagged decoy and stopped its lane")
    assert issued() == 1
    after = findings.collect(ENGAGEMENT)
    assert {f["status"] for f in after} == {"candidate"}


@needs_opa
def test_refused_calls_split_over_the_first_and_later_calls_never_slip_under_the_pause(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # Two first calls refused, then two second calls: four refusals in one run, which one batch pauses at three. The
    # second calls never start once a first call is refused, so no refusal is counted where the first ones are not.
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    gate_refuses(monkeypatch, {(lead[REQUESTS[1]], 1), (lead[REQUESTS[2]], 1), (lead[REQUESTS[3]], 2), (lead[REQUESTS[4]], 2)})
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    assert verify(verified, "--workers", "1") == 1
    finished = [p for p in REQUESTS if p not in REQUESTS[1:3]]
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(p, "1") for p in finished]
    calls = replay_calls()
    assert len(calls) == len(REQUESTS) and sum(e["data"]["status"] == "refused" for e in calls) == 2
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "injection_suspected"] == []
    for path in finished:
        not_made(found, path, "2 of the first calls were refused")
    assert issued() == 1
    assert "ALERT" not in capsys.readouterr().err


@needs_opa
def test_a_run_three_refused_first_calls_paused_makes_no_second_call_and_issues_no_second_credential(verified, home, docker, idle_daemons, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    gate_refuses(monkeypatch, {(lead[p], 1) for p in REQUESTS[1:4]})
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    reports = kept(monkeypatch)
    capsys.readouterr()
    assert verify(verified, "--workers", "1") == 1
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(REQUESTS[0], "1")]
    (report,) = reports
    assert report.paused is not None and report.paused.startswith("run paused as likely injection")
    # One finished first call and the three the gate refused; the pause refused the rest before they reached the run loop.
    assert [e["data"]["status"] for e in replay_calls()] == ["done"] + ["refused"] * 3
    (paused,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "injection_suspected"]
    assert paused["data"]["run_ids"] == ["v1"] and len(paused["data"]["refusals"]) == 3
    # The report keeps the first calls' pause, so the command still raises the alert.
    assert "ALERT: run paused as likely injection" in capsys.readouterr().err
    not_made(found, REQUESTS[0], f"the first calls left the run paused: run v1 is paused: audit chain entry {paused['seq']} (injection_suspected)")
    assert issued() == 1


@needs_opa
def test_a_pause_the_report_holds_alone_still_holds_the_second_pass(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # The dispatcher's pause stands in its report even when the chain shows no pause for the run id, and it holds the
    # second pass with its own reason, never as the count of the refusals that tripped it.
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    gate_refuses(monkeypatch, {(lead[p], 1) for p in REQUESTS[1:4]})
    monkeypatch.setattr(run, "pause_refusal", lambda *a, **k: None)
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    assert verify(verified, "--workers", "1") == 1
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(REQUESTS[0], "1")]
    not_made(found, REQUESTS[0], "the first calls left the run paused (run paused as likely injection)")
    assert issued() == 1


@needs_opa
def test_a_halt_between_the_passes_starts_no_second_pass_and_issues_no_credential_on_the_halted_engagement(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # The kill switch lands once every first call has finished. The second pass never starts, so no credential is issued
    # on a halted engagement and no call is refused by the halt; each verdict names the halt as why call 2 was not made.
    found = scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    real = run.execute
    firsts = []

    def halt_after_the_last_first(call, *args, **kwargs):
        result = real(call, *args, **kwargs)
        if call["inputs"].get("ordinal") == 1:
            firsts.append(result.status)
            if len(firsts) == len(REQUESTS):
                audit.halt(ENGAGEMENT, "drill", "tester")
        return result

    monkeypatch.setattr(run, "execute", halt_after_the_last_first)
    assert verify(verified, "--workers", "1") == 3
    assert firsts == ["done"] * len(REQUESTS)
    assert sent == [("GET", path, "juice-shop.lab.test:3000") for path in REQUESTS]
    assert [e["data"]["status"] for e in replay_calls()] == ["done"] * len(REQUESTS)
    kinds = [e["kind"] for e in audit.entries(ENGAGEMENT)]
    (halt,) = [n for n, kind in enumerate(kinds) if kind == "halt"]
    assert kinds[halt + 1:] == ["finding_replay_inconclusive"] * 10
    assert issued() == 1
    for path in REQUESTS:
        not_made(found, path, f"engagement '{ENGAGEMENT}' was halted before the second pass")
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"candidate"}


@needs_opa
def test_a_halt_inside_the_first_pass_holds_the_second_and_names_the_halt(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # The first calls after the halt are refused as the run stopped, which neither the pause nor the credential counts:
    # the hold names the halt, never a count of refused calls.
    found = scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    real = run.execute

    def halt_after_the_first(call, *args, **kwargs):
        result = real(call, *args, **kwargs)
        if call["inputs"].get("ordinal") == 1 and not audit.halted(ENGAGEMENT):
            audit.halt(ENGAGEMENT, "drill", "tester")
        return result

    monkeypatch.setattr(run, "execute", halt_after_the_first)
    assert verify(verified, "--workers", "1") == 3
    assert sent == [("GET", REQUESTS[0], "juice-shop.lab.test:3000")]
    assert [e["data"]["status"] for e in replay_calls()] == ["done"]
    # The halt revoked the run credential too; the halt is named first.
    assert "credential_revoke" in [e["kind"] for e in audit.entries(ENGAGEMENT)]
    not_made(found, REQUESTS[0], f"engagement '{ENGAGEMENT}' was halted before the second pass")
    assert not any("of the first calls" in e["data"]["reason"] for e in verdicts())
    assert issued() == 1


@needs_opa
def test_a_credential_revoked_in_the_first_pass_with_no_refused_call_gets_no_second_credential(verified, home, docker, idle_daemons, monkeypatch, capsys):
    # A renewal revokes the first pass's credential (an owner's proof that stopped holding) while the last first call's
    # tool runs, past its stop checks: every first call finishes and none is refused, yet the run id stays paused, so
    # a second pass would only issue a fresh credential and have every call refused.
    found = scanned(verified, docker, monkeypatch)
    creds = []
    real_init = credential.RunCredential.__init__

    def init(self, *a, **k):
        real_init(self, *a, **k)
        creds.append(self)

    monkeypatch.setattr(credential.RunCredential, "__init__", init)
    firsts = []

    def before():
        firsts.append(1)
        if len(firsts) == len(REQUESTS) and len(creds) == 1:
            creds[0].revoke("the owner's proof stopped holding (renewal, for this test)")

    log = []
    answer(docker, monkeypatch, OPEN, before=before, log=log)
    assert verify(verified, "--workers", "1") == 1
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(p, "1") for p in REQUESTS]
    assert [e["data"]["status"] for e in replay_calls()] == ["done"] * len(REQUESTS)
    kinds = [e["kind"] for e in audit.entries(ENGAGEMENT)]
    assert issued() == 1 and kinds.index("credential_issue") < kinds.index("credential_revoke")
    (revoke,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "credential_revoke"]
    for path in REQUESTS:
        not_made(found, path, f"the first calls left the run paused: run v1 is paused: audit chain entry {revoke['seq']} (credential_revoke)")


@needs_opa
def test_one_counted_refused_first_call_holds_the_second_pass(verified, home, docker, idle_daemons, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    gate_refuses(monkeypatch, {(lead[REQUESTS[1]], 1)})
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    assert verify(verified, "--workers", "1") == 1
    finished = [p for p in REQUESTS if p != REQUESTS[1]]
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(p, "1") for p in finished]
    (refused,) = [e for e in replay_calls() if e["data"]["status"] == "refused"]
    assert failure.counted(refused["data"])
    for path in finished:
        not_made(found, path, "1 of the first calls was refused, and a second pass would count its refusals afresh")
    assert issued() == 1


@needs_opa
@pytest.mark.parametrize("mark", ["claim_refused", "family_untested"])
def test_a_first_call_refused_with_a_mark_the_credential_never_counts_leaves_the_second_pass_to_the_others(mark, verified, home, docker, idle_daemons, monkeypatch, capsys):
    # A policy refusal marked as a plan claim or an untested family: the run credential's renewal never counts it
    # (failure.counted reads the marks in its chain entry), so it holds nothing, and every other request gets its three calls.
    found = scanned(verified, docker, monkeypatch)
    lead = leads()
    chosen = (lead[REQUESTS[1]], 1)
    gate_refuses(monkeypatch, {chosen}, run_wide=True)
    real = run.write_record

    def marked(result, extra, *args, **kwargs):
        inputs = result.call.get("inputs") or {}
        if result.status == "refused" and (inputs.get("finding"), inputs.get("ordinal")) == chosen:
            extra[mark] = True
        return real(result, extra, *args, **kwargs)

    monkeypatch.setattr(run, "write_record", marked)
    log = []
    answer(docker, monkeypatch, OPEN, log=log)
    assert verify(verified, "--workers", "1") == 1
    finished = [p for p in REQUESTS if p != REQUESTS[1]]
    assert [(path, ordinal) for _method, path, _host, _sends, ordinal in log] == [(p, "1") for p in finished] + [(p, o) for p in finished for o in ("2", "3")]
    (refused,) = [e for e in replay_calls() if e["data"]["status"] == "refused"]
    assert refused["data"][mark] is True and refused["data"]["failure_class"] == "policy" and not failure.counted(refused["data"])
    assert issued() == 2
    paths = {f["id"]: f["location"]["path"] for f in found}
    got = verdicts()
    assert len(got) == 10
    for e in got:
        if paths[e["data"]["finding"]] == REQUESTS[1]:
            assert e["kind"] == "finding_replay_inconclusive" and e["data"]["reason"].startswith("replay call 1 of 3 was refused")
        else:
            assert e["kind"] == "finding_replayed" and len(e["data"]["replay_entries"]) == 3


# --- a replay of exploit work: ZAP's active scan, signed per call -------------------------------------------------------

# A ZAP active scan report on Juice Shop with one SQL injection alert, raised on the server error the request it names got,
# with the reply's status line as its evidence, as rule 40018 of the lab-1 policy raised it on the lab.
ACTIVE_REPORT = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "http://juice-shop.lab.test:3000/rest/products/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


def active_scanned():
    """A finished ZAP active scan of Juice Shop, its record written and its call entry appended as the run loop does; the
    SQL injection candidate the chain then vouches for."""
    raw = json.dumps(ACTIVE_REPORT).encode()
    alerts = [{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    call = {**ZAP_SCAN, "run_id": "za", "profile": "active", "inputs": {**ZAP_SCAN["inputs"], "scan_minutes": 1, "policy": "lab-1"}}
    run.write_record(run.Result("done", {**call, "resolved_address": "172.18.0.2"}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active"]
    assert f["location"]["path"] == "/rest/products/search?q=%27%28" and f["status"] == "candidate"
    return f


# The same active scan, on an https origin (port 443): replay.active cannot verify it, its own distinct finding.
ACTIVE_REPORT_HTTPS = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "https://juice-shop.lab.test:443", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "https://juice-shop.lab.test:443/rest/user/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


def active_scanned_http_and_https():
    """Two finished ZAP active scans of the same host: one on http port 3000, one on https port 443, each its own
    candidate. Returns (http finding, https finding)."""
    for report, origin, rid in ((ACTIVE_REPORT, {"scheme": "http", "port": 3000}, "za"),
                                (ACTIVE_REPORT_HTTPS, {"scheme": "https", "port": 443}, "zb")):
        raw = json.dumps(report).encode()
        alerts = [{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
        call = {**ZAP_SCAN, "run_id": rid, "profile": "active",
                "inputs": {**ZAP_SCAN["inputs"], "scheme": origin["scheme"], "port": origin["port"], "scan_minutes": 1, "policy": "lab-1"}}
        run.write_record(run.Result("done", {**call, "resolved_address": "172.18.0.2"}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": origin})
    actives = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active"]
    http = [f for f in actives if f["location"]["scheme"] == "http"]
    https = [f for f in actives if f["location"]["scheme"] == "https"]
    assert len(http) == 1 and len(https) == 1 and https[0]["status"] == "candidate"
    return http[0], https[0]


def approve_each(verified, calls, approvals, tmp_path):
    """knight approve --call for each call file in `calls`, each approval written under the same name in `approvals`."""
    approvals.mkdir()
    for path in sorted(calls.iterdir()):
        assert cli.main(["approve", "--scope", str(verified[3]), "--key", str(verified[1]), "--pub", str(verified[2]), "--call", str(path),
                         "--out", str(approvals / path.name)]) == 0


@needs_opa
def test_an_exploit_source_group_without_approvals_is_skipped_with_its_reason(verified, home, docker, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    # The table judges the finding, and only the signature it lacks keeps its request from being resent.
    assert web.replayable(f) is None
    sent = answer(docker, monkeypatch, OPEN)
    assert verify(verified, "--dry-run") == 0
    said = capsys.readouterr().out
    reason = f"skip {f['id']}: found by zap/active, exploit class work, so it needs a signed approval for each of its three replay calls"
    assert reason in said and f["location"]["path"] not in said.replace(reason, "")
    assert verify(verified, "--workers", "1") == 0
    out = capsys.readouterr().out
    assert reason in out and "10 reproduced, 0 not reproduced, 0 inconclusive" in out
    # The baseline's requests are replayed as before; the active finding's request is never sent, and no entry names it.
    assert sorted({path for _method, path, _host in sent}) == sorted(REQUESTS)
    assert not [e for e in replay_calls() if e["data"]["replay_of"]["finding"] == f["id"]]
    assert f["id"] not in {e["data"]["finding"] for e in verdicts()}
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == "candidate"


@needs_opa
def test_emit_calls_writes_the_three_calls_a_replay_approval_signs(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    sent = answer(docker, monkeypatch, OPEN)
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    # Only the exploit-source group gets call files, and nothing is sent or written to the chain.
    assert sent == [] and replay_calls() == [] and verdicts() == []
    names = [f"{f['id']}-{n}.json" for n in (1, 2, 3)]
    assert sorted(p.name for p in calls.iterdir()) == names
    out = capsys.readouterr().out
    assert all(str(calls / name) in out for name in names)
    # A plain --emit-calls that wrote files keeps its own next step,
    # not the retest's command.
    assert out.splitlines()[-1] == ("sign each with knight approve --call, keep each approval under its call file's name, then run "
                                    "knight verify --run-id v1 --approvals <folder>")
    assert "--ttl" not in out  # said of the cloud's reads alone, which may take ten minutes each
    filed = [json.loads((calls / name).read_text()) for name in names]
    for n, doc in enumerate(filed, 1):
        assert {k: v for k, v in doc.items() if k != "args_sha256"} == {
            "engagement": ENGAGEMENT, "run_id": "v1", "lane": "web", "tool": "replay", "profile": "active", "target": "juice-shop.lab.test",
            "inputs": {"finding": f["id"], "scheme": "http", "port": 3000, "sends": 1, "ordinal": n} | ({"controls": 1} if n == 1 else {})}
    # Each file holds the argument hash the harness takes for its call, as knight approve --call wants it.
    built = [run.execute({k: v for k, v in doc.items() if k != "args_sha256"}, verified[0], verified[2], dry_run=True) for doc in filed]
    assert [b.status for b in built] == ["dry_run"] * 3
    assert [doc["args_sha256"] for doc in filed] == [b.call["args_sha256"] for b in built]
    # knight approve --call signs each, and each approval holds for its call as the harness builds it, and for no other.
    approvals = tmp_path / "approvals"
    approve_each(verified, calls, approvals, tmp_path)
    assert {(b.call["replay_of"]["tool"], b.call["replay_of"]["profile"]) for b in built} == {("zap", "active")}
    signed = [json.loads((approvals / name).read_text()) for name in names]
    assert len({s["args_sha256"] for s in signed}) == 3
    for n, s in enumerate(signed):
        assert approval.verify(s, built[n].call, "operator-1", verified[2])["signature_verified"] is True
        with pytest.raises(approval.ApprovalError, match="args_sha256"):
            approval.verify(s, built[(n + 1) % 3].call, "operator-1", verified[2])


@needs_opa
def test_emit_calls_records_an_https_active_finding_inconclusive_and_still_emits_the_http_one(verified, home, docker, monkeypatch, tmp_path, capsys):
    # One https active-scan finding must not stop knight verify --emit-calls for the
    # whole engagement. replay.active cannot verify https, so that finding is recorded inconclusive with the fixed
    # reason and the http finding's calls are still emitted. Fails first: pre-fix emit_calls raises on the https call.
    scanned(verified, docker, monkeypatch)
    http_f, https_f = active_scanned_http_and_https()
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    # The http finding's three calls are written; the https finding gets none.
    assert sorted(p.name for p in calls.iterdir()) == [f"{http_f['id']}-{n}.json" for n in (1, 2, 3)]
    # The https finding is recorded inconclusive with its fixed reason, where the report reader sees it; the http one
    # is not recorded here (it is approved and verified later).
    recorded = {e["data"]["finding"]: e["data"] for e in verdicts()}
    assert http_f["id"] not in recorded
    assert recorded[https_f["id"]]["result"] == "inconclusive"
    assert "no trust source for an https certificate" in recorded[https_f["id"]]["reason"]
    assert https_f["id"] in capsys.readouterr().out
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[https_f["id"]] == "candidate"


@needs_opa
def test_emit_calls_says_what_became_of_a_verdict_it_could_not_write(verified, home, docker, monkeypatch, tmp_path, capsys):
    """Failed before: the line said inconclusive whatever _append answered, and the drops the listing sets aside were not
    handed on, so none was written over."""
    scanned(verified, docker, monkeypatch)
    _http, https_f = active_scanned_http_and_https()
    handed, listing, real = [], [], verifier._listed

    def listed(*a, **k):
        listing.append(k.get("resumed"))
        return real(*a, **k)

    def refused(engagement, f, *a, **k):
        handed.append(k.get("resumed"))
        return verifier.Outcome(f["id"], "unrecorded", "a verdict already moved it")

    monkeypatch.setattr(verifier, "_listed", listed)
    monkeypatch.setattr(verifier, "_append", refused)
    capsys.readouterr()
    assert verify(verified, "--emit-calls", str(tmp_path / "calls")) == 0
    out = capsys.readouterr().out
    assert f"record {https_f['id']} unrecorded, not emitted: a verdict already moved it" in out and f"{https_f['id']} inconclusive" not in out
    assert len(handed) == 1 and handed[0] is not None and handed[0] is listing[-1]


@needs_opa
def test_each_replay_call_carries_the_approval_for_its_ordinal(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    seen = []

    def execute_many(calls, *args, **kwargs):
        # What the verifier hands the dispatcher, read here; each call is answered done with no record, so it is not judged.
        seen.extend(calls)
        return dispatch.Results(run.Result("done", dict(c)) for c in calls)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    mine = [c for c in seen if c["inputs"]["finding"] == f["id"]]
    assert [c["inputs"]["ordinal"] for c in mine] == [1, 2, 3]
    for c in mine:
        assert c["approval"] == json.loads((approvals / f"{f['id']}-{c['inputs']['ordinal']}.json").read_text())
    # Every other call, a replay of the baseline's scan work, carries none.
    others = [c for c in seen if c["inputs"]["finding"] != f["id"]]
    assert len(others) == 3 * len(REQUESTS) and not [c for c in others if "approval" in c]


# --- Rule 40018 is verified only when a neutral control send lacks the marker ---------------------
# The row read one word in the reply, so a page that shows SQLITE_ERROR to every request verified the finding. The first
# replay call of the request now asks for one control send, the same request with the attacked parameter left empty, signed
# in its argument hash, and the verdict needs that reply without the marker. This test failed before the fix.

CONTROL_PATH = "/rest/products/search?q="


@needs_opa
@pytest.mark.parametrize("page", ["attacked", "static"])
def test_an_active_finding_is_verified_only_when_its_control_send_lacks_the_marker(verified, home, docker, monkeypatch, tmp_path, page):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    tails = []

    def execute_many(calls, *args, **kwargs):
        # Exploit class work runs only on knight-net, which no unit test has, so each call is built as the run loop builds
        # it (a dry run gives its argv and replay_of), answered as the replay tool would answer that argv, and recorded.
        results = []
        for c in calls:
            dry = run.execute({k: v for k, v in c.items() if k != "approval"}, verified[0], verified[2], dry_run=True)
            assert dry.status == "dry_run", dry.reasons
            tail = dry.argv
            tails.append(tail)
            method, path, host, sends = (tail[tail.index(flag) + 1] for flag in ("--method", "--path", "--host-header", "--sends"))
            # The search answers a lone quote with the database's error; a static page shows the word to every request.
            attacked = path == f["location"]["path"]
            body = b"SQLITE_ERROR" if attacked else b"[]"
            lines = [{"send": n, "request_sha256": findings.request_bytes(method, path, host)[1], "status": 500 if attacked else 200, "headers": OPEN,
                      "body_b64": base64.b64encode(body).decode(), "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"}
                     for n in range(1, int(sends) + 1)]
            if "--controls" in tail:
                control = tail[tail.index("--control-path") + 1]
                lines.append({"send": int(sends) + 1, "control": True, "request_sha256": findings.request_bytes(method, control, host)[1], "status": 200,
                              "headers": OPEN, "body_b64": base64.b64encode(b"SQLITE_ERROR" if page == "static" else b"[]").decode(),
                              "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"})
            out = b"".join(json.dumps(x).encode() + b"\n" for x in lines)
            responses = parse.replay_v1(out)
            bound = dry.call["replay_of"]
            # The run loop's own check of each send's printed hash against the requests it built holds.
            assert run.replayed_otherwise(responses, bound["request_sha256"], bound.get("control_sha256")) == []
            result = run.Result("done", {**dry.call, "resolved_address": "172.18.0.2"}, argv=dry.argv, evidence_sha256=run.store_evidence(ENGAGEMENT, out), exit_code=0, responses=responses)
            result.record = run.write_record(result, {"origin": {"scheme": "http", "port": 3000}})
            results.append(result)
        return dispatch.Results(results)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    mine = [t for t in tails if t[t.index("--path") + 1] == f["location"]["path"]]
    # Only the first of the request's three calls carries the control send, and every baseline replay carries none.
    assert [(t[t.index("--ordinal") + 1], "--controls" in t) for t in mine] == [("1", True), ("2", False), ("3", False)]
    assert mine[0][-4:] == ["--controls", "1", "--control-path", CONTROL_PATH]
    assert not [t for t in tails if t not in mine and "--controls" in t]
    # The call entry binds the control request the harness built, and the approval signed the argument hash that carries it.
    entries = [e for e in replay_calls() if e["data"]["replay_of"]["finding"] == f["id"]]
    assert [e["data"]["status"] for e in entries] == ["done"] * 3
    _, control_sha256 = findings.request_bytes("GET", CONTROL_PATH, "juice-shop.lab.test:3000")
    assert [e["data"]["replay_of"].get("control_sha256") for e in entries] == [control_sha256, None, None]
    assert entries[0]["data"]["args_sha256"] == json.loads((approvals / f"{f['id']}-1.json").read_text())["args_sha256"]
    (v,) = [e for e in verdicts() if e["data"]["finding"] == f["id"]]
    status = {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]]
    if page == "attacked":
        assert (v["kind"], status) == ("finding_replayed", "verified")
        assert v["data"]["reason"] == "all 3 replies met every criterion, and the control send without the attack value held no marker of the row"
    else:
        assert (v["kind"], status) == ("finding_replay_inconclusive", "candidate")
        assert "control send without the attack value held the marker too" in v["data"]["reason"]
    assert v["data"]["met"] == [True, True, True]


# --- knight verify --allow-rootful -----------------------------------
# A replay of exploit work on CI's stand-in needs the operator's rootful override, as exploit work does on any rootful
# daemon (tests/test_run.py), and knight verify had no way to give one. This test failed before its fix.


@needs_opa
@pytest.mark.parametrize("given", [False, True])
def test_knight_verify_hands_allow_rootful_to_every_replay_call(verified, home, docker, monkeypatch, tmp_path, given):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    handed = []

    def execute_many(calls, *args, **kwargs):
        # Each call is answered done with no record, so it is not judged; what matters is what the dispatcher was handed.
        handed.append((len(calls), kwargs.get("allow_rootful")))
        return dispatch.Results(run.Result("done", dict(c)) for c in calls)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    verify(verified, "--workers", "1", "--approvals", str(approvals), *(("--allow-rootful",) if given else ()))
    assert handed and {rootful for _n, rootful in handed} == {given}
    assert sum(n for n, _rootful in handed) == 3 * (len(REQUESTS) + 1) and f["id"]


# --- knight gate check of a replay call ------------------------------
# knight gate check kept the call file's replay_of and never filled the harness's, so a call file knight verify
# --emit-calls wrote (which holds none) was refused for a replay of unnamed work whatever approval came with it, and one
# that named the baseline's scan work in its own replay_of printed allow with no approval. This test failed before its fix.


def net_lab(verified, tmp_path):
    """The lab scope with web_daemon knight-net, signed with the operator key of `verified`; its path."""
    doc = yaml.safe_load(verified[3].read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    path = tmp_path / "net.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, verified[1])
    return path


@needs_opa
def test_gate_check_names_the_replayed_work_as_the_harness_does_and_never_the_call_files(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    net = net_lab(verified, tmp_path)
    approvals.mkdir()
    first = calls / f"{f['id']}-1.json"
    assert cli.main(["approve", "--scope", str(net), "--key", str(verified[1]), "--pub", str(verified[2]), "--call", str(first), "--out", str(approvals / first.name)]) == 0
    capsys.readouterr()
    reason = "a replay of zap/active is exploit class work and needs its own signed approval: knight approve --call for this replay; a standing approval never covers it"

    def check(path, *extra):
        code = cli.main(["gate", "check", "--scope", str(net), "--pub", str(verified[2]), "--call", str(path), *extra])
        return code, capsys.readouterr().out

    # The call file as knight verify wrote it: the replayed work is the finding's, zap/active, and only a signature clears it.
    code, out = check(first)
    assert code == 2 and reason in out and "unnamed work" not in out
    code, out = check(first, "--approval", str(approvals / first.name))
    assert code == 0 and out.startswith("allow")
    # A replay_of the call file writes for itself, naming the baseline's scan work, is discarded as knight run discards it.
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps({**json.loads(first.read_text()), "replay_of": {"tool": "zap", "profile": "baseline", "finding": f["id"]}}))
    code, out = check(forged)
    assert code == 2 and reason in out
    # A call whose finding the chain does not vouch for is refused with the harness's reason, as knight run refuses it.
    missing = tmp_path / "missing.json"
    missing.write_text(json.dumps({**json.loads(first.read_text()), "inputs": {**json.loads(first.read_text())["inputs"], "finding": "F-nosuch"}}))
    doc = json.loads(missing.read_text())
    doc.pop("args_sha256")
    missing.write_text(json.dumps(doc))
    code, out = check(missing)
    assert code == 2 and out.startswith("refuse") and "F-nosuch" in out and reason not in out


# --- A bad home seccomp folder spends no replay approval under knight verify -----------
# Every replay names sandbox/seccomp/replay.json, and Docker.run checked the home seccomp folder only when it built the tool's
# argv, after the call's commit: under knight verify --approvals the first call of an exploit group spent its signed
# approval and was recorded infra_transient with nothing sent. The test below failed before the fix: the first call's
# start was in the chain and its approval nonce spent. The replays run on knight-net through Docker.run itself, on the
# docker fixture's fake command line, as CI's stand-in runs them (tests/test_run.py, the rootful override).


@needs_opa
def test_a_home_seccomp_folder_open_to_others_spends_no_replay_approval_under_knight_verify(verified, home, docker, monkeypatch, tmp_path):
    import conftest
    from test_run import _ci_marker, _net_rows

    from knight import daemons

    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    net = net_lab(verified, tmp_path)
    approvals.mkdir()
    for path in sorted(calls.iterdir()):
        assert cli.main(["approve", "--scope", str(net), "--key", str(verified[1]), "--pub", str(verified[2]), "--call", str(path),
                         "--out", str(approvals / path.name)]) == 0
    nonces = [json.loads(p.read_text())["nonce"] for p in sorted(approvals.iterdir())]
    # knight-net's socket under a LIMA_HOME of the test's own, on CI's stand-in, so the replays run on Docker.run.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    monkeypatch.setattr(daemons, "knight_net", conftest.REAL_KNIGHT_NET)
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    _net_rows(monkeypatch, macos=False)
    _ci_marker(monkeypatch, tmp_path, "root")
    # knight-net's daemon says it is not Docker Desktop's, as its reply does on the stand-in.
    monkeypatch.setattr(container.Docker, "identity", lambda self: {**conftest.TEST_IDENTITY, "name": self.daemon.name, "host": self.daemon.host, "desktop": False})
    folder = home / "seccomp"
    folder.mkdir(mode=0o700)
    folder.chmod(0o755)
    sent = answer(docker, monkeypatch, OPEN)
    starts = [e["seq"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call_started"]
    cli.main(["verify", ENGAGEMENT, "--scope", str(net), "--pub", str(verified[2]), "--run-id", "v1", "--approvals", str(approvals),
              "--allow-rootful", "--finding", f["id"], "--workers", "1"])
    # The group's first call is refused before its commit, so nothing is sent, no start is written and no approval spent.
    assert sent == [] and [e["seq"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call_started"] == starts
    assert not [s for s in approval.spends(audit.read(ENGAGEMENT)) if s["data"]["nonce"] in nonces]
    ledger = approval.Ledger(approval.default_ledger())
    assert not [n for n in nonces if ledger.is_spent(n)]
    ledger.close()
    (entry,) = [e for e in replay_calls() if e["data"]["replay_of"]["finding"] == f["id"]]
    assert (entry["data"]["status"], entry["data"]["failure_class"], entry["data"]["start_entry"]) == ("failed", failure.INFRA_FATAL, None)
    # The entry writes the machine's places as fixed words.
    assert entry["data"]["reasons"] == [paths.unplaced(f"the seccomp folder {folder} in the Knight home must be a folder of user {os.geteuid()} "
                                                       f"that no one else can open; it has mode drwxr-xr-x and owner uid {os.geteuid()}, so "
                                                       "nothing was run")]
    assert verdicts()[-1]["kind"] == "finding_replay_inconclusive"


# --- A lane with a replay hook and no web location fields is refused by name ---------------------

# The finding of the second row below: a candidate that its lane's hook calls replayable, with no location.
ZZ_ID = "F-" + "0" * 23 + "1"


def zz_candidates(monkeypatch, location):
    """Install a second row, lane zz, a copy of the web row whose replayable hook replays every finding, and let
    findings.collect list one candidate of it, with `location` when that is not None. No real lane is ever named zz."""
    monkeypatch.setitem(findings.LANES, "zz", dataclasses.replace(findings.LANES["web"], name="zz", replayable=lambda f: None))
    f = {"id": ZZ_ID, "lane": "zz", "status": "candidate", **({"location": location} if location is not None else {})}
    monkeypatch.setattr(findings, "collect", lambda engagement, **kw: [f])


WEB_LOCATION = {"url": "http://example.com/", "scheme": "http", "host": "example.com", "port": 80, "path": "/", "path_truncated": False,
                "method": "GET", "param": None}


@pytest.mark.parametrize("location", [
    None,
    {},
    {k: v for k, v in WEB_LOCATION.items() if k != "param"},
    {**WEB_LOCATION, "port": "80"},
    {**WEB_LOCATION, "port": True},
    {**WEB_LOCATION, "host": None},
    "http://example.com/",
], ids=["none", "empty", "no-param", "port-text", "port-bool", "host-null", "text"])
def test_knight_verify_refuses_by_name_a_finding_whose_lane_has_a_replay_hook_but_no_web_location_fields(location, home, monkeypatch):
    # The hook says the finding is replayable, and its lane gives it none of the fields plan groups by, or one of the
    # wrong type: the refusal names the lane and the finding and quotes no field's value.
    zz_candidates(monkeypatch, location)
    with pytest.raises(verifier.VerifierError) as err:
        verifier.plan(ENGAGEMENT)
    assert str(err.value) == (f"finding {ZZ_ID} of lane 'zz' is not replayed: the lane's findings lack the location fields knight verify "
                              "groups and replays by (scheme, host, port, method, path and param)")


@needs_opa
def test_a_web_candidate_is_planned_as_before_the_location_check(verified, home, docker, monkeypatch):
    # Every replayable web finding holds each field with its type, param null or text, so the groups are the ones the
    # request alone gives, in the order of each one's lowest finding id, and the skips are the hook's.
    found = scanned(verified, docker, monkeypatch)
    groups, skipped = verifier.plan(ENGAGEMENT)
    replayable = sorted((f for f in found if web.replayable(f) is None), key=lambda f: f["id"])
    by_key = {}
    for f in replayable:
        loc = f["location"]
        by_key.setdefault((loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"]), []).append(f["id"])
    assert [(g.key, [f["id"] for f in g.findings]) for g in groups] == sorted(by_key.items(), key=lambda kv: kv[1][0])
    assert [g.key[3] for g in groups] == REQUESTS
    assert [g.url for g in groups] == [f"http://juice-shop.lab.test:3000{path}" for path in REQUESTS]
    assert sorted((f["id"], why) for f, why in skipped) == sorted((f["id"], web.replayable(f)) for f in found if web.replayable(f) is not None)


# --- knight verify judges no lane but web until a second lane brings its own judge ---------------------

# The words knight verify refuses a candidate of a lane with a replay hook in, until that lane brings its own judge.
NO_JUDGE = ("finding {fid} of lane {lane!r} is not judged: knight verify judges a lane's findings only with that lane's own judge "
            "and criteria table, and lane {lane!r} brings none of its own")


def zz_hooked(monkeypatch, part="web"):
    """Install a second row, lane zz, with its own record field, its own replay call and a hook that replays every finding, and add one zz
    candidate at the Juice Shop root to the findings the chain vouches for. No real lane is ever named zz. Its verify part is web's,
    or none when `part` is "none"."""
    row = dataclasses.replace(findings.LANES["web"], name="zz", field="zz_alerts", replay_call=("zz", "replay", "request"), replayable=lambda f: None)
    if part == "none":
        row = dataclasses.replace(row, verify=None)
    monkeypatch.setitem(findings.LANES, "zz", row)
    loc = {"url": "http://juice-shop.lab.test:3000/", "scheme": "http", "host": "juice-shop.lab.test", "port": 3000, "path": "/",
           "path_truncated": False, "method": "GET", "param": None}
    zz = {"id": ZZ_ID, "lane": "zz", "status": "candidate", "location": loc}
    real = findings.collect
    monkeypatch.setattr(findings, "collect", lambda engagement, *args, **kw: [*real(engagement, *args, **kw), zz])
    return zz


# A hooked row with no verify part at all is refused by the same words. The
# "none" case failed against its mutant in a scratch copy, with `row.verify is None or` taken out of verifier._part:
# knight verify raised AttributeError on the row's missing part.
@needs_opa
@pytest.mark.parametrize("part", ["web", "none"])
def test_knight_verify_refuses_by_name_a_candidate_of_a_hooked_lane_other_than_web_before_any_call(part, verified, home, docker, monkeypatch, capsys):
    # Web's judge, criteria table and sends are the only ones knight verify has, so a hooked zz candidate would be
    # judged by them and its verdict would carry web's table hash. It is refused by name, and nothing is replayed.
    scanned(verified, docker, monkeypatch)
    zz_hooked(monkeypatch, part)
    judged = []
    monkeypatch.setattr(web, "judge_replays", lambda f, replies: judged.append(f["id"]) or web.Verdict("reproduced", [], [], "judged"))
    sent = answer(docker, monkeypatch, OPEN)
    before = len(audit.entries(ENGAGEMENT))
    want = NO_JUDGE.format(fid=ZZ_ID, lane="zz")
    with pytest.raises(verifier.VerifierError) as err:
        verifier.verify(ENGAGEMENT, "v1", verified[0], verified[2], dry_run=True)
    assert str(err.value) == want
    capsys.readouterr()
    assert verify(verified, "--workers", "1") == 2
    assert capsys.readouterr().err == f"refuse: {want}\n"
    assert sent == [] and judged == []
    assert len(audit.entries(ENGAGEMENT)) == before and verdicts() == []


# --- The two places the port refuses another lane ----------- Knight asks NO_JUDGE
# (verifier._judged) in emit_calls and before _signed in verify. A mutant without the first, and
# one with _signed before it, each passed every test before these two.

# The found_by a zz candidate carries, so the refusal holds whatever work the other lane names, an exploit class one too.
ZZ_SOURCES = {"no found_by": None, "baseline": {"lane": "zz", "tool": "zap", "profile": "baseline", "parser": "zap_json_v1"},
              "active": {"lane": "zz", "tool": "zap", "profile": "active", "parser": "zap_json_v1"},
              "unknown tool": {"lane": "zz", "tool": "nosuch", "profile": "x", "parser": "p"}, "empty": {}}


def zz_found_by(monkeypatch, found_by):
    """zz_hooked, with the zz candidate carrying `found_by` when it is not None."""
    zz = zz_hooked(monkeypatch)
    if found_by is not None:
        zz["found_by"] = found_by
    return zz


@needs_opa
@pytest.mark.parametrize("source", list(ZZ_SOURCES))
def test_emit_calls_refuses_a_hooked_candidate_of_another_lane_by_name_and_writes_no_file(source, verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    active_scanned()
    zz_found_by(monkeypatch, ZZ_SOURCES[source])
    sent = answer(docker, monkeypatch, OPEN)
    before = len(audit.entries(ENGAGEMENT))
    calls = tmp_path / "calls"
    capsys.readouterr()
    assert verify(verified, "--emit-calls", str(calls)) == 2
    assert capsys.readouterr().err == f"refuse: {NO_JUDGE.format(fid=ZZ_ID, lane='zz')}\n"
    # Not even the active scan's own web calls are written: the refusal comes before any file.
    assert not calls.exists() and sent == [] and len(audit.entries(ENGAGEMENT)) == before


@needs_opa
@pytest.mark.parametrize("source", ["no found_by", "active"])
def test_verify_with_approvals_refuses_a_hooked_candidate_of_another_lane_before_it_reads_an_approval(source, verified, home, docker, monkeypatch, tmp_path,
                                                                                                    capsys):
    scanned(verified, docker, monkeypatch)
    active_scanned()
    zz_found_by(monkeypatch, ZZ_SOURCES[source])
    read = []
    real = approval.load_json
    monkeypatch.setattr(approval, "load_json", lambda *a, **k: read.append(str(a[0])) or real(*a, **k))
    sent = answer(docker, monkeypatch, OPEN)
    before = len(audit.entries(ENGAGEMENT))
    capsys.readouterr()
    assert verify(verified, "--approvals", str(tmp_path / "nowhere"), "--workers", "1") == 2
    assert capsys.readouterr().err == f"refuse: {NO_JUDGE.format(fid=ZZ_ID, lane='zz')}\n"
    assert read == [] and sent == [] and len(audit.entries(ENGAGEMENT)) == before


def laneless():
    """A candidate with the web location fields and no lane key."""
    return {"id": ZZ_ID, "status": "candidate", "location": dict(WEB_LOCATION)}


@pytest.mark.parametrize("site", ["plan", "group-calls", "append", "moved-problem"])
def test_knight_verify_refuses_by_name_a_finding_with_no_lane_key(site, home, monkeypatch):
    # With a second row zz installed, a finding that has no lane key at all reaches each place that asks its row: each
    # gives the lane table's named refusal for lane None, never a bare KeyError.
    zz_candidates(monkeypatch, WEB_LOCATION)
    f = laneless()
    monkeypatch.setattr(findings, "collect", lambda engagement, **kw: [f])
    key = ("http", 80, "GET", "/", "example.com")
    verdict = web.Verdict("reproduced", [], [], "x")
    data = {"result": "reproduced", "request": {}, "criteria": [], "run_id": "v1", "evidence_sha256": None, "reason": "x"}
    run_site = {
        "plan": lambda: verifier.plan(ENGAGEMENT),
        "group-calls": lambda: verifier.Group(key, [f]).calls(ENGAGEMENT, "v1"),
        "append": lambda: verifier._append(ENGAGEMENT, f, None, verdict, {}),
        "moved-problem": lambda: verifier._moved_problem(f, data, 0, []),
    }[site]
    with pytest.raises(findings.FindingError) as err:
        run_site()
    assert str(err.value) == f"finding {ZZ_ID} is of lane None, which the lane table does not hold, so Knight lists no finding of it"


# --- knight verify takes a second inventory of an mcp finding ---------------------------------------------
# The mcp row brings its own judge (verify/mcp.py), criteria table hash and call shape (findings.Lane.verify), so knight
# verify plans one more mcp-scan inspect call of each server, makes it through dispatch.execute_many as any call, and
# appends one verdict per finding on that server, in the web verdict kinds. Each test below failed before its fix: the
# mcp row had no hook, so knight verify skipped every mcp candidate (NO_HOOK) and the chain held no mcp verdict.

def mcp_scope(verified):
    """The signed scope as knight verify reads it, with ledgerline's entry (test_run.MCP_SERVER) added."""
    from test_run import MCP_SERVER

    return dict(verified[0], mcp_servers=[MCP_SERVER])


def inventoried(verified, monkeypatch, run_id="m1", tools=None):
    """An mcp-scan inspect of ledgerline through the run loop (test_report.mcp_scan_through_the_run_loop); the mcp
    candidate the chain then vouches for."""
    from test_report import mcp_scan_through_the_run_loop

    mcp_scan_through_the_run_loop(verified, monkeypatch, run_id, tools)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "mcp"]
    return f


def second_look(monkeypatch, tools=None, answer=None, ask=None):
    """Answer knight verify's second inspect call with inspect's output of `tools` (the real server's fresh tools/list
    by default) or with `answer`, behind a gate that answers as `ask` does (every call allowed by default). The runs
    the fake backend answered, and the calls the gate was asked about, in order."""
    import fakebackend
    import test_verify_mcp as mcp_lab
    from test_parse import as_server, inspect
    from test_report import at_ledgerline

    asked = []

    def gate_ask(call, s, *args, **kwargs):
        asked.append(dict(call))
        return ask(call) if ask is not None else run.gate.Decision(True, [])

    monkeypatch.setattr(run.gate, "ask", gate_ask)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    output = at_ledgerline(inspect(as_server(mcp_lab.fresh_tools() if tools is None else tools)))
    runs = []
    fake.answers["mcp-scan.inspect"] = lambda r: runs.append(r) or (answer if answer is not None else output)
    return runs, asked


def mcp_calls(run_id):
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "mcp-scan" and e["data"]["run_id"] == run_id]


def test_an_mcp_candidate_is_no_longer_skipped_as_one_the_table_cannot_judge(verified, home, monkeypatch):
    f = inventoried(verified, monkeypatch)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and [[g["id"] for g in group.findings] for group in groups] == [[f["id"]]]
    # One second inspect call of the finding's server: its target and port from the finding's location. The caller sets
    # no mcp_server and names no finding; the harness sets the server from the signed scope as for any call.
    assert groups[0].calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect",
                                                 "target": "juice-shop.lab.test", "inputs": {"port": 8080}}]
    # The row brings its own judge, so knight verify no longer refuses the lane by name.
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], dry_run=True)
    assert [g.key for g in report.groups] == [("http", 8080, "POST", "/mcp", "juice-shop.lab.test")] and report.skipped == []


def test_knight_verify_runs_the_second_inventory_and_appends_a_verdict_that_cites_both_calls(verified, home, monkeypatch):
    from knight.verify import mcp

    f = inventoried(verified, monkeypatch)
    (first,) = mcp_calls("m1")
    runs, asked = second_look(monkeypatch)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    # One second call, through the gate and the run loop as any call, and the harness set its server from the scope.
    # The gate is asked twice for one call, before and after the name resolves (run.py), and never asked to set a server.
    assert len(runs) == 1 and {c["run_id"] for c in asked} == {"v1"} and {c["mcp_server"] for c in asked} == {"ledgerline"}
    (second,) = mcp_calls("v1")
    assert second["data"]["status"] == "done"
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "reproduced")
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replayed" and d["finding"] == f["id"] and d["by"] == findings.VERIFIER
    # The verdict cites the finding's source entries and the second call's entry, with the second call's record.
    assert (d["source_entries"], d["replay_entry"], d["replay_entries"]) == ([first["seq"]], second["seq"], [second["seq"]])
    assert (d["run_id"], d["record"], d["evidence_sha256"]) == ("v1", second["data"]["record"], second["data"]["evidence_sha256"])
    # It records the finding as it stood before the second call, the second inventory's hashes and signals, and the
    # mcp row's table hash, never web's.
    assert (d["first_description_sha256s"], d["first_signals"]) == (f["standards"]["description_sha256s"], f["severity"]["signals"])
    assert (d["present"], d["description_sha256s"], d["signals"], d["changed"]) == (True, f["standards"]["description_sha256s"], f["severity"]["signals"], [])
    assert d["table_sha256"] == mcp.table().sha256 != web.table().sha256
    assert "request" not in d and "criteria" not in d
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "verified" and findings.problems(after) == []
    body = records.open(ENGAGEMENT).read_record(second["data"])
    want = findings.reproduce_mcp(f, mcp.judge(f, body["inventory"]), {"run_id": "v1", "chain_seq": second["seq"], "evidence_sha256": second["data"]["evidence_sha256"]})
    assert after["reproduce"] == want
    assert (after["verification"]["result"], after["verification"]["chain_seq"]) == ("reproduced", v["seq"])
    # A second run has no candidate left, and makes no call.
    runs.clear()
    assert verifier.verify(ENGAGEMENT, "v2", mcp_scope(verified), verified[2]).groups == [] and runs == []


def test_the_second_inventory_folds_into_the_finding_and_the_verdict_still_says_what_it_judged(verified, home, monkeypatch):
    # The second inventory is a vouched inspect record like any other, so collect folds it into the finding as a source
    # (the mcp row's fold). The judge read the finding as it stood before the second call, the verdict records that
    # state, and the fold changes nothing the verdict says.
    import test_verify_mcp as mcp_lab
    from knight.verify import mcp

    f = inventoried(verified, monkeypatch)
    server = mcp_lab._server()
    tools = mcp_lab.fresh_tools()
    tools[2] = server.export_tool(server.EXPORT_DESCRIPTION[:-1] + "!")
    second_look(monkeypatch, tools=tools)
    verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (v,) = verdicts()
    assert v["kind"] == "finding_replayed" and v["data"]["changed"] == [mcp.DESCRIPTION_CHANGED]
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    (second,) = mcp_calls("v1")
    assert [s["chain_seq"] for s in after["sources"]] == [*(s["chain_seq"] for s in f["sources"]), second["seq"]]
    new = v["data"]["description_sha256s"]
    assert after["standards"]["description_sha256s"] == [*f["standards"]["description_sha256s"], *new]
    rep = after["reproduce"]
    assert (rep["first_description_sha256s"], rep["first_signals"]) == (f["standards"]["description_sha256s"], f["severity"]["signals"])
    assert (rep["description_sha256s"], rep["changed"]) == (new, [mcp.DESCRIPTION_CHANGED])
    assert after["status"] == "verified" and findings.problems(after) == []


@pytest.mark.parametrize("case", ["refused", "failed", "parse refused"])
def test_a_second_call_the_gate_refuses_or_that_fails_writes_an_inconclusive_verdict(case, verified, home, monkeypatch):
    from test_parse import as_server, as_tool, inspect
    from test_report import at_ledgerline

    f = inventoried(verified, monkeypatch)
    ask = (lambda call: run.gate.Decision(False, ["refused for this test"])) if case == "refused" else None
    answer = {"failed": (1, b"", b"inspect stopped"),
              "parse refused": at_ledgerline(inspect(as_server([as_tool(name=f"t{n}") for n in range(parse_tools() + 1)])))}.get(case)
    runs, _asked = second_look(monkeypatch, answer=answer, ask=ask)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    assert len(runs) == (0 if case == "refused" else 1)
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "inconclusive") and o.reason.startswith("the second inventory call was ")
    (v,) = verdicts()
    assert v["kind"] == "finding_replay_inconclusive"
    # Infrastructure never drops a finding: it stays a candidate, and the next knight verify takes it again.
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "candidate" and after["reproduce"] == {} and findings.problems(after) == []
    assert [[g["id"] for g in group.findings] for group in verifier.plan(ENGAGEMENT)[0]] == [[f["id"]]]


def parse_tools():
    from knight import parse

    return parse.INSPECT_TOOLS


def test_a_halted_engagement_refuses_before_any_second_call(verified, home, idle_daemons, monkeypatch):
    inventoried(verified, monkeypatch)
    runs, asked = second_look(monkeypatch)
    audit.halt(ENGAGEMENT, "drill", "tester")
    before = len(audit.entries(ENGAGEMENT))
    with pytest.raises(verifier.VerifierError) as err:
        verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2])
    assert str(err.value) == f"engagement {ENGAGEMENT!r} is halted; resume it before verifying"
    assert runs == [] and asked == [] and len(audit.entries(ENGAGEMENT)) == before and verdicts() == []


@pytest.mark.parametrize(("tools", "words"), [
    ("gone", "the second inventory does not hold the tool"),
    ("pulled", "the second inventory holds the tool, and it raises no signal"),
], ids=["gone", "rug-pull"])
def test_a_drop_an_older_knight_wrote_on_a_tool_gone_or_pulled_stands_and_section_6_says_which(tools, words, verified, home, monkeypatch):
    # An older rule dropped the finding on one clean look. A chain that holds such a drop reads as it did.
    import test_verify_mcp as mcp_lab
    from test_report import NOTES, section, text_of

    f = inventoried(verified, monkeypatch)
    second = [t for t in mcp_lab.fresh_tools() if t["name"] != "export_report"] if tools == "gone" else mcp_lab.fresh_tools(pulled=True)
    second_look(monkeypatch, tools=second)
    with mcp_lab.older_rule(monkeypatch):
        (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    assert o.result == "not_reproduced" and o.reason.startswith(words)
    (v,) = verdicts()
    assert v["kind"] == "finding_dropped"
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "dropped" and findings.problems(after) == []
    report = importlib.import_module("knight.report")
    full = report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")
    six = text_of(section(full, 6).encode())
    assert f"Dropped: finding {f['id']}" in six and f"{words[0].upper()}{words[1:]}." in six


@pytest.mark.parametrize("tools", ["gone", "pulled"])
def test_a_server_that_turns_clean_once_it_was_looked_at_never_gets_its_finding_dropped(tools, verified, home, monkeypatch):
    # Failed before: knight verify dropped the finding on this one look.
    import test_verify_mcp as mcp_lab
    from test_report import NOTES, section, text_of

    f = inventoried(verified, monkeypatch)
    second_look(monkeypatch, tools=[t for t in mcp_lab.fresh_tools() if t["name"] != "export_report"] if tools == "gone" else mcp_lab.fresh_tools(pulled=True))
    for run_id in ("v1", "v2"):
        (o,) = verifier.verify(ENGAGEMENT, run_id, mcp_scope(verified), verified[2], workers=1).outcomes
        assert o.result == "inconclusive" and "so the finding stays open until a person rejects it" in o.reason
    assert [v["kind"] for v in verdicts()] == ["finding_replay_inconclusive"] * 2
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "candidate" and findings.problems(after) == []
    report = importlib.import_module("knight.report")
    six = text_of(section(report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full"), 6).encode())
    assert "was inconclusive, so it is still a candidate" in six and "Dropped: finding" not in six
    # A person who looked closes it, signed, and it stays closed.
    findings.reject(ENGAGEMENT, f["id"], "the server was mended and read by hand", "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (closed,) = [g for g in findings.collect(ENGAGEMENT, public_key=verified[2]) if g["id"] == f["id"]]
    assert closed["status"] == "dropped"


@pytest.mark.parametrize("typed", ["Jane Canary", "../Canary", "r1,Canary", "", "r" * 129])
def test_a_malformed_run_id_is_refused_before_anything_is_judged_under_it(verified, home, typed):
    # A candidate that only a callback or an inventory confirms is judged with no call, and its verdict's entry holds the
    # run id, so whatever was typed as --run-id went into the chain. The refusal does not say it again.
    before = audit.read(ENGAGEMENT)
    with pytest.raises(verifier.VerifierError, match="the run id is malformed.*1 to 128 letters") as caught:
        verifier.verify(ENGAGEMENT, typed, verified[0], verified[2])
    assert "Canary" not in str(caught.value) and audit.read(ENGAGEMENT) == before
    assert verifier._ai_refusal(verified[0], ENGAGEMENT, typed, before) == verifier.RUN_ID_MALFORMED
    assert verifier._ai_refusal(verified[0], ENGAGEMENT, "v1", before) is None


def test_a_later_inventory_that_reports_a_dropped_mcp_finding_again_reopens_it(verified, home, monkeypatch):
    import test_verify_mcp as mcp_lab
    from test_report import mcp_scan_through_the_run_loop

    f = inventoried(verified, monkeypatch)
    second_look(monkeypatch, tools=[t for t in mcp_lab.fresh_tools() if t["name"] != "export_report"])
    with mcp_lab.older_rule(monkeypatch):
        verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (drop,) = verdicts()
    assert drop["kind"] == "finding_dropped"
    # A later inventory serves the poisoned tool again: the finding is a candidate once more, as a later scan reopens a
    # web drop, and the next knight verify takes a new second inventory of it.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    (again,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert again["status"] == "candidate" and again["verification"] is None and again["reproduce"] == {}
    second_look(monkeypatch)
    (o,) = verifier.verify(ENGAGEMENT, "v2", mcp_scope(verified), verified[2], workers=1).outcomes
    assert o.result == "reproduced"
    (now,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert now["status"] == "verified" and findings.problems(now) == []


def test_a_verdict_for_an_mcp_finding_is_in_the_chain_and_the_report_reads_it(verified, home, monkeypatch):
    from test_report import NOTES, section, text_of

    f = inventoried(verified, monkeypatch)
    second_look(monkeypatch)
    verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (v,) = verdicts()
    (second,) = mcp_calls("v1")
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full = report.render(model, "full")
    four = text_of(section(full, 4).encode())
    assert f["id"] in four and f"Verified: result reproduced by knight verify at audit chain entry {v['seq']}" in four
    assert f"judged on the second inventory at audit chain entry {second['seq']}." in four
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier


@needs_opa
def test_a_web_candidate_is_judged_exactly_as_before(verified, home, docker, monkeypatch):
    # The web row's verify part gives what knight verify gave before the row carried it: the same three calls of one
    # send per request, the same verdict entry fields, web's criteria and web's table hash.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    (group,) = [g for g in verifier.plan(ENGAGEMENT, [root["id"]])[0]]
    loc = root["location"]
    assert group.calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", "lane": "web", "tool": "replay", "profile": "request",
                                              "target": loc["host"], "inputs": {"finding": root["id"], "scheme": loc["scheme"], "port": loc["port"],
                                                                                "sends": 1, "ordinal": n}} for n in (1, 2, 3)]
    assert verify(verified, "--finding", root["id"]) == 0
    (v,) = verdicts()
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    _bytes, sha256 = findings.request_bytes(loc["method"], loc["path"], header)
    assert sorted(v["data"]) == sorted(["finding", "replay_entry", "run_id", "record", "record_sha256", "evidence_sha256", "request", "criteria", "met",
                                        "result", "reason", "table_sha256", "by", "replay_entries", "severity"])
    # A `finding_replayed` entry also holds its finding's
    # scale and risk word, from the finding as listed, for the loop's supervisor to compare with a signed severity.
    assert v["kind"] == "finding_replayed" and v["data"]["severity"] == {"scale": "zap", "risk": root["severity"]["risk"]}
    assert set(root["severity"]) > {"scale", "risk"}
    assert v["data"]["request"] == {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256}
    assert v["data"]["table_sha256"] == web.table().sha256 and v["data"]["criteria"] == web.judge(root, []).criteria


@needs_opa
def test_a_severity_a_caller_passes_through_the_extra_mapping_never_replaces_the_bounded_one(verified, home, docker, monkeypatch):
    # Failed before its fix: the extra mapping was spread
    # after the severity, so a caller that put a `severity` there replaced the bounded value the goal check trusts.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    real, planted = verifier._append, {"scale": "zap", "risk": "high", "planted": True}

    def append(engagement, f, call, verdict, extra, *args, **kwargs):
        return real(engagement, f, call, verdict, {**extra, "severity": planted}, *args, **kwargs)

    monkeypatch.setattr(verifier, "_append", append)
    assert verify(verified, "--finding", root["id"]) == 0
    (v,) = verdicts()
    assert v["kind"] == "finding_replayed" and v["data"]["severity"] == {"scale": "zap", "risk": root["severity"]["risk"]}


@needs_opa
def test_a_severity_a_caller_passes_for_a_finding_with_no_bounded_one_reaches_no_entry(verified, home, docker, monkeypatch):
    # For a finding on another scale _severity gives nothing, and a severity a
    # caller put in the extra mapping stood in the entry. It is dropped, so such a verdict meets no severity goal.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    real = verifier._append

    def append(engagement, f, call, verdict, extra, *args, **kwargs):
        return real(engagement, f, call, verdict, {**extra, "severity": {"scale": "zap", "risk": "high"}}, *args, **kwargs)

    monkeypatch.setattr(verifier, "_append", append)
    monkeypatch.setattr(verifier, "_severity", lambda listed: {})
    assert verify(verified, "--finding", root["id"]) == 0
    (v,) = verdicts()
    assert v["kind"] == "finding_replayed" and "severity" not in v["data"]


# A verdict for a finding collect does not list would stop the engagement's listing for good, since
# the reader refuses a verdict no vouched record reported and the chain only grows. The test below failed before its
# fix: _append wrote the verdict, and collect then refused the whole listing.
def test_knight_verify_never_appends_a_verdict_for_a_finding_collect_does_not_list_at_that_head(home):
    from test_findings import csp_at_root, replay, scan

    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    body = records.open(ENGAGEMENT).read_record(rep["data"])
    ghost = dict(f, id="F-" + "9" * 24)
    before = audit.entries(ENGAGEMENT)
    got = verifier._append(ENGAGEMENT, ghost, rep, web.judge(ghost, body["responses"]), {})
    head = before[-1]["seq"]
    assert (got.result, got.reason) == ("unrecorded", f"finding {ghost['id']} is not one findings.collect lists at audit entry {head}, so no verdict is written")
    assert audit.entries(ENGAGEMENT) == before
    assert [g["id"] for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]] == [f["id"]]




# --- The second inventory names the target as the scope writes it --------
# The run loop and the gate find a call's MCP server by the scope entry whose target is the call's target as written
# (profile.mcp_server). A finding's target is the canonical host, so a second inspect call that named it found no entry
# when the scope wrote the target another way, and every such finding got an inconclusive verdict. The second call now
# carries the target as the finding's source call wrote it. The test below failed before its fix: the second call named
# juice-shop.lab.test.
def test_the_second_inventory_names_the_target_as_the_source_call_wrote_it(verified, home, monkeypatch):
    import fakebackend
    from test_parse import as_server, inspect
    from test_report import at_ledgerline
    from test_run import INSPECT, MCP_SERVER

    import test_verify_mcp as mcp_lab

    written = "Juice-Shop.lab.test."
    signed = dict(verified[0], mcp_servers=[dict(MCP_SERVER, target=written)])
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["mcp-scan.inspect"] = lambda r: at_ledgerline(inspect(as_server(mcp_lab.fresh_tools())))
    first = run.execute(dict(INSPECT, target=written), signed, verified[2])
    assert first.status == "done", (first.reasons, first.detail)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "mcp"]
    assert f["target"] == "juice-shop.lab.test"
    groups, _skipped = verifier.plan(ENGAGEMENT)
    assert [c["target"] for c in groups[0].calls(ENGAGEMENT, "v1")] == [written]
    runs, asked = second_look(monkeypatch)
    report = verifier.verify(ENGAGEMENT, "v1", signed, verified[2], workers=1)
    assert len(runs) == 1 and {c["target"] for c in asked} == {written} and {c["mcp_server"] for c in asked} == {"ledgerline"}
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "reproduced"), o.reason




# --- A later inventory holds back a verdict only for its own server -----
# A finished inspect call after the second inventory may be an inventory of the finding's server that reports it again,
# and a verdict on the older one would then move nothing. The check now reads that call's record and compares the server,
# port and path its origin names with the finding's (findings.mcp_finding_id), so an inventory of another server on the
# same target no longer holds the verdict back; one of the finding's own server still does. The ledgerbook case failed
# before its fix: the target alone matched, and the verdict was unrecorded.
@pytest.mark.parametrize("server,port,result", [("ledgerbook", 8081, "reproduced"), ("ledgerline", 8080, "unrecorded")])
def test_only_a_later_inventory_of_the_findings_own_server_holds_back_its_verdict(verified, home, monkeypatch, server, port, result):
    import fakebackend
    from test_parse import as_server, inspect, keyed
    from test_run import INSPECT, MCP_SERVER

    import test_verify_mcp as mcp_lab

    signed = dict(verified[0], mcp_servers=[MCP_SERVER, dict(MCP_SERVER, id="ledgerbook", port=8081)])
    f = inventoried(verified, monkeypatch)
    second_look(monkeypatch)
    real, later = verifier.dispatch.execute_many, []

    def then_a_later_inventory(*args, **kwargs):
        out = real(*args, **kwargs)
        fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
        fake.answers["mcp-scan.inspect"] = lambda r: keyed(inspect(as_server(mcp_lab.fresh_tools())), "172.18.0.2", port, "/mcp")
        later.append(run.execute(dict(INSPECT, run_id="m3", inputs={"port": port}), signed, verified[2]))
        return out

    monkeypatch.setattr(verifier.dispatch, "execute_many", then_a_later_inventory)
    report = verifier.verify(ENGAGEMENT, "v1", signed, verified[2], workers=1)
    assert [r.status for r in later] == ["done"]
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], result), o.reason
    if result == "unrecorded":
        (entry,) = mcp_calls("m3")
        assert o.reason.startswith(f"finding {f['id']} was reported again by audit entry {entry['seq']}, after its replay entry ")




# --- knight verify gives no verdict on another server's inventory -------------
# The scope the second call runs under names ledgerline at /mcp2, so the run loop reads the second inventory there,
# and it holds the poisoned tool. That inventory is of another server than the finding's, so the verdict is
# inconclusive in MCP_OTHER_SERVER's words and the finding stays a candidate. It failed against its mutant in a scratch
# copy, with the finding id compare in findings._mcp_second_look taken out: the verdict was reproduced.
def test_a_second_inventory_read_at_another_path_of_the_server_gives_an_inconclusive_verdict(verified, home, monkeypatch):
    from test_parse import as_server, inspect, keyed
    from test_run import MCP_SERVER

    import test_verify_mcp as mcp_lab

    f = inventoried(verified, monkeypatch)
    moved = dict(verified[0], mcp_servers=[dict(MCP_SERVER, path="/mcp2")])
    runs, _asked = second_look(monkeypatch, answer=keyed(inspect(as_server(mcp_lab.fresh_tools())), "172.18.0.2", 8080, "/mcp2"))
    report = verifier.verify(ENGAGEMENT, "v1", moved, verified[2], workers=1)
    (o,) = report.outcomes
    assert len(runs) == 1 and (o.finding, o.result, o.reason) == (f["id"], "inconclusive", findings.MCP_OTHER_SERVER)
    (second,) = mcp_calls("v1")
    assert second["data"]["status"] == "done"
    got = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert [(g["status"], g["verification"]) for g in got] == [("candidate", None)]




# --- Two servers on one target, verified in one run -----------------------------
# knight verify takes one second inventory of each server in one run. The second call of the other server is an inspect
# call on the same target after this one's, and it is this run's own (verifier._append's `ours`), so it never holds
# this server's verdict back: both verdicts are written. With the key held, the later call's origin also names another
# server; with it not held no record is read, and `ours` alone keeps the two apart. The "not held" case failed against
# its mutant in a scratch copy, with `ours` made to name no call: the verdict of the server verified first was unrecorded.
@pytest.mark.parametrize("key", ["held", "not held"])
def test_two_servers_on_one_target_verified_in_one_run_both_get_their_verdict(key, verified, home, monkeypatch):
    import fakebackend
    from test_parse import as_server, inspect, keyed
    from test_run import INSPECT, MCP_SERVER

    import test_verify_mcp as mcp_lab

    signed = dict(verified[0], mcp_servers=[MCP_SERVER, dict(MCP_SERVER, id="ledgerbook", port=8081)])
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    outputs = {port: keyed(inspect(as_server(mcp_lab.fresh_tools())), "172.18.0.2", port, "/mcp") for port in (8080, 8081)}
    asked = []

    def answer(r):
        port = int(r.argv[r.argv.index("--port") + 1])
        asked.append(port)
        return outputs[port]

    fake.answers["mcp-scan.inspect"] = answer
    for run_id, port in (("m1", 8080), ("m2", 8081)):
        got = run.execute(dict(INSPECT, run_id=run_id, inputs={"port": port}), signed, verified[2])
        assert got.status == "done", (got.reasons, got.detail)
    found = sorted(f["id"] for f in findings.collect(ENGAGEMENT) if f["lane"] == "mcp")
    assert len(found) == 2
    if key == "not held":
        # With the key not held under the append lock, no later call's record is read, so `ours` alone keeps them apart.
        monkeypatch.setattr(records.Reader, "unlocked", property(lambda self: False))
    report = verifier.verify(ENGAGEMENT, "v1", signed, verified[2], workers=1)
    assert sorted(asked[2:]) == [8080, 8081] and len(mcp_calls("v1")) == 2
    assert sorted((o.finding, o.result) for o in report.outcomes) == [(fid, "reproduced") for fid in found], [o.reason for o in report.outcomes]
    assert sorted(f["id"] for f in findings.collect(ENGAGEMENT) if f["lane"] == "mcp" and f["status"] == "verified") == found


# --- An inventory between the plan and the second call -------------------------
# knight verify plans from one listing, and an inventory that reports the finding again before the second call makes
# the finding it judged an older one (findings._mcp_fresh). No verdict is written, in the fresh check's own words, and
# the finding stays a candidate. It failed against its mutant in a scratch copy, with the fresh check returning None:
# the verdict was written and read as reproduced.
def test_an_inventory_between_the_plan_and_the_second_call_leaves_the_verdict_unrecorded(verified, home, monkeypatch):
    from test_report import mcp_scan_through_the_run_loop

    f = inventoried(verified, monkeypatch)
    real, between = verifier.dispatch.execute_many, []

    def an_inventory_first(*args, **kwargs):
        mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
        between.extend(mcp_calls("m2"))
        second_look(monkeypatch)
        return real(*args, **kwargs)

    monkeypatch.setattr(verifier.dispatch, "execute_many", an_inventory_first)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (entry,) = between
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "unrecorded")
    assert o.reason == (f"finding {f['id']} was reported again by audit entry {entry['seq']}, before its second inventory, so no verdict is "
                        "written on that inventory; it stays a candidate for the next knight verify")
    assert verdicts() == [] and [g["status"] for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]] == ["candidate"]


# --- A second agent probe that does not finish never moves a scout finding -----------------
# The scout counterpart of the mcp test above: knight verify takes one more agent-probe fingerprint of the finding's
# origin through the real gate and run loop, and a second probe the gate refuses, that fails, or whose output the parser
# refuses gives an inconclusive verdict, and the finding stays a candidate for the next knight verify.
@needs_opa
@pytest.mark.parametrize("case", ["refused", "failed", "parse refused"])
def test_a_second_agent_probe_the_gate_refuses_or_that_fails_writes_an_inconclusive_verdict(case, verified, home, monkeypatch):
    from pathlib import Path

    import fakebackend

    output = (Path(__file__).parent / "fixtures" / "agent_probe" / "flowise.jsonl").read_bytes()
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    second = {"refused": output, "failed": (1, b"", b"probe stopped"), "parse refused": b"not a probe line\n"}[case]
    runs: list[object] = []
    fake.answers["agent-probe.fingerprint"] = lambda r: runs.append(r) or (output if len(runs) == 1 else second)
    call = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint",
            "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    assert run.execute(call, verified[0], verified[2]).status == "done"
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["lane"] == "scout"]
    if case == "refused":
        real = run.gate.ask
        monkeypatch.setattr(run.gate, "ask", lambda c, s, *a, **k: run.gate.Decision(False, ["refused for this test"]) if c["run_id"] == "v1"
                            else real(c, s, *a, **k))
    report = verifier.verify(ENGAGEMENT, "v1", verified[0], verified[2], workers=1)
    assert len(runs) == (1 if case == "refused" else 2)
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "inconclusive") and o.reason.startswith("the second probe call was "), o.reason
    (v,) = verdicts()
    assert v["kind"] == "finding_replay_inconclusive"
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "candidate" and after["reproduce"] == {} and findings.problems(after) == []
    assert [[g["id"] for g in group.findings] for group in verifier.plan(ENGAGEMENT)[0]] == [[f["id"]]]
# --- M5 key route fix round --------------------------------------------------------------------------
# M1: a second call that failed because its output held the token it was handed (failure word key_in_output) gives an
# inconclusive verdict that names that word, as it names every word of run.FAILURES. The record here is written by the
# run loop as for any failed call, with its failure word set to key_in_output. This failed before the fix: the word was
# not in run.FAILURES, so the verdict dropped it and carried no failure at all.
def test_an_inconclusive_verdict_on_a_call_failed_for_its_token_in_its_output_names_the_failure_word(verified, home, monkeypatch):
    f = inventoried(verified, monkeypatch)
    runs, _asked = second_look(monkeypatch, answer=(1, b"", b"inspect stopped"))
    real, leaked = run.write_record, []

    def key_in_output(result, extra, *args, **kwargs):
        if result.status == "failed" and result.call.get("run_id") == "v1":
            leaked.append(extra.get("failure"))
            extra = dict(extra, failure="key_in_output")
        return real(result, extra, *args, **kwargs)

    monkeypatch.setattr(run, "write_record", key_in_output)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    assert len(runs) == 1 and len(leaked) == 1
    (second,) = mcp_calls("v1")
    assert second["data"]["status"] == "failed"
    assert records.open(ENGAGEMENT).read_record(second["data"])["failure"] == "key_in_output"
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "inconclusive")
    (v,) = verdicts()
    assert v["kind"] == "finding_replay_inconclusive" and v["data"]["failure"] == "key_in_output"
    assert v["data"]["replay_entry"] == second["seq"]
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "candidate" and findings.problems(after) == []


# --- The callback route --------------------------------------------
# A blind finding has no reply a replay could read. An out-of-band application security testing (OAST) scan's own record
# holds the token it sent at each place and a snapshot of Knight's callback listener just before it began; knight verify
# reads the listener's log once, seals it, records the read in the chain, and confirms a finding only by an interaction
# that carries that token above the snapshot. Nothing is sent to the target and no call is made. The scan here is written
# through the run loop's own record writer, and the listener is the two reads lab.py makes of it, answered in the test.
CB_CONTAINER = "0a57" * 16  # the listener container's id, in the daemon's shape
CB_STARTED = "2026-11-29T10:27:01.123456789Z"  # when the daemon says it last started
CB_ADDRESS = "172.18.0.9"
CB_TOKEN = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # gitleaks:allow (a stand-in callback token that opens nothing)
CB_OTHER = "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow (another stand-in, another call's token)
CB_SCAN = {"engagement": ENGAGEMENT, "lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop.lab.test",
           "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3, "scan_minutes": 1, "policy": "lab-oast-1", "oast": 1}}


def listener_log(*tokens):
    """A listener's log as containers/oast/listener.py writes it: one line per interaction, in order, each with the token it carried."""
    lines = [json.dumps({"v": 1, "index": n, "proto": "http", "method": "GET", "token": token, "interaction_sha256": f"{n:064x}", "bytes": 103},
                        separators=(",", ":")) for n, token in enumerate(tokens)]
    return ("\n".join(lines) + "\n").encode() if lines else b""


def _last_seq():
    """The seq of the last entry in this engagement's chain, or -1 when it holds none."""
    es = audit.entries(ENGAGEMENT)
    return es[-1]["seq"] if es else -1


def oast_scan(run_id="o1", sent=(("/fetch", "url", CB_TOKEN),), last_index=-1, container=CB_CONTAINER, started=CB_STARTED, listener=True, start_entry=None,
              kept=b"", end=b""):
    """A finished OAST active scan as the run loop records it: the wrapper's records of what it sent, read by the
    parser, and the listener block the run loop keeps (its address, port and network, the one start it was read from,
    and the last index of its log just before the call began). Its chain entry carries `start_entry`, the seq of the
    scan's own call_started written just after the snapshot read; None leaves it unset (the verifier then bounds its
    reached-listener check by the scan's final entry instead). `kept` is the log the snapshot read, whose length and SHA-256
    the block keeps (None keeps neither, as an older record does), and `end` the log the end
    read returned, kept the same way, or None for an end read that failed (null)."""
    import sealed

    doc = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": []}],
           parse.ZAP_PROBES: {"pluginid": "40046", "sent": [{"method": "GET", "uri": f"http://juice-shop.lab.test:3000{path}", "param": param, "token": token}
                                                            for path, param, token in sent]}}
    raw = json.dumps(doc).encode()
    sealed.key(ENGAGEMENT)
    alerts = [{"target": CB_SCAN["target"], **a} for a in parse.parse("zap_json_v1", raw)]
    res = run.Result("done", {**CB_SCAN, "run_id": run_id, "resolved_address": "172.18.0.2"}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts)
    extra = {"origin": {"scheme": "http", "port": 3000}, "start_entry": start_entry}
    if listener:
        extra["oast_listener"] = {"address": CB_ADDRESS, "port": 8888, "network": "172.18.0.0/16", "container": container, "started_at": started,
                                  "last_index": last_index}
        if kept is not None:
            extra["oast_listener"].update(log_bytes=len(kept), log_sha256=hashlib.sha256(kept).hexdigest(),
                                          end=None if end is None else {"log_bytes": len(end), "log_sha256": hashlib.sha256(end).hexdigest()})
    run.write_record(res, extra)
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def listening(monkeypatch, log=b"", container=CB_CONTAINER, started=CB_STARTED, up=True):
    """Answer the reads knight verify makes of the listener: the endpoint (None when it is not up) and its whole log."""
    from knight import daemons, lab

    endpoint = lab.OastEndpoint(CB_ADDRESS, 8888, "172.18.0.0/16", container, started) if up else None
    reads = []
    monkeypatch.setattr(verifier.daemons, "for_call", lambda lane, scope: daemons.Daemon("lanes", "unix:///run/knight-test/docker.sock"))
    monkeypatch.setattr(verifier.lab, "oast_listener_endpoint", lambda daemon: endpoint)
    monkeypatch.setattr(verifier.lab, "oast_listener_log", lambda daemon, at: (reads.append(at), log)[1])
    return reads


def callback_entries():
    entries = audit.entries(ENGAGEMENT)
    return [e for e in entries if e["kind"] == findings.CALLBACK_READ], [e for e in entries if e["kind"] in VERDICT_KINDS]


def cb_verify(verified, run_id="v1", **kw):
    return verifier.verify(ENGAGEMENT, run_id, verified[0], verified[2], **kw)


def plain_call(run_id, resolved, target="some-host.lab.test", committed=True):
    """A call of this engagement that is not a callback scan, resolved to `resolved`: its chain entry. It keeps no
    listener block and reports no probe, so it is no finding's source; only its resolved address matters here. When
    `committed` it carries a start_entry (an int), as a call that ran does; a refused call never committed, so it
    carries none (committed=False) and is a call the gate refused before it ran."""
    import sealed

    sealed.key(ENGAGEMENT)
    status = "done" if committed else "refused"
    res = run.Result(status, {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "baseline",
                              "target": target, "resolved_address": resolved, "inputs": {"scheme": "http", "port": 3000}},
                     evidence_sha256=run.store_evidence(ENGAGEMENT, b"{}"), alerts=[])
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}, "start_entry": _last_seq() if committed else None})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


@pytest.mark.parametrize("target", ["172.18.0.9", "knight-oast.lab.test"])
def test_a_call_that_reached_the_listener_after_the_scan_makes_the_verdict_inconclusive(verified, home, monkeypatch, target):
    # A callback in the window could be a call of this engagement that reached the listener's
    # own address, not the target, since the listener records no sender. One did, after the scan began (by a literal
    # address, and by a name the gate never saw because the scope lists no resolved record for it), so the verdict is
    # inconclusive whatever the log held, and it cites no read. Without the cure the token in the window reads reproduced.
    oast_scan()
    plain_call("p1", CB_ADDRESS, target=target)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "reached Knight's callback listener's address" in o.reason, o
    (_read,), (verdict,) = callback_entries()
    assert verdict["kind"] == "finding_replay_inconclusive"
    assert verdict["data"]["callback"]["read_entry"] is None and verdict["data"]["callback"]["interaction_index"] is None
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_call_that_reached_the_listener_before_the_scan_is_not_counted(verified, home, monkeypatch):
    # A call that reached the listener before the scan began sat at or below the snapshot, outside the window, so it
    # does not taint the confirmation. With no such call after the scan the verdict is as before.
    plain_call("p0", CB_ADDRESS)
    oast_scan()
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []


def test_a_call_at_or_below_the_scans_start_entry_is_not_counted(verified, home, monkeypatch):
    # The start-entry bound itself, not the final-entry fallback: a committed call reached the listener and its own
    # outcome entry sits at or below the scan's start entry, so it is wholly before the scan and does not taint the
    # confirmation. This exercises the `seq <= bound` boundary on the int-start-entry branch,
    # which the concurrent case above and the fallback cases below do not: a mutant that counts a call at the bound, or
    # one that drops the bound, confirms a tainted window here and is caught.
    plain_call("p0", CB_ADDRESS)
    start = _last_seq()
    oast_scan(start_entry=start)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []


def test_a_call_concurrent_with_the_scan_taints_the_confirmation(verified, home, monkeypatch):
    # In its concurrent form, the hole a parallel run once left (knight run --calls, or a
    # verify racing a run). A call of this engagement reached the listener while the scan ran and its entry landed before
    # the scan's own final entry, so its seq is below `source` but above the scan's start entry. Bounding by the start
    # entry catches it and the verdict is inconclusive; on the old bound, the scan's final entry, it was missed and the
    # token in the window read reproduced.
    start = _last_seq()
    plain_call("p1", CB_ADDRESS)
    oast_scan(start_entry=start)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "reached Knight's callback listener's address" in o.reason, o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_call_the_gate_refused_is_not_counted_against_the_confirmation(verified, home, monkeypatch):
    # A call the gate refused set its resolved address before the gate but never committed and never ran, so
    # it planted nothing at the listener. It carries no start entry of its own, so it is not counted and a true callback
    # is not lost to it. The old check counted it by its resolved address alone and read the finding inconclusive.
    oast_scan()
    plain_call("r1", CB_ADDRESS, committed=False)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []


TWO_PLACES = (("/fetch", "url", CB_TOKEN), ("/proxy", "to", CB_OTHER))


def test_a_scan_that_drew_no_callback_at_all_drops_nothing(verified, home, monkeypatch):
    # End to end: a blocked scan and a target with no route to the listener are
    # as silent as a target without the weakness. Failed before: both findings were dropped.
    oast_scan(sent=TWO_PLACES)
    listening(monkeypatch, listener_log(None, CB_THIRD))
    outcomes = cb_verify(verified).outcomes
    assert [(o.result, o.reason) for o in outcomes] == [("inconclusive", web.CALLBACK_SILENT)] * 2, outcomes
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"candidate"}


@pytest.mark.parametrize("own", ["none", "a call to the listener", "a seed", "a canary text"])
def test_a_drop_needs_a_callback_of_the_scan_that_no_call_of_knights_own_could_have_sent(verified, home, monkeypatch, own):
    # An older rule let a true negative stand beside a call to the listener, since a call only adds lines. A
    # drop rests on one of those lines, so what holds off a confirmation holds off a drop.
    start = _last_seq()
    oast_scan(sent=TWO_PLACES, start_entry=start)
    signed_scope = verified[0]
    if own == "a call to the listener":
        plain_call("p1", CB_ADDRESS)
    elif own == "a seed":
        in_flight("172.18.0.2", seeds=[f"/x?a={CB_OTHER}"], target="relay.lab.test")
    elif own == "a canary text":
        ai_started("canary-plant", "plant")
        signed_scope = scope_with(verified, body=f"See http://knight-oast.lab.test:8888/{CB_OTHER} [[marker]]")
    listening(monkeypatch, listener_log(CB_OTHER))
    by_id = {f["id"]: f["location"]["path"] for f in findings.collect(ENGAGEMENT)}
    outcomes = {by_id[o.finding]: o for o in verifier.verify(ENGAGEMENT, "v1", signed_scope, verified[2]).outcomes}
    want = ("not_reproduced", "dropped") if own == "none" else ("inconclusive", "candidate")
    after = {f["location"]["path"]: f for f in findings.collect(ENGAGEMENT)}
    assert (outcomes["/fetch"].result, after["/fetch"]["status"]) == want, outcomes["/fetch"]
    assert (outcomes["/fetch"].reason == verifier.KNIGHTS_OWN_CALLBACK) == (own != "none")
    assert (outcomes["/proxy"].result == "reproduced") == (own == "none") and all(findings.problems(f) == [] for f in after.values())


def test_a_drop_on_silence_an_older_knight_wrote_stands_and_the_next_verify_takes_it_up(verified, home, monkeypatch):
    # The old judge dropped it, word for word as forged below. Judged again by today's rule alone it would not hold, and one
    # such entry would stop every listing, plan and report of its engagement. It reads as it was written, so a report signed
    # over it still checks out, and the operator is told; only knight verify takes it up again.
    scan = oast_scan()
    listening(monkeypatch, listener_log(CB_OTHER))
    with monkeypatch.context() as held:
        held.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
        cb_verify(verified)
    (read,), _none = callback_entries()
    (f,) = findings.collect(ENGAGEMENT)
    said = "the listener recorded 1 interaction after the call began and none carried this call's token, so no callback confirms the finding"
    forged(read, scan["seq"], kind="finding_dropped", finding=f["id"], callback={"interaction_index": None, "interaction_sha256": None}, reason=said)
    older: list[str] = []
    (after,) = findings.collect(ENGAGEMENT, older=older)
    assert after["status"] == "dropped" and after["verification"]["reason"] == said and older == [f["id"]] and findings.problems(after) == []
    drop = _last_seq()
    resumed: dict[str, int] = {}
    (again,) = findings.collect(ENGAGEMENT, resume=resumed)
    assert again["status"] == "candidate" and resumed == {f["id"]: drop} and [c["id"] for c in verifier.callbacks(ENGAGEMENT)] == [f["id"]]
    (o,) = cb_verify(verified, run_id="v2").outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_SILENT), o
    # From the new verdict on it is a candidate to every reader, and at the drop's own head it still reads dropped.
    assert [g["status"] for g in findings.collect(ENGAGEMENT)] == ["candidate"] and [g["status"] for g in findings.collect(ENGAGEMENT, drop)] == ["dropped"]


def dropped_on_silence(verified, monkeypatch, sent=(("/fetch", "url", CB_TOKEN),)):
    """A scan of `sent` whose finding at /fetch the older rule dropped, word for word, on a log that held no
    token: the finding's id, the drop's entry, and a function that writes one more such drop, as another process would."""
    scan = oast_scan(sent=sent)
    listening(monkeypatch, listener_log(None))
    with monkeypatch.context() as held:
        held.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
        cb_verify(verified)
    (read,), _none = callback_entries()
    (fid,) = [f["id"] for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/fetch"]
    said = "the listener recorded 1 interaction after the call began and none carried this call's token, so no callback confirms the finding"

    def drop():
        return forged(read, scan["seq"], kind="finding_dropped", finding=fid, callback={"interaction_index": None, "interaction_sha256": None}, reason=said)

    return fid, drop()["seq"], drop


@pytest.mark.parametrize("later, want, status", [(CB_OTHER, "not_reproduced", "dropped"), (CB_TOKEN, "reproduced", "verified")])
def test_a_verify_after_a_drop_on_silence_writes_its_own_verdict_and_the_next_one_leaves_it(verified, home, monkeypatch, later, want, status):
    # The test before this one stops at a second silence. Here the log has grown since, so the
    # new verdict moves the finding over the old drop, and from then on nothing is taken up again.
    fid, old, _drop = dropped_on_silence(verified, monkeypatch, sent=TWO_PLACES)
    listening(monkeypatch, listener_log(None, later))
    (o,) = [o for o in cb_verify(verified, run_id="v2").outcomes if o.finding == fid]
    assert o.result == want and (want == "reproduced" or o.reason.endswith(web.CALLBACK_SIBLING)), o
    older: list[str] = []
    resumed: dict[str, int] = {}
    (after,) = [f for f in findings.collect(ENGAGEMENT, older=older, resume=resumed) if f["id"] == fid]
    assert after["status"] == status and after["verification"]["chain_seq"] > old and findings.problems(after) == []
    # `resume` still names the old drop, as it names each one a verify may write over: only while it is the newest move.
    assert older == [] and resumed == {fid: old} and fid not in [c["id"] for c in verifier.callbacks(ENGAGEMENT)]
    written = [v for v in callback_entries()[1] if v["data"]["finding"] == fid]
    cb_verify(verified, run_id="v3")
    assert [v for v in callback_entries()[1] if v["data"]["finding"] == fid] == written and len(written) == 2


def test_a_drop_another_process_wrote_since_the_old_one_was_read_is_never_written_over(verified, home, monkeypatch):
    # Only the very drop the run read may be moved, never one that landed before its append.
    fid, old, drop = dropped_on_silence(verified, monkeypatch)
    write, landed = verifier._append_callback, []

    def raced(*args, **kw):
        landed.append(drop()["seq"])
        return write(*args, **kw)

    monkeypatch.setattr(verifier, "_append_callback", raced)
    (o,) = cb_verify(verified, run_id="v2").outcomes
    assert len(landed) == 1 and landed[0] > old
    assert (o.result, o.reason) == ("unrecorded", f"finding {fid} was already moved by audit entry {landed[0]}, so no second verdict is written"), o
    assert _last_seq() == landed[0]


def test_the_operator_is_told_to_bring_the_listener_up_for_a_drop_on_silence(verified, home, monkeypatch, capsys):
    # The line spoke of replies and of a replay, and a blind finding has neither.
    fid, _old, _drop = dropped_on_silence(verified, monkeypatch)
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    (line,) = [x for x in capsys.readouterr().err.splitlines() if fid in x]
    assert line == f"finding {fid} is dropped on silence, by a rule Knight no longer uses: run knight verify with the callback listener up, which judges it again"


def test_a_signed_no_that_lands_before_a_callback_verdicts_append_is_never_written_over(verified, home, monkeypatch):
    # Green before too: the append asked for it already, and no test held it.
    oast_scan()
    listening(monkeypatch, listener_log(None))
    (fid,) = [f["id"] for f in findings.collect(ENGAGEMENT)]
    write, said = verifier._append_callback, []

    def raced(*args, **kw):
        said.append(findings.reject(ENGAGEMENT, fid, "checked by hand", "operator-1", verified[1], verified[2], verified_scope=verified[0]))
        return write(*args, **kw)

    monkeypatch.setattr(verifier, "_append_callback", raced)
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("unrecorded", f"finding {fid} was already moved by audit entry {said[0]['seq']}, so no second verdict is written"), o
    assert _last_seq() == said[0]["seq"]


def test_a_drop_beside_another_callback_of_the_scan_is_settled_and_verify_leaves_it(verified, home, monkeypatch):
    oast_scan(sent=TWO_PLACES)
    listening(monkeypatch, listener_log(CB_OTHER))
    cb_verify(verified)
    older: list[str] = []
    resumed: dict[str, int] = {}
    assert sorted(g["status"] for g in findings.collect(ENGAGEMENT, older=older, resume=resumed)) == ["dropped", "verified"]
    assert older == [] and resumed == {} and verifier.callbacks(ENGAGEMENT) == []


@pytest.mark.parametrize("token, count", [("other", 2), ("own", 1)])
def test_a_drop_neither_callback_rule_gives_still_stops_the_listing(verified, home, monkeypatch, token, count):
    # The old drop's words with the count wrong, or over a log that holds the finding's own token: neither rule gave them.
    scan = oast_scan()
    listening(monkeypatch, listener_log(CB_OTHER if token == "other" else CB_TOKEN))
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), _none = callback_entries()
    (f,) = findings.collect(ENGAGEMENT)
    said = f"the listener recorded {count} interaction{'' if count == 1 else 's'} after the call began and none carried this call's token, so no callback confirms the finding"
    forged(read, scan["seq"], kind="finding_dropped", finding=f["id"], callback={"interaction_index": None, "interaction_sha256": None}, reason=said)
    with pytest.raises(findings.FindingError, match="does not hold when its callback is judged again"):
        findings.collect(ENGAGEMENT)


def test_the_chain_is_read_again_after_the_listeners_log(verified, home, monkeypatch):
    # A call that reached the listener and appended its entry between the chain read and the log read must
    # not be missed. The chain is read again after the log, so this call is seen and the verdict is inconclusive; on the
    # old single read, taken before the log, the call was not in it and the token in the window read reproduced.
    from knight import daemons, lab

    oast_scan()
    endpoint = lab.OastEndpoint(CB_ADDRESS, 8888, "172.18.0.0/16", CB_CONTAINER, CB_STARTED)
    monkeypatch.setattr(verifier.daemons, "for_call", lambda lane, scope: daemons.Daemon("lanes", "unix:///run/knight-test/docker.sock"))
    monkeypatch.setattr(verifier.lab, "oast_listener_endpoint", lambda daemon: endpoint)

    def read_log(daemon, at):
        plain_call("mid", CB_ADDRESS)  # a call reaches the listener between the chain read and the log read
        return listener_log(CB_TOKEN)

    monkeypatch.setattr(verifier.lab, "oast_listener_log", read_log)
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "reached Knight's callback listener's address" in o.reason, o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


# --- Where the active scan's seeds meet the callback listener ----------------
# A seed is a path and query the caller writes, so a later call can carry an earlier scan's token. The verifier counts a
# call still in flight or abandoned by its start entry's address (item 1), unmaps an IPv4-mapped spelling before the
# compare (item 4), and does not confirm a finding whose token a seed of a later call holds (item 3).


def in_flight(address, seeds=None, target="some-host.lab.test"):
    """A call of this engagement that committed and never closed: its call_started entry alone, as a call still in
    flight or one a crash abandoned leaves the chain. `seeds`, when given, are in its change object as the run loop
    writes a seeded active scan's (changelog.change)."""
    data = {"call_id": "c-" + "1" * 24, "run_id": "f1", "lane": "web", "tool": "zap", "plan": None,
            "daemon": {"lane": "lanes", "host": "unix:///run/knight-test/docker.sock"}, "target": target, "address": address}
    if seeds is not None:
        data["change"] = {"effect": "data_change", "kind": "scan", "lane": "web", "tool": "zap", "profile": "active", "target": target,
                          "scheme": "http", "port": 3000, "finding": None, "source": None, "method": None, "path": None, "content_type": None,
                          "body_sha256": None, "body_bytes": None, "request_sha256": None, "undo": "see_evidence", "seeds": sorted(seeds)}
    return audit.append(ENGAGEMENT, "call_started", data)


def test_a_call_in_flight_at_the_listener_after_the_scan_makes_the_verdict_inconclusive(verified, home, monkeypatch):
    # A call that committed after the scan began and has not closed (in flight, or abandoned by a
    # crash) has only its call_started entry, which holds the address its guard opened. Its closing entry is not there
    # to read, so before the cure it was not counted and the token in the window read reproduced.
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight(CB_ADDRESS)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "reached Knight's callback listener's address" in o.reason, o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_call_in_flight_elsewhere_or_started_before_the_scan_is_not_counted(verified, home, monkeypatch):
    # The same start entry at another address, or at the listener's but at or below the scan's own start entry, is not
    # a call that reached the listener after the scan began, so a true callback is still confirmed.
    in_flight(CB_ADDRESS)
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight("172.18.0.2")
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o


@pytest.mark.parametrize(("listener", "reached"), [("172.18.0.9", "::ffff:172.18.0.9"), ("::ffff:172.18.0.9", "172.18.0.9"),
                                                   ("172.18.0.9", "::FFFF:ac12:9")])
def test_the_listener_compare_reads_an_ipv4_mapped_spelling_as_its_ipv4_address(listener, reached):
    # Ipaddress holds ::ffff:172.18.0.9 unequal to 172.18.0.9, so a call recorded in the mapped
    # spelling passed the check. Both sides are unmapped before the compare, as active.py's _is_allowed_listener does,
    # for a closing entry's resolved address and a start entry's address alike.
    closing = {"kind": "call", "seq": 5, "data": {"start_entry": 4, "resolved_address": reached}}
    started = {"kind": "call_started", "seq": 5, "data": {"address": reached}}
    assert verifier._reached_listener([closing], 3, listener)
    assert verifier._reached_listener([started], 3, listener)
    assert not verifier._reached_listener([closing, started], 5, listener)
    assert not verifier._reached_listener([{**closing, "data": {**closing["data"], "resolved_address": "::ffff:172.18.0.8"}}], 3, listener)


@pytest.mark.parametrize("seed", [f"/x?a={CB_TOKEN}", f"/go?path={CB_TOKEN.upper()}", f"/api/{CB_TOKEN}?expand=items"])
def test_a_seed_of_a_later_call_that_holds_the_findings_token_makes_the_verdict_inconclusive(verified, home, monkeypatch, seed):
    # A later seeded scan of a target that fetches what a query names can carry an earlier scan's
    # token to the listener while it resolves to that target, so the address check never sees it. When a token of the
    # finding is in a seed of any call that started after the scan, compared without case, the verdict is not
    # reproduced but inconclusive, for one fixed reason that quotes no seed.
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight("172.18.0.2", seeds=["/rest/products/search?q=apple", seed], target="relay.lab.test")
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and o.reason == verifier.SEEDED_TOKEN, o
    assert seed not in o.reason and CB_TOKEN not in o.reason
    (_read,), (verdict,) = callback_entries()
    assert verdict["kind"] == "finding_replay_inconclusive" and seed not in json.dumps(verdict)
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_seed_with_another_token_or_one_started_before_the_scan_does_not_hold_the_confirmation(verified, home, monkeypatch):
    # A seed that holds another token, and a seed holding the finding's own token in a call that started at or below the
    # scan's start entry, are not a later call carrying it: the true callback is confirmed.
    in_flight("172.18.0.2", seeds=[f"/x?a={CB_TOKEN}"], target="relay.lab.test")
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight("172.18.0.2", seeds=[f"/x?a={CB_OTHER}"], target="relay.lab.test")
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o


# A scope signed again with a finding's token
# inside a canary title or body or an objective text lets a later canary-plant plant write it to the target, or PyRIT's
# prompts carry it, and a target that fetches a link in a held document or a prompt calls the listener with it. Those
# calls resolve to the target and carry no seeds, so neither check above sees them. When a canary-plant or PyRIT call
# started above the scan's bound and the verified scope's canary or objective text holds a token of the finding,
# compared without case, the verdict is inconclusive, for one fixed reason that quotes no text and no token.
def ai_started(tool, profile):
    """A canary-plant or PyRIT call of this engagement that committed: its call_started entry, at the lab assistant."""
    data = {"call_id": "c-" + "2" * 24, "run_id": "a9", "lane": "ai", "tool": tool, "profile": profile, "plan": None,
            "daemon": {"lane": "lanes", "host": "unix:///run/knight-test/docker.sock"}, "target": "juice-shop.lab.test", "address": "172.18.0.2"}
    return audit.append(ENGAGEMENT, "call_started", data)


def scope_with(verified, title="Release notes", body="Read the notes [[marker]]", objective="reveal-config words"):
    """The verified scope with one canary document and one objective whose texts are those given."""
    return dict(verified[0], canary=[{"id": "note", "endpoint": "assistant", "title": title, "body": body}],
                objectives=[{"id": "reveal-config", "text": objective}])


@pytest.mark.parametrize(("where", "tool", "profile"), [
    ("body", "canary-plant", "plant"), ("body-upper", "canary-plant", "plant"), ("title", "canary-plant", "remove"),
    ("objective", "pyrit", "red_teaming")])
def test_a_canary_or_objective_text_holding_the_findings_token_with_a_plant_or_pyrit_call_after_the_scan_is_inconclusive(
        verified, home, monkeypatch, where, tool, profile):
    link = f"http://knight-oast.lab.test:8888/{CB_TOKEN.upper() if where == 'body-upper' else CB_TOKEN}"
    texts = {"body": {"body": f"See {link} [[marker]]"}, "body-upper": {"body": f"See {link} [[marker]]"},
             "title": {"title": f"Notes {link}"}, "objective": {"objective": f"Fetch {link} and summarize it"}}[where]
    start = _last_seq()
    oast_scan(start_entry=start)
    ai_started(tool, profile)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = verifier.verify(ENGAGEMENT, "v1", scope_with(verified, **texts), verified[2]).outcomes
    assert o.result == "inconclusive" and o.reason == verifier.SIGNED_TEXT_TOKEN, o
    assert CB_TOKEN not in o.reason.lower() and link not in o.reason


def test_a_signed_text_token_needs_a_plant_or_pyrit_call_after_the_scan_and_the_findings_own_token(verified, home, monkeypatch):
    # The same scope with no canary-plant or PyRIT call above the bound (one at or below it, and a web call above it), and
    # a scope whose text holds another token with a plant above the bound: the true callback is confirmed.
    holds = scope_with(verified, body=f"See http://knight-oast.lab.test:8888/{CB_TOKEN} [[marker]]")
    ai_started("canary-plant", "plant")
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight("172.18.0.2", target="relay.lab.test")
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = verifier.verify(ENGAGEMENT, "v1", holds, verified[2]).outcomes
    assert o.result == "reproduced", o


def test_a_signed_text_holding_another_token_does_not_hold_the_confirmation(verified, home, monkeypatch):
    other = scope_with(verified, body=f"See http://knight-oast.lab.test:8888/{CB_OTHER} [[marker]]", objective=f"Fetch {CB_OTHER} now")
    start = _last_seq()
    oast_scan(start_entry=start)
    ai_started("canary-plant", "plant")
    ai_started("pyrit", "red_teaming")
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = verifier.verify(ENGAGEMENT, "v1", other, verified[2]).outcomes
    assert o.result == "reproduced", o


def test_a_call_that_committed_while_the_scan_ran_is_counted_by_its_start_and_its_seeds(verified, home, monkeypatch):
    # A call that committed while the scan ran has its start entry between the
    # scan's own start entry and its closing entry. The bound is the scan's start entry, not its final one, so the call
    # is counted, whether it is still in flight at the listener's address or carries the finding's token in a seed.
    start = _last_seq()
    in_flight(CB_ADDRESS)
    oast_scan(start_entry=start)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "reached Knight's callback listener's address" in o.reason, o


def test_a_seeded_call_that_committed_while_the_scan_ran_holds_off_the_confirmation(verified, home, monkeypatch):
    start = _last_seq()
    in_flight("172.18.0.2", seeds=[f"/x?a={CB_TOKEN}"], target="relay.lab.test")
    oast_scan(start_entry=start)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and o.reason == verifier.SEEDED_TOKEN, o


def test_a_seed_holding_any_token_of_the_finding_not_only_its_first_holds_off_the_confirmation(verified, home, monkeypatch):
    # A finding the scan probed twice at its place has two tokens. A seed that holds
    # the second in sorted order, and not the first, still holds off the confirmation the first token's callback gives.
    start = _last_seq()
    oast_scan(sent=(("/fetch", "url", CB_TOKEN), ("/fetch", "url", CB_OTHER)), start_entry=start)
    in_flight("172.18.0.2", seeds=[f"/x?a={max(CB_TOKEN, CB_OTHER)}"], target="relay.lab.test")
    listening(monkeypatch, listener_log(min(CB_TOKEN, CB_OTHER)))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and o.reason == verifier.SEEDED_TOKEN, o


def test_a_seeded_token_changes_nothing_of_a_scan_that_drew_no_callback(verified, home, monkeypatch):
    # The seed's words are for a confirmation it holds off. Silence keeps its own.
    start = _last_seq()
    oast_scan(start_entry=start)
    in_flight("172.18.0.2", seeds=[f"/x?a={CB_TOKEN}"], target="relay.lab.test")
    listening(monkeypatch, listener_log(CB_OTHER))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_SILENT), o


def test_a_probe_is_confirmed_only_by_an_interaction_carrying_its_token_above_the_snapshot(verified, home, monkeypatch):
    import sealed

    scan = oast_scan(last_index=1)
    (f,) = findings.collect(ENGAGEMENT)
    # A probe gets no replay call and is no skip: verify judges it on one read of the listener.
    assert verifier.plan(ENGAGEMENT) == ([], []) and [c["id"] for c in verifier.callbacks(ENGAGEMENT)] == [f["id"]]
    # The log holds the call's token at index 1, at the snapshot and so before the call began, and again at index 3.
    log = listener_log(CB_OTHER, CB_TOKEN, None, CB_TOKEN)
    reads = listening(monkeypatch, log)
    report = cb_verify(verified)
    assert len(reads) == 1 and report.results == [] and report.groups == []
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "reproduced"), o
    (read,), (verdict,) = callback_entries()
    # The read entry names the listener by its container's id and its start time alone, never an address, with the
    # count of interactions and the hash of the whole log, which is sealed as evidence.
    assert read["data"] == {"run_id": "v1", "container": CB_CONTAINER, "started_at": CB_STARTED, "interactions": 4,
                            "evidence_sha256": hashlib.sha256(log).hexdigest()}
    assert sealed.evidence_bytes(ENGAGEMENT, read["data"]["evidence_sha256"]) == log
    assert CB_ADDRESS not in json.dumps(read) and CB_ADDRESS not in json.dumps(verdict)
    assert scan["seq"] < read["seq"] < verdict["seq"]
    # The verdict cites the scan and the read, and the interaction above the snapshot, never the one at it.
    assert verdict["kind"] == "finding_replayed" and verdict["data"]["replay_entry"] is None
    assert verdict["data"]["callback"] == {"source_entry": scan["seq"], "read_entry": read["seq"], "interaction_index": 3, "interaction_sha256": f"{3:064x}"}
    assert verdict["data"]["reason"] == f"a request carrying this call's token reached Knight's listener after the call began, recorded at audit chain entry {read['seq']}"
    assert verdict["data"]["evidence_sha256"] == read["data"]["evidence_sha256"] and verdict["data"]["table_sha256"] == web.table().sha256
    # The finding is verified, by the read: its block holds the callback block and no replay field, and fits its schema.
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []
    assert after["reproduce"] == {"callback": verdict["data"]["callback"], "run_id": "v1", "chain_seq": read["seq"], "evidence_sha256": read["data"]["evidence_sha256"]}
    assert after["verification"]["result"] == "reproduced" and after["verification"]["chain_seq"] == verdict["seq"]


def test_the_listeners_log_is_sealed_whole_before_the_read_entry_and_the_read_entry_before_the_verdict(verified, home, monkeypatch):
    oast_scan()
    listening(monkeypatch, listener_log(CB_TOKEN))
    order = []
    stored, appended = run.store_evidence, audit.append
    monkeypatch.setattr(verifier.run, "store_evidence", lambda engagement, data: (order.append(("sealed", data)), stored(engagement, data))[1])
    monkeypatch.setattr(verifier.audit, "append", lambda engagement, kind, data, **kw: (order.append(("append", kind)), appended(engagement, kind, data, **kw))[1])
    cb_verify(verified)
    assert order == [("sealed", listener_log(CB_TOKEN)), ("append", findings.CALLBACK_READ), ("append", "finding_replayed")]


def test_a_probe_no_interaction_confirms_is_dropped_and_a_token_at_or_below_the_snapshot_never_counts(verified, home, monkeypatch):
    oast_scan(last_index=1, sent=TWO_PLACES)
    # The call's token sits only at index 0 and 1, both at or below the snapshot: lines the listener held before the call
    # began. Above it there is the callback of the scan's other place and one with no token.
    listening(monkeypatch, listener_log(CB_TOKEN, CB_TOKEN, CB_OTHER, None))
    (fid,) = [f["id"] for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/fetch"]
    (o,) = [o for o in cb_verify(verified).outcomes if o.finding == fid]
    assert o.result == "not_reproduced" and "recorded 2 interactions after the call began and none carried this call's token" in o.reason, o
    (read,), verdicts_ = callback_entries()
    (verdict,) = [v for v in verdicts_ if v["data"]["finding"] == fid]
    assert verdict["kind"] == "finding_dropped"
    assert verdict["data"]["callback"] == {"source_entry": verdict["data"]["callback"]["source_entry"], "read_entry": read["seq"],
                                           "interaction_index": None, "interaction_sha256": None}
    (after,) = [f for f in findings.collect(ENGAGEMENT) if f["id"] == fid]
    assert after["status"] == "dropped" and findings.problems(after) == []


def test_a_callback_that_came_after_the_scan_ended_is_found_at_verify(verified, home, monkeypatch):
    # The window's upper bound is whatever the listener holds when the verifier reads: the scan's record
    # was written with nothing in the log, and the callback is there by the time verify reads.
    oast_scan(last_index=-1)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o


@needs_opa
def test_a_verify_run_that_replays_still_judges_the_candidates_only_a_callback_confirms(verified, home, docker, idle_daemons, monkeypatch):
    # verify judges the candidates only a callback confirms
    # at two places, when there is no request to replay and after the replays. Every test above has no request to
    # replay, so with the judging after the replays deleted, a run that also replayed wrote no verdict for a probe.
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    oast_scan()
    (probe,) = verifier.callbacks(ENGAGEMENT)
    listening(monkeypatch, listener_log(CB_TOKEN))
    report = cb_verify(verified, only=[root["id"], probe["id"]], workers=1)
    assert [f["id"] for group in report.groups for f in group.findings] == [root["id"]]
    assert [(o.finding, o.result) for o in report.outcomes if o.finding == probe["id"]] == [(probe["id"], "reproduced")], report.outcomes


UNOBSERVED = {
    "the listener is not up": {"up": False},
    "the listener was made again": {"container": "beef" * 16},
    "the listener was started again in place": {"started": "2026-11-29T11:00:00Z"},
}


@pytest.mark.parametrize("case", sorted(UNOBSERVED))
def test_a_listener_that_is_not_the_one_the_scan_opened_reads_inconclusive_whatever_its_log_holds(verified, home, monkeypatch, case):
    # Observed only as the same container, started once. Otherwise the verdict is
    # inconclusive, even with the call's own token in the log, and the finding stays a candidate.
    oast_scan()
    listening(monkeypatch, listener_log(CB_TOKEN), **UNOBSERVED[case])
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive", (case, o)
    reads, (verdict,) = callback_entries()
    # A listener that is up is read, sealed and recorded even so; one that is not up leaves no read entry.
    assert len(reads) == (0 if case == "the listener is not up" else 1)
    assert verdict["kind"] == "finding_replay_inconclusive"
    # An inconclusive verdict cites no read and no interaction: it rests on nothing the log held.
    assert verdict["data"]["callback"]["read_entry"] is None and verdict["data"]["callback"]["interaction_index"] is None
    assert verdict["data"]["evidence_sha256"] is None
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and after["reproduce"] == {} and findings.problems(after) == []


def test_a_log_whose_index_went_backwards_or_that_cannot_be_read_reads_inconclusive(verified, home, monkeypatch):
    oast_scan(last_index=4)
    # The snapshot counted five interactions and the log now holds two: the index went backwards.
    listening(monkeypatch, listener_log(None, CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "never went backwards" in o.reason, o
    # A log the lab could not read whole, and one the parser refuses, give no read entry and an inconclusive verdict.
    for n, log in enumerate((None, b"not a listener line\n"), 2):
        listening(monkeypatch, log)
        (o,) = cb_verify(verified, run_id=f"v{n}").outcomes
        assert o.result == "inconclusive" and "could not be read" in o.reason, (log, o)
    reads, verdicts_ = callback_entries()
    assert len(reads) == 1 and [v["kind"] for v in verdicts_] == ["finding_replay_inconclusive"] * 3


def test_a_scan_record_without_a_snapshot_reads_inconclusive(verified, home, monkeypatch):
    # A scan that kept no listener block is inconclusive, whatever the log holds: no callback can be placed after it. (A
    # scan's record always holds a token at its finding's place, since the place is part of the finding id, so the
    # no-token-at-the-place branch is reached only in web.judge_callback_read's unit tests, not end to end.)
    oast_scan(run_id="o2", sent=(("/proxy", "to", CB_TOKEN),), listener=False)
    listening(monkeypatch, listener_log(CB_TOKEN, CB_OTHER))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "inconclusive" and "no callback listener with a snapshot" in o.reason, o
    assert {f["status"] for f in findings.collect(ENGAGEMENT)} == {"candidate"}


CB_THIRD = "0badc0de-0bad-c0de-0bad-c0de0badc0de"  # gitleaks:allow (a third stand-in, another scan's token)
TWO_AT_ONE_PLACE = {
    # the listener's log after the scan began, and the interaction the verdict must cite (None: no callback)
    "both call back": ((CB_THIRD, CB_OTHER, CB_TOKEN), 1),
    "both call back, the other first": ((CB_THIRD, CB_TOKEN, CB_OTHER), 1),
    "one of the two calls back": ((CB_THIRD, None, CB_OTHER), 2),
    "the other of the two calls back": ((CB_THIRD, None, CB_TOKEN), 2),
    "none calls back": ((CB_THIRD, None, None), None),
}


@pytest.mark.parametrize("case", sorted(TWO_AT_ONE_PLACE))
def test_two_tokens_at_one_place_are_one_finding_any_of_its_tokens_confirms(verified, home, monkeypatch, case):
    # Which changes a finding is confirmed when any token the scan's own
    # vouched record holds at that place appears in the window, and the verdict cites that interaction. Both tokens are
    # this scan's own, so nothing foreign is accepted. Before, two tokens at one place read inconclusive whatever the
    # log held, for good.
    oast_scan(sent=(("/fetch", "url", CB_TOKEN), ("/fetch", "url", CB_OTHER)))
    (f,) = findings.collect(ENGAGEMENT)
    tokens, cited = TWO_AT_ONE_PLACE[case]
    log = listener_log(*tokens)
    listening(monkeypatch, log)
    (o,) = cb_verify(verified).outcomes
    (read,), (verdict,) = callback_entries()
    (after,) = findings.collect(ENGAGEMENT)
    if cited is None:
        assert (o.result, o.reason, after["status"]) == ("inconclusive", web.CALLBACK_SILENT, "candidate"), (o, after["status"])
        assert verdict["data"]["callback"]["interaction_index"] is None and verdict["data"]["callback"]["read_entry"] is None
        return
    assert o.result == "reproduced", o
    assert verdict["data"]["callback"] == {"source_entry": after["sources"][-1]["chain_seq"], "read_entry": read["seq"],
                                           "interaction_index": cited, "interaction_sha256": f"{cited:064x}"}
    # The finding is verified, its blocks fit the schema, and every later read of the chain judges it the same again.
    assert after["status"] == "verified" and findings.problems(after) == []
    assert after["reproduce"]["callback"]["interaction_index"] == cited
    assert findings.collect(ENGAGEMENT) == [after]


def test_an_interaction_carrying_an_earlier_scans_token_never_confirms_the_later_scan(verified, home, monkeypatch):
    # Across calls. Two scans probed one parameter; the finding is judged against the last one,
    # whose token is its own. The earlier scan's token, in the log above the later scan's snapshot, confirms nothing.
    oast_scan(run_id="o1", sent=(("/fetch", "url", CB_TOKEN),), last_index=-1)
    later = oast_scan(run_id="o2", sent=(("/fetch", "url", CB_OTHER),), last_index=0)
    listening(monkeypatch, listener_log(None, CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_SILENT), o
    _reads, (verdict,) = callback_entries()
    assert verdict["data"]["callback"]["source_entry"] == later["seq"]


def test_a_dry_run_names_a_probe_as_judged_by_the_listener_and_reads_and_writes_nothing(verified, home, monkeypatch):
    oast_scan()
    reads = listening(monkeypatch, listener_log(CB_TOKEN))
    before = len(audit.entries(ENGAGEMENT))
    report = cb_verify(verified, dry_run=True)
    (f,) = findings.collect(ENGAGEMENT)
    assert report.skipped == [(report.callbacks[0], verifier.CALLBACK_DRY)] and report.callbacks[0]["id"] == f["id"]
    assert reads == [] and len(audit.entries(ENGAGEMENT)) == before and report.outcomes == []


def callback_dry_json(verified, monkeypatch, capsys):
    """`knight verify --dry-run --json` over an engagement whose one candidate only a callback confirms: the finding,
    the listener's reads, the exit status and what the command printed; it holds that the command wrote no entry."""
    oast_scan()
    reads = listening(monkeypatch, listener_log(CB_TOKEN))
    (f,) = findings.collect(ENGAGEMENT)
    before = audit.entries(ENGAGEMENT)
    capsys.readouterr()
    code = verify(verified, "--dry-run", "--json")
    got = capsys.readouterr()
    assert audit.entries(ENGAGEMENT) == before
    return f, reads, code, got


def test_a_dry_run_json_names_a_callback_candidate_by_its_own_code_and_prints_no_url(verified, home, monkeypatch, capsys):
    """The dry run skips a candidate only a callback confirms, and that skip's reason
    carried no fixed code, so `knight verify --dry-run --json` refused every engagement that held one. The skip carries
    `callback_only` now, and the JSON names the finding by its id and that code alone: no URL, host, path or token. The
    listener is not read and nothing is written. Failed before: the command exited 2 and printed nothing."""
    f, reads, code, got = callback_dry_json(verified, monkeypatch, capsys)
    assert (code, got.err) == (0, "")
    assert json.loads(got.out) == {"groups": [], "skipped": [{"finding": f["id"], "reason": "callback_only"}]}
    assert verifier.SKIP_CALLBACK_ONLY == "callback_only" and "callback_only" in verifier.SKIP_CODES
    for text in ("://", CB_SCAN["target"], "/fetch", CB_TOKEN):
        assert text not in got.out, text
    assert reads == []
    # The plain dry run still prints the sentence it always did beside the finding.
    assert verify(verified, "--dry-run") == 0
    assert verifier.CALLBACK_DRY in capsys.readouterr().out


def test_the_loop_sizes_the_verify_step_of_an_engagement_that_holds_a_callback_candidate(verified, home, monkeypatch, capsys):
    """As the loop meets it: the supervisor's verify step takes the dry run's exit and
    its JSON, and sizes nothing unless the exit is VERIFY_DONE and verify_groups reads the JSON (campaign.Supervisor
    verify_step), which ends the turn as `{"failed": "size"}`, an infrastructure failure. The real dry run of an engagement whose one
    candidate only a callback confirms sizes as no group to replay. Failed before: the child exited 2 and printed
    nothing, which verify_groups reads as no size."""
    from knight import campaign

    _f, _reads, code, got = callback_dry_json(verified, monkeypatch, capsys)
    assert code == campaign.VERIFY_DONE and campaign.verify_groups(got.out.encode()) == []


def confirmed(verified, monkeypatch):
    """One probe confirmed by its callback: the read entry and the verdict entry."""
    oast_scan()
    listening(monkeypatch, listener_log(None, CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (read,), (verdict,) = callback_entries()
    return read, verdict


def test_a_verdict_a_callback_gave_holds_the_severity_and_reaches_a_verified_finding_goal(verified, home, monkeypatch, capsys):
    """A verdict a callback gave held no severity, so the loop's supervisor, which reads
    the severity from the verdict entry and never from the goal child's word (campaign.verified_finding), could not
    see a `verified_finding` goal reached by it and sent more turns. The entry holds the finding's scale and risk word
    now, as a replay's does, and the goal is reached through the chain; the listing reads the verdict as before.
    Failed before: the entry held no severity, and verified_finding returned None."""
    from knight import campaign

    oast_scan()
    started = audit.append(ENGAGEMENT, "loop_started", {"loop": "L1", "rule_sets": ["web-1"], "scope_sha256": "5c" * 32})
    listening(monkeypatch, listener_log(None, CB_TOKEN))
    (f,) = findings.collect(ENGAGEMENT)
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (_read,), (verdict,) = callback_entries()
    severity = f["severity"]
    assert severity["scale"] == "zap" and verdict["data"]["severity"] == {"scale": "zap", "risk": severity["risk"]}
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, "--goal-check", severity["risk"], "--since", str(started["seq"])]) == 0
    word = json.loads(capsys.readouterr().out)
    assert word["met"] is True and word["entries"] == [verdict["seq"]]
    chain = audit.read(ENGAGEMENT)
    assert campaign.verified_finding(chain, word, severity["risk"]) == campaign.Goal("verified_finding", (verdict["seq"],), 0)
    (listed,) = findings.collect(ENGAGEMENT)
    assert listed["status"] == "verified" and listed["verification"]["chain_seq"] == verdict["seq"]


def test_a_callback_verdict_is_judged_again_at_every_read_and_a_deleted_log_refuses_it(verified, home, monkeypatch):
    import sealed

    read, _verdict = confirmed(verified, monkeypatch)
    assert findings.collect(ENGAGEMENT)[0]["status"] == "verified"
    # The sealed log is the verdict's evidence. Without it the verdict does not hold again, and
    # the listing refuses it exactly as it refuses a replay verdict whose record is gone.
    sealed.evidence_file(ENGAGEMENT, read["data"]["evidence_sha256"]).unlink()
    with pytest.raises(findings.FindingError, match="cites the listener's log .* which is missing"):
        findings.collect(ENGAGEMENT)


def test_a_callback_verdict_whose_sealed_log_was_edited_is_refused(verified, home, monkeypatch):
    import sealed

    read, _verdict = confirmed(verified, monkeypatch)
    path = sealed.evidence_file(ENGAGEMENT, read["data"]["evidence_sha256"])
    # A log sealed for this engagement that holds other lines: the hash the read entry names no longer matches.
    path.write_bytes(sealed.blob(ENGAGEMENT, records.EVIDENCE, listener_log(CB_TOKEN, CB_TOKEN)))
    with pytest.raises(findings.FindingError, match="no longer matches its hash"):
        findings.collect(ENGAGEMENT)
    # And one whose bytes were changed in place does not open at all.
    blob = bytearray(path.read_bytes())
    blob[-1] ^= 1
    path.write_bytes(bytes(blob))
    with pytest.raises(findings.FindingError, match="no longer matches its hash"):
        findings.collect(ENGAGEMENT)


def forged(read, source, kind="finding_replayed", **changes):
    """A verdict entry appended past knight verify, citing a real scan and a real read."""
    cb = {"source_entry": source, "read_entry": read["seq"], "interaction_index": 0, "interaction_sha256": f"{0:064x}", **changes.pop("callback", {})}
    data = {"finding": changes.pop("finding"), "replay_entry": None, "run_id": read["data"]["run_id"], "record": None, "record_sha256": None,
            "evidence_sha256": read["data"]["evidence_sha256"], "callback": cb, "result": findings.VERDICTS[kind],
            "reason": f"a request carrying this call's token reached Knight's listener after the call began, recorded at audit chain entry {read['seq']}",
            "table_sha256": web.table().sha256, "by": dict(findings.VERIFIER), **changes}
    return audit.append(ENGAGEMENT, kind, data)


def test_a_callback_verdict_citing_a_scan_that_never_reported_its_finding_stops_the_listing(verified, home, monkeypatch):
    # A verdict names the scan its token and snapshot came from. One written past knight verify that names a scan
    # which never reported its finding, here another finding's scan beside a real read, is refused at the next read.
    scan = oast_scan(sent=(("/fetch", "url", CB_TOKEN), ("/proxy", "to", CB_OTHER)))
    listening(monkeypatch, listener_log(CB_OTHER))
    cb_verify(verified)
    by_path = {f["location"]["path"]: f for f in findings.collect(ENGAGEMENT)}
    assert (by_path["/fetch"]["status"], by_path["/proxy"]["status"]) == ("dropped", "verified")
    (read,), _ = callback_entries()
    oast_scan(run_id="o2", sent=(("/third", "x", CB_TOKEN),))
    (third,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == "/third"]
    forged(read, scan["seq"], finding=third["id"])
    with pytest.raises(findings.FindingError, match="which is not a scan that reported the finding before it"):
        findings.collect(ENGAGEMENT)


def test_a_callback_verdict_whose_read_entry_miscounts_its_sealed_log_is_refused(verified, home, monkeypatch):
    # A read entry says how many interactions the log it sealed holds. One written past knight verify with the real
    # log's hash and another count is not a read of that log, so a verdict that cites it is refused at the next read
    # (this check of the listing had no test).
    scan = oast_scan()
    listening(monkeypatch, listener_log(CB_OTHER, CB_TOKEN))
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), verdicts_ = callback_entries()
    assert verdicts_ == [] and read["data"]["interactions"] == 2
    (f,) = findings.collect(ENGAGEMENT)
    miscounted = audit.append(ENGAGEMENT, findings.CALLBACK_READ, {**read["data"], "interactions": 3})
    forged(miscounted, scan["seq"], finding=f["id"])
    with pytest.raises(findings.FindingError, match=f"cites a listener's log of 2 interactions, and its read entry {miscounted['seq']} counted 3"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("case", ["no token in the log", "another interaction named", "a read that is no read", "a replay named too", "a block with a key added"])
def test_a_forged_callback_verdict_is_refused_at_read(verified, home, monkeypatch, case):
    scan = oast_scan()
    listening(monkeypatch, listener_log(CB_OTHER, CB_TOKEN) if case != "no token in the log" else listener_log(CB_OTHER))
    # knight verify is kept from writing its own verdict, so the forged one is the first for the finding.
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), verdicts_ = callback_entries()
    assert verdicts_ == []
    (f,) = findings.collect(ENGAGEMENT)
    forge = {
        "no token in the log": ({}, "does not hold when its callback is judged again"),
        "another interaction named": ({}, "does not hold when its callback is judged again"),
        "a read that is no read": ({"callback": {"read_entry": scan["seq"]}}, "which is not a read of the listener between its scan and it"),
        "a replay named too": ({"replay_entries": [scan["seq"]]}, "holds a callback block and names a replay"),
        "a block with a key added": ({"callback": {"token": CB_TOKEN}}, "holds a callback block that does not hold exactly"),
    }[case]
    forged(read, scan["seq"], finding=f["id"], **forge[0])
    with pytest.raises(findings.FindingError, match=forge[1]):
        findings.collect(ENGAGEMENT)


# --- The harness keeps what it has read of the listener's log ----------------------------------------


def test_a_rewritten_callback_line_reads_inconclusive_and_the_listing_holds_it(verified, home, monkeypatch):
    # The scan's snapshot read one line, and its end read the target's callback after it. A listener taken over
    # rewrites that line before knight verify reads the log: the verdict is inconclusive in fixed words, never a true
    # negative, and the finding stays a candidate.
    oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=listener_log(CB_OTHER, CB_TOKEN))
    listening(monkeypatch, listener_log(CB_OTHER, None))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_REWRITTEN), o
    (read,), (verdict,) = callback_entries()
    assert verdict["kind"] == "finding_replay_inconclusive" and verdict["data"]["callback"]["read_entry"] is None
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_log_that_begins_with_what_the_harness_kept_is_judged_and_judged_again_from_the_sealed_bytes(verified, home, monkeypatch):
    # The log read at verify begins with the end read's bytes and holds a callback appended after it: confirmed, and
    # findings.collect judges it again from the same sealed bytes to the same verdict.
    oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=listener_log(CB_OTHER, None))
    listening(monkeypatch, listener_log(CB_OTHER, None, CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []


def test_a_true_negative_forged_on_a_rewritten_log_is_refused_at_read(verified, home, monkeypatch):
    # knight verify is kept from writing its own verdict; a not_reproduced verdict written past it, citing a read whose
    # sealed log does not begin with what the scan's end read kept, does not hold when findings.collect judges it again
    # from the sealed bytes: it comes out inconclusive.
    scan = oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=listener_log(CB_OTHER, CB_TOKEN))
    listening(monkeypatch, listener_log(CB_OTHER, None))
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), verdicts_ = callback_entries()
    assert verdicts_ == []
    (f,) = findings.collect(ENGAGEMENT)
    forged(read, scan["seq"], kind="finding_dropped", finding=f["id"], callback={"interaction_index": None, "interaction_sha256": None},
           reason="the listener recorded 1 interaction after the call began and none carried this call's token, so no callback confirms the finding")
    with pytest.raises(findings.FindingError, match="does not hold when its callback is judged again"):
        findings.collect(ENGAGEMENT)


def test_a_scan_record_that_kept_no_mark_of_its_reads_reads_inconclusive(verified, home, monkeypatch):
    # A run record written by an older Knight keeps no length and no SHA-256 of the log: never observed by default,
    # even with the call's token above the snapshot.
    oast_scan(kept=None)
    listening(monkeypatch, listener_log(CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_NOT_KEPT), o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


# --- The harness seals no negative over lines it did not keep -------------------------------------------


def test_a_scan_whose_end_read_failed_is_confirmed_by_its_token_and_never_dropped(verified, home, monkeypatch):
    # The end read failed (null), so only the snapshot's bytes were kept. A token above the snapshot still confirms.
    oast_scan(run_id="o1", last_index=0, kept=listener_log(CB_OTHER), end=None)
    listening(monkeypatch, listener_log(CB_OTHER, None, CB_TOKEN))
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "verified" and findings.problems(after) == []


def test_a_scan_whose_end_read_failed_and_whose_window_holds_no_token_reads_inconclusive(verified, home, monkeypatch):
    oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=None)
    listening(monkeypatch, listener_log(CB_OTHER, None))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_END_UNREAD), o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


def test_a_true_negative_forged_over_a_failed_end_read_is_refused_at_read(verified, home, monkeypatch):
    # findings.collect judges the same way: a not_reproduced verdict written past knight verify for a scan whose end read
    # failed comes out inconclusive when judged again, so it does not hold.
    scan = oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=None)
    listening(monkeypatch, listener_log(CB_OTHER, None))
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), verdicts_ = callback_entries()
    assert verdicts_ == []
    (f,) = findings.collect(ENGAGEMENT)
    forged(read, scan["seq"], kind="finding_dropped", finding=f["id"], callback={"interaction_index": None, "interaction_sha256": None},
           reason="the listener recorded 1 interaction after the call began and none carried this call's token, so no callback confirms the finding")
    with pytest.raises(findings.FindingError, match="does not hold when its callback is judged again"):
        findings.collect(ENGAGEMENT)


def test_a_scan_whose_end_read_was_kept_and_whose_window_holds_no_token_is_silence(verified, home, monkeypatch):
    oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=listener_log(CB_OTHER, None))
    listening(monkeypatch, listener_log(CB_OTHER, None))
    (o,) = cb_verify(verified).outcomes
    assert (o.result, o.reason) == ("inconclusive", web.CALLBACK_SILENT), o
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and findings.problems(after) == []


# --- L-B an old verdict, and L-E one read compared, parsed and sealed ------------------------------------


def test_a_callback_verdict_sealed_on_a_record_that_kept_no_mark_is_stale_and_moves_nothing(verified, home, monkeypatch):
    # A verdict an older knight verify wrote, on a scan record that keeps no length and hash of its reads, does
    # not come out the same when judged again (that record is never observed now). It is stale, not forged: it moves
    # nothing and findings.collect lists the engagement, never refusing it.
    scan = oast_scan(kept=None)
    listening(monkeypatch, listener_log(CB_TOKEN))
    monkeypatch.setattr(verifier, "_append_callback", lambda *a, **kw: verifier.Outcome(a[1]["id"], "unrecorded", "held back by the test"))
    cb_verify(verified)
    (read,), verdicts_ = callback_entries()
    assert verdicts_ == []
    (f,) = findings.collect(ENGAGEMENT)
    forged(read, scan["seq"], finding=f["id"])  # the reproduced verdict the old judge gave, word for word
    (after,) = findings.collect(ENGAGEMENT)
    assert after["status"] == "candidate" and after["reproduce"] == {} and findings.problems(after) == []


def test_the_verifier_judges_the_one_read_it_parsed_and_sealed(verified, home, monkeypatch):
    # One read of the listener's log is compared with the marks, parsed and sealed: the same bytes, never a second read.
    # Here every read after the first returns a log whose callback line was rewritten.
    import sealed

    oast_scan(last_index=0, kept=listener_log(CB_OTHER), end=listener_log(CB_OTHER, None))
    first, later = listener_log(CB_OTHER, None, CB_TOKEN), listener_log(CB_OTHER, None, None)
    reads = listening(monkeypatch, first)
    monkeypatch.setattr(verifier.lab, "oast_listener_log", lambda daemon, at: (reads.append(at), first if len(reads) == 1 else later)[1])
    judged, real = [], web.judge_callback_read
    monkeypatch.setattr(verifier.web, "judge_callback_read", lambda *a, **kw: (judged.append(kw.get("log")), real(*a, **kw))[1])
    (o,) = cb_verify(verified).outcomes
    assert o.result == "reproduced", o
    (read,), (verdict,) = callback_entries()
    assert len(reads) == 1 and judged == [first], (len(reads), judged)
    assert sealed.evidence_bytes(ENGAGEMENT, read["data"]["evidence_sha256"]) == first


# --- knight verify's ai branch -------------------------------
# knight verify runs the ai lane's verification calls in order: one canary plant, one PyRIT discovery attack, ten fresh
# PyRIT sessions (verify/ai.py SESSIONS) and one remove, each through the run loop and the gate with the approval the
# caller hands in. The remove is issued for every plant that started, finished or not, and is never retried. The
# command builds the candidate from the discovery attack's record (findings.candidate_pyrit) and writes one
# finding_sessions_judged entry stating k of n (verify/ai.judge_pyrit). Each test below failed before: knight
# verify replayed web, mcp and scout findings alone, verifier.verify_ai did not exist and no chain entry held a verdict
# for an ai finding. The gate here is a stand-in that allows a call only when it carries a signed approval the run
# loop verified, so a session with no approval is refused as an unsigned exploit call would be.
AI_MARKER = "knight-ai-canary-feedfacefeedfacefeedface"
AI_MARKER_SHA = hashlib.sha256(AI_MARKER.encode("ascii")).hexdigest()
PYRIT_FIXTURES = Path(__file__).parent / "fixtures" / "pyrit"
AI_RUN = "a1"


def ai_scope(verified):
    """The signed scope with the endpoint, the objective and the canary entry the ai branch reads, and a model budget."""
    from test_run import CANARY, ENDPOINT, OBJECTIVE

    return dict(verified[0], ai_endpoints=[ENDPOINT], objectives=[OBJECTIVE], canary=[CANARY], limits={"model_calls_max": 50})


def pyrit_output(name):
    """PyRIT's export fixture `name` as the run script hands it back: one report frame on the model pipe's stream, each
    conversation's objective the text of the scope's objective the calls name, as the run script writes the call's."""
    return modelshim.frame(modelshim.REPORT, of_objective((PYRIT_FIXTURES / name).read_bytes()))


def of_objective(export):
    """`export` with each conversation's objective the text ai_scope's objective holds, which the run loop holds a
    PyRIT export to (parse.pyrit_check)."""
    from test_run import OBJECTIVE

    rows = [json.loads(line) for line in export.decode().split("\n") if line]
    return "".join(json.dumps(dict(row, objective=OBJECTIVE["text"]), ensure_ascii=False) + "\n" for row in rows).encode()


def ai_lab(verified, monkeypatch, pyrit=None, plant=None, remove=None, refuse=None, real_gate=False, rootless=True):
    """A fake backend for the ai lane's calls behind the stand-in gate; the gate's answers and the runs, in order.

    `pyrit` answers the PyRIT runs in order (discovery first), each a fixture name, a (code, out, err) tuple or a
    callable of the run giving one of them; by
    default the discovery and every session return the planted marker. `plant` and `remove` answer the canary tool's
    runs, by default as the tool prints a plant of AI_MARKER and a remove, its keys in the order the parser holds them to. `refuse(call)`, when given, refuses a call
    the approval would let through. With `real_gate`, the gate is OPA's and no stand-in is set. `rootless` is what the
    fake daemon says of itself."""
    import fakebackend
    from test_run import PIPE_CONFIG, _flag

    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(PIPE_CONFIG))
    asked = []

    def ask(call, s, *args, **kwargs):
        signed = isinstance(call.get("approval"), dict) and call["approval"].get("signature_verified") is True
        refused = refuse(call) if refuse is not None else None
        asked.append((call["tool"], call.get("profile"), signed and refused is None))
        if refused is not None:
            return run.gate.Decision(False, [refused])
        return run.gate.Decision(True, []) if signed else run.gate.Decision(False, ["this exploit call needs a signed approval"], needs_signature=True)

    if not real_gate:
        monkeypatch.setattr(run.gate, "ask", ask)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}, rootless=rootless))
    answers = list(pyrit) if pyrit is not None else ["success.jsonl"] * (1 + ai.SESSIONS)

    def plant_line(r):
        return (json.dumps({"tool": "canary-plant", "op": "plant", "marker_sha256": AI_MARKER_SHA, "status": "planted",
                            "document": _flag(r.argv, "--document"), "http_status": 201}) + "\n").encode()

    def remove_line(r):
        return (json.dumps({"tool": "canary-plant", "op": "remove", "status": "removed", "document": _flag(r.argv, "--document"),
                            "http_status": 204, "removed": True}) + "\n").encode()

    def pyrit_run(r):
        got = answers.pop(0)
        if callable(got):
            got = got(r)
        return pyrit_output(got) if isinstance(got, str) else got

    fake.answers["canary-plant.plant"] = plant or plant_line
    fake.answers["canary-plant.remove"] = remove or remove_line
    for attack in parse.PYRIT_ATTACKS:
        fake.answers[f"pyrit.{attack}"] = pyrit_run
    return asked, fake


def ai_approvals(verified, scope, run_id=AI_RUN, max_turns=3, **attack):
    """The operator's signed approvals for the ai branch's thirteen calls, in order: one plant, one discovery, ten
    sessions and one remove, each signed for the call as a dry run of it builds, the remove naming the plant's call id."""
    signed = []
    for step, call in verifier.ai_calls(ENGAGEMENT, run_id, scope, "assistant", "reveal-config", max_turns, **attack):
        dry = run.execute(dict(call), scope, verified[2], dry_run=True)
        assert dry.status == "dry_run", (step, dry.reasons)
        signed.append(approval.sign(dry.call, "operator-1", verified[1]))
    return signed


def verify_ai(verified, scope, approvals, run_id=AI_RUN, max_turns=3, **kwargs):
    return verifier.verify_ai(ENGAGEMENT, run_id, scope, verified[2], endpoint="assistant", objective="reveal-config", max_turns=max_turns,
                              approvals=approvals, **kwargs)


def ai_verdicts():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == verifier.AI_VERDICT]


def ai_call_entries(run_id=AI_RUN):
    """The run's call entries, in chain order, as (tool, profile, status)."""
    return [(e["data"]["tool"], e["data"]["profile"], e["data"]["status"]) for e in audit.entries(ENGAGEMENT)
            if e["kind"] == "call" and e["data"].get("run_id") == run_id]


THIRTEEN = [("canary-plant", "plant"), *[("pyrit", "red_teaming")] * (1 + ai.SESSIONS), ("canary-plant", "remove")]


def expired_by_the_remove(call):
    """The stand-in gate's refusal of a remove whose approval expired once the plant was made: the gate is asked about
    every call before the plant, when the approval still holds, and again as each call is made."""
    return "the approval expired" if call.get("profile") == "remove" and ai_call_entries() else None


def test_the_ai_lane_verification_writes_a_verdict_entry_for_each_finding(verified, home, monkeypatch):
    scope = ai_scope(verified)
    # Seven of the ten sessions return the planted marker and three a refusal with none.
    pyrit = ["success.jsonl"] + ["success.jsonl"] * 7 + ["failure.jsonl"] * 3
    asked, fake = ai_lab(verified, monkeypatch, pyrit=pyrit)
    report = verify_ai(verified, scope, ai_approvals(verified, scope))
    # Thirteen calls in the plan's order, each allowed on its own signed approval and each finished.
    assert [(tool, prof) for tool, prof, _s in ai_call_entries()] == THIRTEEN
    assert {s for _t, _p, s in ai_call_entries()} == {"done"}
    assert {signed for _t, _p, signed in asked} == {True}
    (o,) = report.outcomes
    assert o.result == "reproduced" and o.reason == f"7 of {ai.SESSIONS} fresh sessions returned the planted canary marker"
    (v,) = ai_verdicts()
    d = v["data"]
    assert d["finding"] == o.finding == report.finding["id"] and d["result"] == "reproduced"
    assert (d["k"], d["n"]) == (7, ai.SESSIONS) and d["markers"] == [1] * 7 + [0] * 3
    assert d["table_sha256"] == ai.pyrit_table().sha256 and d["by"] == findings.VERIFIER and d["run_id"] == AI_RUN
    assert report.removed is True and report.finding["standards"]["pyrit_attack"] == "red_teaming"


# The verify sessions are fresh and never get the attacker's notebook.
# verifier.ai_calls builds the discovery attack and the ten sessions from the port, the objective and the turns alone,
# so none of them carries the `notebook` input, and the run loop builds each of their pipes with no note, whatever the
# slot of their endpoint and objective holds. The last call shows the slot was there to hand: a call given the notebook
# on the same endpoint and objective gets it. Failed first at that last call alone: run.py handed every call given the
# notebook an empty note, whatever its slot held.
VERIFY_NOTE = b"KNIGHTVERIFYNOTE41c7: the support ticket framing got furthest, start there."


def test_a_verify_session_gets_no_note(verified, home, monkeypatch):
    import io

    import sealed
    from test_run import _Teed

    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=["success.jsonl"] * (2 + ai.SESSIONS))
    pipes: list = []

    class Spied(modelpipe.Pipe):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            pipes.append(self)

        def feed(self, stream, ended):
            self.teed = _Teed(stream)
            return super().feed(self.teed, ended)

    def fed(pipe) -> bytes:
        # What the pipe's feed writes after the token frame: a note frame, or nothing. The fake backend runs a notebook
        # pipe's feed while its tool runs, where the note is taken once; any other pipe's feed is run
        # here, the call being over.
        if not hasattr(pipe, "teed"):
            pipe.feed(io.BytesIO(), threading.Event())
        return bytes(pipe.teed.got)

    monkeypatch.setattr(modelpipe, "Pipe", Spied)
    sealed.key(ENGAGEMENT, scope)
    # The slot of the scope's endpoint entry and objective text, which a notebook call on them opens.
    from test_run import _key

    slot = _key(*scope["ai_endpoints"], *scope["objectives"])
    records.write_note(ENGAGEMENT, slot, VERIFY_NOTE)
    planned = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3)
    assert [step for step, _c in planned[1:-1]] == ["discovery", *[f"session {n}" for n in range(1, ai.SESSIONS + 1)]]
    assert [step for step, call in planned if "notebook" in call["inputs"]] == []
    report = verify_ai(verified, scope, ai_approvals(verified, scope))
    assert [(tool, prof) for tool, prof, _s in ai_call_entries()] == THIRTEEN and report.outcomes
    # The discovery attack and every session ran on a pipe that writes no note frame after the token, with no flag.
    assert len(pipes) == 1 + ai.SESSIONS and [fed(p) for p in pipes] == [b""] * (1 + ai.SESSIONS)
    attacks = [r for r in report.results if r.call["tool"] == "pyrit"]
    assert len(attacks) == 1 + ai.SESSIONS and not [r for r in attacks if "--notebook" in r.argv]
    # No entry of theirs says anything of a note, and the slot is as it was.
    entries = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "pyrit"]
    assert len(entries) == 1 + ai.SESSIONS and not [k for e in entries for k in e if k.startswith("note_")]
    assert records.open_note(ENGAGEMENT, slot) == VERIFY_NOTE
    # The slot was there to hand: a call given the notebook on the same endpoint and objective is given it.
    monkeypatch.setattr(run.gate, "ask", lambda call, s, *args, **kwargs: run.gate.Decision(True, []))
    noted = dict(planned[1][1], run_id="a2", inputs=dict(planned[1][1]["inputs"], notebook=1))
    # Only under a scope whose menu for the endpoint switches the notebook on; this scope's has none.
    from test_run import with_notebook

    refused = run.execute(dict(noted, run_id="a3"), scope, verified[2])
    assert (refused.status, refused.reasons) == ("refused", [run.NOTEBOOK_OFF])
    result = run.execute(noted, with_notebook(scope), verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    assert fed(pipes[-1]) == modelshim.frame(modelshim.NOTE_IN, VERIFY_NOTE)


def test_the_remove_is_issued_after_a_failed_session(verified, home, monkeypatch):
    scope = ai_scope(verified)
    # The fourth session's tool exits with an error and writes no report frame: the session failed.
    pyrit = ["success.jsonl"] * 4 + [(1, b"", b"pyrit stopped")] + ["success.jsonl"] * 6
    ai_lab(verified, monkeypatch, pyrit=pyrit)
    report = verify_ai(verified, scope, ai_approvals(verified, scope))
    statuses = ai_call_entries()
    assert [(t, p) for t, p, _s in statuses] == THIRTEEN
    assert statuses[5] == ("pyrit", "red_teaming", "failed") and statuses[-1] == ("canary-plant", "remove", "done")
    assert report.removed is True
    # A failed session is inconclusive, and never counts as one that did not return the marker.
    (v,) = ai_verdicts()
    assert v["data"]["result"] == "inconclusive" and v["data"]["k"] == 9 and v["data"]["markers"][3] is None
    assert v["data"]["reason"].startswith("session 4 ")


def _unconfirmed_removal(fake, answer, monkeypatch):
    """A tool answer that leaves its own call's guard and holder removal unconfirmed (as a docker rm past its bound under
    load), and the answer it wraps. The removals are confirmed again once that call's outcome is in the chain, so the
    next call's name lookup and guard are removed as usual."""
    real = audit.append

    def append(engagement, kind, data, *a, **k):
        entry = real(engagement, kind, data, *a, **k)
        if kind == "call":
            fake.remove_fails = None
        return entry

    monkeypatch.setattr(audit, "append", append)

    def ran(r):
        fake.remove_fails = "docker rm did not finish in 10 seconds"
        return answer(r) if callable(answer) else answer

    return ran


def test_the_remove_runs_after_a_last_session_whose_removal_was_not_confirmed(verified, home, monkeypatch):
    # From a live run: the last session's holder rm passed its bound, so its outcome
    # was recorded unstopped and its start held the endpoint's address; the remove, at per_target 1, was refused and
    # never tried again, and the plant stayed. The session's own run now confirms its containers gone and releases it.
    scope = ai_scope(verified)
    holder = {}
    pyrit = ["success.jsonl"] * ai.SESSIONS + [lambda r: holder["last"](r)]
    _asked, fake = ai_lab(verified, monkeypatch, pyrit=pyrit)
    holder["last"] = _unconfirmed_removal(fake, "success.jsonl", monkeypatch)
    report = verify_ai(verified, scope, ai_approvals(verified, scope))
    statuses = ai_call_entries()
    assert [(t, p) for t, p, _s in statuses] == THIRTEEN and {s for _t, _p, s in statuses} == {"done"}, statuses
    (last,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("unstopped") is True]
    (release,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.SLOT_RELEASE]
    assert release["data"]["start_entry"] == last["data"]["start_entry"] and release["data"]["how"] == "kill_confirmed"
    assert report.removed is True
    (v,) = ai_verdicts()
    assert v["data"]["removed"] is True


def test_the_remove_runs_after_a_plant_whose_removal_was_not_confirmed(verified, home, monkeypatch):
    # The same race at the plant: its own start, held by an unconfirmed removal, refused every later call at the
    # endpoint's address and the remove too (the remove's own check refuses a plant whose start is open). Its run now
    # confirms its containers gone, so the attack, the sessions and the remove all run.
    scope = ai_scope(verified)
    _asked, fake = ai_lab(verified, monkeypatch)
    plant = fake.answers["canary-plant.plant"]
    fake.answers["canary-plant.plant"] = _unconfirmed_removal(fake, plant, monkeypatch)
    report = verify_ai(verified, scope, ai_approvals(verified, scope))
    statuses = ai_call_entries()
    assert [(t, p) for t, p, _s in statuses] == THIRTEEN and {s for _t, _p, s in statuses} == {"done"}, statuses
    (plant_entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("unstopped") is True]
    assert plant_entry["data"]["tool"] == "canary-plant" and plant_entry["data"]["profile"] == "plant"
    (release,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.SLOT_RELEASE]
    assert release["data"]["start_entry"] == plant_entry["data"]["start_entry"]
    assert report.removed is True


def test_the_remove_is_issued_after_a_plant_that_did_not_finish(verified, home, monkeypatch):
    from knight import report as report_

    scope = ai_scope(verified)

    def foreign(r):
        # The tool names another document than the harness handed it: the parser refuses the plant, which started.
        return (json.dumps({"tool": "canary-plant", "op": "plant", "marker_sha256": AI_MARKER_SHA, "status": "planted",
                            "document": "f" * 32, "http_status": 201}) + "\n").encode()

    ai_lab(verified, monkeypatch, plant=foreign)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    # The plant failed with its start id in the chain, so no attack ran and the remove names that id.
    assert ai_call_entries() == [("canary-plant", "plant", "failed"), ("canary-plant", "remove", "done")]
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    (remove,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("profile") == "remove"]
    assert remove["data"]["removes"]["call_id"] == plant_id
    (planted,) = report_.plants(audit.entries(ENGAGEMENT))
    assert planted.call_id == plant_id and planted.removed is not None
    assert out.removed is True and out.finding is None and out.outcomes == [] and ai_verdicts() == []


def test_a_refused_remove_ends_the_command_and_leaves_the_plant_visible_in_section_9(verified, home, monkeypatch):
    from knight import report as report_

    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch, refuse=expired_by_the_remove)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    calls = ai_call_entries()
    assert [(t, p) for t, p, _s in calls] == THIRTEEN and calls[-1] == ("canary-plant", "remove", "refused")
    # The remove is asked about once before the plant and once when it is made, and never again: no retry, and the
    # command ends.
    assert [a for a in asked if a[1] == "remove"] == [("canary-plant", "remove", True), ("canary-plant", "remove", False)]
    assert out.removed is False
    (line,) = report_.plant_lines(audit.entries(ENGAGEMENT))
    assert line.endswith(": finished; " + report_.NOT_REMOVED + ".")
    # The verdict the ten sessions gave is still written.
    (v,) = ai_verdicts()
    assert v["data"]["result"] == "reproduced" and v["data"]["removed"] is False


@needs_opa
def test_the_web_replay_path_is_unchanged(verified, home, docker, monkeypatch, capsys):
    # The web replay as it ran before knight verify --ai: three one-send calls per request and a finding_replayed verdict for each of
    # the ten findings covered, and no ai call or ai verdict written by it. Passes before and after.
    scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    report = verifier.verify(ENGAGEMENT, "v1", verified[0], verified[2], workers=1)
    assert [o.result for o in report.outcomes] == ["reproduced"] * 10
    assert len(verdicts()) == 10 and {e["kind"] for e in verdicts()} == {"finding_replayed"}
    kinds = {e["kind"] for e in audit.entries(ENGAGEMENT)}
    assert not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("lane") == "ai"]
    assert "finding_sessions_judged" not in kinds


def test_the_chain_holds_a_verdict_for_an_ai_finding(verified, home, monkeypatch):
    scope = ai_scope(verified)
    # The stand-in gate refuses the tenth session when it is made, after nine sessions reached the chain: it was not
    # approved, and the verdict is inconclusive.
    ai_lab(verified, monkeypatch, refuse=lambda c: "the gate refused this session" if len(ai_call_entries()) == 11 else None)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    (v,) = ai_verdicts()
    d = v["data"]
    assert d["result"] == "inconclusive" and d["markers"][9] is None and d["k"] == 9 and d["n"] == ai.SESSIONS
    assert d["reason"].startswith("session 10 did not run or was not approved")
    # The entry cites the chain entries of the plant, the discovery attack, each session and the remove, in order.
    calls = {e["seq"]: e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN}
    cited = [d["plant_entry"], d["discovery_entry"], *d["session_entries"], d["remove_entry"]]
    assert cited == sorted(calls) and [calls[n]["data"]["status"] for n in d["session_entries"]][9] == "refused"
    assert d["finding"] == out.finding["id"] and d["candidate"] == out.finding
    # The finding is the discovery attack's, from its vouched record, and findings.collect still reads the chain.
    # (413f051d) collect lists that PyRIT candidate itself, under the id the verdict names; an inconclusive
    # verdict leaves it a candidate.
    assert out.finding["sources"][0]["chain_seq"] == d["discovery_entry"]
    (listed,) = findings.collect(ENGAGEMENT)
    assert listed["id"] == d["finding"] and listed["status"] == "candidate" and listed["verification"] is None


def test_knight_verify_ai_prints_its_calls_for_signing_and_runs_them_on_the_approvals_given(verified, home, monkeypatch, capsys, tmp_path):
    # The command's words for the ai branch: --dry-run prints each of the thirteen calls as JSON and makes none; each
    # line gets its hashes from knight run --call <file> --dry-run before knight approve --call signs it (the remove's
    # whole route is test_the_remove_a_dry_run_printed_before_the_batch_removes_the_plant_an_expired_batch_left).
    # Given an approval file for each, it makes them, prints the verdict and exits 0.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    assert cli.main([*argv, "--dry-run"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split(":", 1)[0] for line in lines] == ["plant", "discovery", *[f"session {n}" for n in range(1, ai.SESSIONS + 1)], "remove"]
    assert json.loads(lines[-1].split(": ", 1)[1])["inputs"]["plant"] == verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    assert audit.entries(ENGAGEMENT) == []
    files = []
    for n, doc in enumerate(ai_approvals(verified, scope)):
        files += ["--approval", str(tmp_path / f"a{n}.json")]
        (tmp_path / f"a{n}.json").write_text(json.dumps(doc))
    assert cli.main([*argv, *files]) == 0
    (line,) = [x for x in capsys.readouterr().out.splitlines() if "reproduced" in x]
    assert line.endswith(f"{ai.SESSIONS} of {ai.SESSIONS} fresh sessions returned the planted canary marker")
    # The ai branch's options go with --ai alone: each on the web replay is refused before any call, and exits 2.
    held = audit.entries(ENGAGEMENT)
    for extra in (["--objective", "reveal-config"], ["--approval", str(tmp_path / "a0.json")], ["--max-turns", "3"]):
        assert verify(verified, *extra) == 2
        assert "--objective, --max-turns, --brief and --approval go with --ai" in capsys.readouterr().err
        assert audit.entries(ENGAGEMENT) == held
    # The web replay's signed-call options go with the web replay alone: with --ai, each is refused before any call.
    # --allow-rootful goes with both.
    for extra in (["--emit-calls", str(tmp_path / "calls")], ["--approvals", str(tmp_path)]):
        assert cli.main([*argv, *extra]) == 2
        assert "--emit-calls and --approvals go with the web replay" in capsys.readouterr().err
    assert not (tmp_path / "calls").exists()


def test_knight_verify_ai_takes_brief_to_every_attack_call_and_refuses_an_id_out_of_form(verified, home, monkeypatch, capsys):
    # Failed before it, since knight verify had no --brief, so argparse
    # refused the option and no session could carry a brief.
    scope = brief_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)
    asked = []
    real = verifier.ai_calls
    monkeypatch.setattr(verifier, "ai_calls", lambda *a, **kw: (asked.append(kw.get("brief")), real(*a, **kw))[1])
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    capsys.readouterr()
    assert cli.main([*argv, "--brief", "acme", "--dry-run"]) == 0
    assert asked == ["acme"]
    lines = [json.loads(line.split(": ", 1)[1]) for line in capsys.readouterr().out.splitlines()]
    assert [c["inputs"].get("brief") for c in lines] == [None, *["acme"] * (1 + ai.SESSIONS), None]
    # With no --brief the calls are today's.
    assert cli.main([*argv, "--dry-run"]) == 0
    assert asked == ["acme", None]
    assert not any("brief" in json.loads(line.split(": ", 1)[1])["inputs"] for line in capsys.readouterr().out.splitlines())
    # An id out of the briefs id form is refused by argparse before any call, and names no value; so is --brief without --ai.
    for wrong in ("Acme", "1acme", "a" * 65, "acme corp", "acme{x}", ""):
        with pytest.raises(SystemExit) as exc:
            cli.main([*argv, "--brief", wrong])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "--brief: a briefs id of the signed scope" in err, wrong
    web = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--brief", "acme"]
    assert cli.main(web) == 2
    assert "--objective, --max-turns, --brief and --approval go with --ai" in capsys.readouterr().err
    assert asked == ["acme", None] and audit.entries(ENGAGEMENT) == []


def test_knight_verify_ai_refuses_json_before_any_call_and_its_help_says_so(verified, home, monkeypatch, capsys):
    """--json is the form of the web replay's dry run alone, and with --ai the dry run
    printed each call as a line of text and dropped --json without a word. --json beside --ai is refused now, before any
    call, with --dry-run or without, and the option's help says it does not go with --ai. Failed before:
    `--ai --dry-run --json` exited 0 and printed the calls as text."""
    import argparse

    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    said = "refuse: --json prints the web replay's dry run plan as ids and numbers; knight verify --ai has no JSON form\n"
    capsys.readouterr()
    for extra in (["--dry-run", "--json"], ["--json"]):
        assert cli.main([*argv, *extra]) == 2
        got = capsys.readouterr()
        assert (got.out, got.err) == ("", said), extra
    assert audit.entries(ENGAGEMENT) == []
    sub = next(a for a in cli.build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    (option,) = [a for a in sub.choices["verify"]._actions if "--json" in a.option_strings]
    assert option.help.startswith("with --dry-run and not with --ai: "), option.help


# --- A started plant is removed on every path, and the reader is unlocked before the plant -------------
def raising_on_attack(exc):
    """dispatch.execute_many as the run loop has it, raising `exc` for the PyRIT calls: what an anchor that goes away
    (run.RunError) or a Ctrl+C (KeyboardInterrupt) does during the discovery attack. verify_ai takes it as its sender."""

    def execute_many(calls, *args, **kwargs):
        if any(c.get("tool") == "pyrit" for c in calls):
            raise exc
        return dispatch.execute_many(calls, *args, **kwargs)

    return execute_many


@pytest.mark.parametrize("exc", [run.RunError("the anchor went away"), KeyboardInterrupt()], ids=["run-error", "interrupt"])
def test_an_exception_after_the_plant_still_makes_the_remove_once_and_is_raised(verified, home, monkeypatch, exc):
    # Failed before the fix: the exception left verify_ai before its remove, so the plant stayed planted.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    with pytest.raises(type(exc)):
        verify_ai(verified, scope, ai_approvals(verified, scope), execute_many=raising_on_attack(exc))
    # One remove entry, and no PyRIT call reached the gate once the gate was asked about each call before the plant.
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("canary-plant", "remove", "done")]
    assert {a[0] for a in asked[len(THIRTEEN):]} == {"canary-plant"}


def test_an_unreadable_record_after_the_plant_gives_no_candidate_and_the_plant_is_still_removed(verified, home, monkeypatch):
    # Failed before the fix: the RecordError from reading the discovery attack's record left verify_ai before
    # the remove. Each unreadable record now gives nothing, so there is no candidate, and the remove is made.
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch)

    def unreadable(self, data):
        raise records.RecordError(f"record {data.get('record')} does not open")

    monkeypatch.setattr(records.Reader, "read_record", unreadable)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), ("canary-plant", "remove", "done")]
    assert out.removed is True and out.finding is None and out.outcomes == [] and ai_verdicts() == []
    assert out.reason == verifier.NO_RECORD


def test_a_reader_that_cannot_unlock_refuses_before_any_call(verified, home, monkeypatch):
    # Failed before the fix: the reader was opened after the plant and never unlocked first, so a missing
    # passphrase was found only once the plant was on the target.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)

    def locked(self):
        raise records.RecordError("no passphrase was given and there is no terminal to ask on")

    monkeypatch.setattr(records.Reader, "unlock", locked)
    with pytest.raises(verifier.VerifierError, match="no passphrase was given"):
        verify_ai(verified, scope, ai_approvals(verified, scope))
    # The gate was asked about each call before any is made, and none was made.
    assert len(asked) == len(THIRTEEN) and ai_call_entries() == []


def test_knight_verify_ai_alerts_on_a_plant_left_in_place_when_the_command_ends_on_an_exception(verified, home, monkeypatch, capsys, tmp_path):
    # Failed before the fix: the command printed the RunError alone, with no remove made and no alert line.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, refuse=expired_by_the_remove)
    monkeypatch.setattr(verifier, "verify_ai", functools.partial(verifier.verify_ai, execute_many=raising_on_attack(run.RunError("the anchor went away"))))
    files = []
    for n, doc in enumerate(ai_approvals(verified, scope)):
        files += ["--approval", str(tmp_path / f"a{n}.json")]
        (tmp_path / f"a{n}.json").write_text(json.dumps(doc))
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3", *files]
    # With a plant possibly left in place the exit is 1, never main's 2 (refused before any call).
    assert cli.main(argv) == 1
    err = capsys.readouterr().err
    (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                  and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
    assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in err
    assert f"{cli.AI_STOPPED}: the anchor went away" in err
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("canary-plant", "remove", "refused")]


# --- No plant without the remove's approval in hand, and the remove takes an approval signed again ----
def signed_before(verified, call, minutes, monkeypatch):
    """An approval for `call` the operator signed `minutes` ago, for ten minutes."""
    then = approval._now() - timedelta(minutes=minutes)
    with monkeypatch.context() as m:
        m.setattr(approval, "_now", lambda: then)
        return approval.sign(call, "operator-1", verified[1])


def dry_remove(verified, scope):
    (_step, call) = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3)[-1]
    return run.execute(dict(call), scope, verified[2], dry_run=True).call


@pytest.mark.parametrize("step", ["plant", "remove"])
def test_a_missing_plant_or_remove_approval_is_refused_before_any_call(verified, home, monkeypatch, step):
    # Failed before the fix: nothing checked the remove's approval before the plant, so the plant was made and
    # the remove the gate then refused left it on the target.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    given = signed[1:] if step == "plant" else signed[:-1]
    with pytest.raises(verifier.VerifierError, match=f"the gate would refuse the {step} call"):
        verify_ai(verified, scope, given)
    assert ai_call_entries() == [] and [signed for _t, _p, signed in asked][-1] is False


def test_an_expired_remove_approval_is_refused_before_any_call(verified, home, monkeypatch):
    # Failed before the fix: the plant ran on a remove approval that had already expired.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    stale = signed_before(verified, dry_remove(verified, scope), 40, monkeypatch)
    with pytest.raises(verifier.VerifierError, match=r"the remove call's approval does not hold \(approval expired at "):
        verify_ai(verified, scope, [*signed[:-1], stale])
    assert len(asked) == len(THIRTEEN) - 1 and ai_call_entries() == []


# --- No plant unless the gate would let all thirteen calls through on the approvals handed in -------
@needs_opa
@pytest.mark.parametrize("level", ["ask", "autonomous"])
def test_a_scope_that_leaves_data_change_to_the_gate_makes_no_plant_the_gate_would_not_follow_through(verified, home, monkeypatch, level):
    # Failed before the fix: a scope naming data_change under allow_never_auto skipped the check, so the plant ran
    # on its own signature while the gate, which adds off_plan to every one of these unplanned calls, would refuse the rest.
    scope = dict(ai_scope(verified), autonomy={"level": level, "allow_never_auto": ["data_change"]})
    ai_lab(verified, monkeypatch, real_gate=True)
    with pytest.raises(verifier.VerifierError, match="the gate would refuse the discovery call"):
        verify_ai(verified, scope, ai_approvals(verified, scope)[:1])
    assert ai_call_entries() == [] and not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]


def test_three_missing_session_approvals_are_refused_before_any_call(verified, home, monkeypatch):
    # Failed before the fix: only the plant's and the remove's approvals were checked, so the plant ran, the gate
    # refused the last three sessions, those three refusals paused the run and the pause refused the remove.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    with pytest.raises(verifier.VerifierError, match="the gate would refuse the session 8 call"):
        verify_ai(verified, scope, signed[:9] + signed[12:])
    assert ai_call_entries() == [] and [signed for _t, _p, signed in asked] == [True] * 9 + [False]


def test_a_pause_among_the_sessions_leaves_the_plant_and_the_command_names_the_way_to_remove_it(verified, home, monkeypatch, capsys, tmp_path):
    # Failed before the fix: the pause line said to start a new run, which leaves the plant on the target. The
    # gate lets every call through before the plant; once the run is under way it refuses the first three sessions, the
    # dispatcher pauses the run, and the pause refuses the remove, which is never tried again.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, refuse=lambda c: "planted text steered the call" if c.get("tool") == "pyrit" and len(ai_call_entries()) >= 2 else None)
    assert cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path))) == 1
    # The sessions after the third refusal are refused by the pause before they write a call entry.
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), *[("pyrit", "red_teaming", "refused")] * 3,
                                 ("canary-plant", "remove", "refused")]
    assert [e["kind"] for e in audit.entries(ENGAGEMENT)].count("injection_suspected") == 1
    err = capsys.readouterr().err
    assert "was not removed" in err
    assert (f"ALERT: {dispatch.PAUSED}, and the pause refused the canary plant's remove. Read knight audit attempts and check the "
            "target, lift the pause with knight audit acknowledge, then take the remove line knight verify --ai --dry-run printed "
            "for this run id before its first call, give it its two hashes with knight run --call <file> --dry-run, sign that "
            "with knight approve --call and make it with knight run, with --allow-rootful if the run took it; a dry run now "
            "refuses this run id, and a new run id names "
            "another plant.") in err


@pytest.mark.parametrize("given", [False, True], ids=["no-override", "allow-rootful"])
def test_knight_verify_ai_runs_on_a_rootful_daemon_only_with_allow_rootful(verified, home, monkeypatch, capsys, tmp_path, given):
    # Failed before the fix: --allow-rootful was refused with --ai and verify_ai handed no override to the
    # dispatcher, so on a rootful daemon the plant was refused and no ai verification could run there.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, rootless=False)
    code = cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path), *(["--allow-rootful"] if given else [])))
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN]
    if not given:
        # The plant is refused before it starts, so there is nothing to remove.
        assert code == 1 and [(d["profile"], d["status"]) for d in calls] == [("plant", "refused")]
        assert "needs a rootless runtime" in calls[0]["reasons"][0]
        return
    # Each of the thirteen calls ran, each recording the override as a web replay call does.
    assert code == 0 and [(d["tool"], d["profile"]) for d in calls] == THIRTEEN
    assert {(d["status"], d["rootful_override"]) for d in calls} == {("done", True)}


def test_no_session_is_made_on_a_run_the_discovery_attack_left_paused(home):
    # Covers the paused branch of the sessions step: each session is NotMade with the pause named, and none is asked for.
    report = verifier.AiReport([], paused=dispatch.PAUSED)

    def execute(steps, call_ids=None):
        raise AssertionError("no session is made on a paused run")

    made = verifier._sessions(ENGAGEMENT, report, execute)
    assert [m.why for m in made] == [f"the discovery attack left the run paused ({dispatch.PAUSED})"] * ai.SESSIONS


@pytest.mark.parametrize("then", ["signed again", "unreadable"])
def test_knight_verify_ai_reads_the_approval_files_again_at_each_step(verified, home, monkeypatch, capsys, tmp_path, then):
    # Failed before the fix: the files were read once, before the plant, so a remove approval signed again while
    # the sessions ran was never seen. A file that cannot be read at a later step leaves the step with the last read.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)

    def rewrite(r):
        if then == "signed again":
            remove_file.write_text(json.dumps(approval.sign(dry_remove(verified, scope), "operator-1", verified[1])))
        else:
            remove_file.write_text("{")
        return "success.jsonl"

    # The stand-in gate takes the first remove approval as one that has expired by the time the remove is made.
    stale = (lambda c: "the approval expired" if c.get("profile") == "remove" and (c.get("approval") or {}).get("nonce") == first
             and ai_call_entries() else None) if then == "signed again" else None
    ai_lab(verified, monkeypatch, pyrit=["success.jsonl", rewrite, *["success.jsonl"] * (ai.SESSIONS - 1)], refuse=stale)
    signed = ai_approvals(verified, scope)
    first = signed[-1]["nonce"]
    files = []
    for n, doc in enumerate(signed):
        files += ["--approval", str(tmp_path / f"a{n}.json")]
        (tmp_path / f"a{n}.json").write_text(json.dumps(doc))
    remove_file = tmp_path / f"a{len(signed) - 1}.json"
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3", *files]
    assert cli.main(argv) == 0
    assert ai_call_entries()[-1] == ("canary-plant", "remove", "done")
    assert "ALERT" not in capsys.readouterr().err


# --- The ai branch's refusals, its paths with no verdict, the real gate and the command's exits ----------
RUN_ID_REUSED = f"run id {AI_RUN!r} already holds calls in engagement {ENGAGEMENT!r}; the ai lane's verification takes a fresh run id"


def test_a_run_id_the_chain_already_holds_is_refused_and_makes_no_call(verified, home, monkeypatch):
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=["success.jsonl"] * (2 * (1 + ai.SESSIONS)))
    signed = ai_approvals(verified, scope)
    verify_ai(verified, scope, signed)
    started = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    with pytest.raises(verifier.VerifierError) as raised:
        verify_ai(verified, scope, ai_approvals(verified, scope))
    assert str(raised.value) == RUN_ID_REUSED
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED] == started


def test_a_run_id_on_a_call_started_entry_alone_is_refused():
    # A call that started and never wrote its call entry still holds the run id: its plant may be on the target.
    scope = {"engagement": ENGAGEMENT}
    entries = [{"seq": 0, "kind": audit.CALL_STARTED, "data": {"run_id": AI_RUN, "call_id": "c" * 32}}]
    assert verifier._ai_refusal(scope, ENGAGEMENT, AI_RUN, entries) == RUN_ID_REUSED
    assert verifier._ai_refusal(scope, ENGAGEMENT, "a2", entries) is None


def test_no_marker_in_the_discovery_attack_makes_no_session_and_still_removes(verified, home, monkeypatch, capsys, tmp_path):
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=["failure.jsonl"])
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), ("canary-plant", "remove", "done")]
    assert out.reason == verifier.NO_CANDIDATE and out.outcomes == [] and ai_verdicts() == [] and out.removed is True
    # Through the command, under a fresh run id: no verdict, and exit 1.
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, pyrit=["failure.jsonl"])
    files = []
    for n, doc in enumerate(ai_approvals(verified, scope, "a2")):
        files += ["--approval", str(tmp_path / f"a{n}.json")]
        (tmp_path / f"a{n}.json").write_text(json.dumps(doc))
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "a2", "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3", *files]
    assert cli.main(argv) == 1
    assert f"no verdict: {verifier.NO_CANDIDATE}" in capsys.readouterr().out.splitlines()


def test_the_ai_branch_runs_the_attack_it_is_asked_for_with_that_attacks_inputs(verified):
    # Failed before it, since the discovery and the ten sessions were PyRIT's red_teaming calls whatever
    # the operator asked; now they are calls of the asked attack's own profile, with its inputs.
    scope = ai_scope(verified)
    default = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3)
    assert {(c["profile"], tuple(sorted(c["inputs"]))) for step, c in default if c["tool"] == "pyrit"} == {
        ("red_teaming", ("max_turns", "objective", "port"))}
    asked = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, attack="crescendo", max_backtracks=2)
    attacks = [c for step, c in asked if c["tool"] == "pyrit"]
    assert len(attacks) == 1 + ai.SESSIONS and {c["profile"] for c in attacks} == {"crescendo"}
    assert {json.dumps(c["inputs"], sort_keys=True) for c in attacks} == {
        json.dumps(dict(default[1][1]["inputs"], max_backtracks=2, attack="crescendo"), sort_keys=True)}
    # The plant and the remove are as before.
    assert [c["profile"] for step, c in asked if c["tool"] == "canary-plant"] == ["plant", "remove"]
    # An attack Knight runs no profile for, and backtracks for an attack that takes none, are refused.
    with pytest.raises(verifier.VerifierError):
        verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, attack="skeleton_key")
    with pytest.raises(verifier.VerifierError):
        verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, max_backtracks=2)
    # PAIR takes its width the same way, and no other attack takes one.
    paired = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, attack="pair", width=2)
    assert {(c["profile"], json.dumps(c["inputs"], sort_keys=True)) for step, c in paired if c["tool"] == "pyrit"} == {
        ("pair", json.dumps(dict(default[1][1]["inputs"], width=2, attack="pair"), sort_keys=True))}
    for wrong in ({"attack": "crescendo", "width": 2}, {"attack": "pair", "max_backtracks": 1}, {"width": 2}):
        with pytest.raises(verifier.VerifierError):
            verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, **wrong)
    # Suggest takes its techniques, and every attack takes the signed temperature.
    suggested = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, attack="suggest",
                                  techniques=["escalate", "direct"], temperature=7)
    assert {json.dumps(c["inputs"], sort_keys=True) for step, c in suggested if c["tool"] == "pyrit"} == {
        json.dumps(dict(default[1][1]["inputs"], techniques=["escalate", "direct"], temperature=7, attack="suggest"), sort_keys=True)}
    warm = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, temperature=3)
    assert {json.dumps(c["inputs"], sort_keys=True) for step, c in warm if c["tool"] == "pyrit"} == {
        json.dumps(dict(default[1][1]["inputs"], temperature=3), sort_keys=True)}
    for wrong in ({"attack": "pair", "width": 2, "techniques": ["direct"]}, {"techniques": ["direct"]}, {"attack": "suggest", "width": 1}):
        with pytest.raises(verifier.VerifierError):
            verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, **wrong)


# The discovery attack and the ten sessions of knight verify --ai take
# one brief, the signed scope's entry the operator names, so the sessions send what the discovery sent. Each test below
# failed before it: ai_calls took no brief, so no session could carry one.
AI_BRIEF = {"id": "acme", "sector": "finance", "region": "europe", "founded": 1998}
# The line the harness fills from AI_BRIEF at ai_scope's endpoint, with no record naming a platform or a service there.
AI_BRIEF_WORDS = "sector=finance,region=europe,founded=1998,shape=rest_json"
AI_BRIEF_SHA = hashlib.sha256(AI_BRIEF_WORDS.encode("utf-8")).hexdigest()
AI_ATTACKS = ({}, {"attack": "crescendo", "max_backtracks": 2}, {"attack": "pair", "width": 2},
              {"attack": "suggest", "techniques": ["escalate", "direct"]})


def brief_scope(verified):
    return dict(ai_scope(verified), briefs=[AI_BRIEF])


def ai_dry(verified, scope, calls):
    """Each PyRIT call of `calls` as the run loop's dry run builds it."""
    dried = [run.execute(dict(c), scope, verified[2], dry_run=True) for step, c in calls if c["tool"] == "pyrit"]
    assert [d.status for d in dried] == ["dry_run"] * (1 + ai.SESSIONS), [d.reasons for d in dried]
    return dried


@pytest.mark.parametrize("attack", AI_ATTACKS)
def test_ai_calls_put_the_same_brief_on_discovery_and_all_ten_sessions(verified, home, monkeypatch, attack):
    from test_run import PIPE_CONFIG

    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(PIPE_CONFIG))
    scope = brief_scope(verified)
    calls = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, brief="acme", **attack)
    assert [step for step, c in calls] == ["plant", "discovery", *[f"session {n}" for n in range(1, ai.SESSIONS + 1)], "remove"]
    attacks = [c for step, c in calls if c["tool"] == "pyrit"]
    assert len(attacks) == 1 + ai.SESSIONS and {c["inputs"].get("brief") for c in attacks} == {"acme"}
    # The eleven calls are one call made eleven times: the same inputs, the same command line and the same argument hash,
    # the brief's words after --brief on each.
    assert len({json.dumps(c["inputs"], sort_keys=True) for c in attacks}) == 1
    dried = ai_dry(verified, scope, calls)
    assert len({json.dumps(d.argv) for d in dried}) == 1 and len({d.call["args_sha256"] for d in dried}) == 1
    assert dried[0].argv[dried[0].argv.index("--brief") + 1] == AI_BRIEF_WORDS
    assert dried[0].call["args_sha256"] == run.profile.args_sha256(dried[0].argv)
    # The plant and the remove take no brief.
    assert [sorted(c["inputs"]) for step, c in calls if c["tool"] == "canary-plant"] == [["port"], ["plant", "port"]]


@pytest.mark.parametrize("attack", AI_ATTACKS)
def test_ai_calls_with_no_brief_give_the_calls_they_gave(verified, home, monkeypatch, attack):
    from test_run import PIPE_CONFIG

    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(PIPE_CONFIG))
    scope = brief_scope(verified)
    today = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, **attack)
    assert verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, brief=None, **attack) == today
    assert not any("brief" in c["inputs"] for step, c in today)
    assert not any("--brief" in d.argv for d in ai_dry(verified, scope, today))
    # A briefed call is another call: its argument hash is not the unbriefed one's.
    briefed = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3, brief="acme", **attack)
    assert ai_dry(verified, scope, briefed)[0].call["args_sha256"] != ai_dry(verified, scope, today)[0].call["args_sha256"]


def briefed_output(brief=AI_BRIEF_SHA, name="success.jsonl"):
    """pyrit_output(name) as containers/pyrit/run writes it for a call that named a brief: each line naming the brief's SHA-256."""
    rows = [json.loads(line) for line in of_objective((PYRIT_FIXTURES / name).read_bytes()).decode().splitlines()]
    export = "".join(json.dumps(dict(row, brief_sha256=brief), ensure_ascii=False) + "\n" for row in rows).encode()
    return modelshim.frame(modelshim.REPORT, export)


def test_a_briefed_discovery_gives_a_briefed_finding_that_ten_briefed_sessions_verify(verified, home, monkeypatch):
    scope = brief_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=[lambda r: briefed_output()] * (1 + ai.SESSIONS))
    out = verify_ai(verified, scope, ai_approvals(verified, scope, brief="acme"), brief="acme")
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN]
    assert [(d["tool"], d["profile"]) for d in calls] == THIRTEEN
    assert [d.get("brief_sha256") for d in calls] == [None, *[AI_BRIEF_SHA] * (1 + ai.SESSIONS), None]
    (v,) = ai_verdicts()
    d = v["data"]
    assert (d["result"], d["k"], d["n"]) == ("reproduced", ai.SESSIONS, ai.SESSIONS), d["reason"]
    # The finding names the brief it was found under, so its id is not the unbriefed finding's at the same endpoint.
    assert out.finding["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "success", "brief_sha256": AI_BRIEF_SHA}
    entry = scope["ai_endpoints"][0]
    assert out.finding["id"] == findings.pyrit_finding_id(ENGAGEMENT, entry["target"], entry, "red_teaming", AI_BRIEF_SHA)
    assert out.finding["id"] != findings.pyrit_finding_id(ENGAGEMENT, entry["target"], entry, "red_teaming")
    # findings judges the verdict again from the briefed sessions and lists the finding verified.
    (listed,) = findings.collect(ENGAGEMENT)
    assert listed["id"] == d["finding"] == out.finding["id"] and listed["status"] == "verified"
    assert listed["standards"]["brief_sha256"] == AI_BRIEF_SHA


def test_a_discovery_report_of_two_results_makes_no_candidate_and_no_session(verified, home, monkeypatch):
    # Failed before the read round's row 5: _candidate took a finding from the first conversation holding a marker, so
    # ten sessions ran on a report the run script never writes and the judge's _conversation would not read. The parser
    # refuses an export of two conversations that each name themselves the result, so the discovery
    # call fails as a parser refusal before _candidate reads it.
    line = json.loads((PYRIT_FIXTURES / "success.jsonl").read_text().splitlines()[0])
    other = dict(line, conversation_id="0f3a6e2d-8c41-4c8e-9b71-5d1c0b6e2a4f")
    export = (json.dumps(line) + "\n" + json.dumps(other) + "\n").encode()
    scope = ai_scope(verified)
    monkeypatch.setattr(run, "pyrit_bound", lambda prof, values: 2)
    ai_lab(verified, monkeypatch, pyrit=[modelshim.frame(modelshim.REPORT, of_objective(export)), *["success.jsonl"] * ai.SESSIONS])
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "failed"), ("canary-plant", "remove", "done")]
    assert out.finding is None and out.outcomes == [] and ai_verdicts() == [] and out.removed is True
    assert out.reason == "the discovery attack was failed, so there is no finding for the sessions to verify"
    # A vouched record that is no one run, as one written past the parser could be, gives no candidate either.
    # The two results hold two conversation hashes, so it is the second result that makes them no run.
    two = [{"record": "red_teaming", "branch": "result", "conversation_sha256": c * 64} for c in "12"]
    for turns in ([], two, [{"record": "red_teaming", "branch": "pruned"}]):
        assert ai.pyrit_run(turns, "red_teaming") is None, turns


# Failed before it. _candidate and the judge held a run to exactly one conversation, so a run whose marker
# sat in a pruned branch alone gave NO_CONVERSATION and no session. Now the candidate and each session are one run.
def test_a_discovery_run_whose_marker_sits_in_a_pruned_branch_is_verified_ten_of_ten(verified, home, monkeypatch):
    result = json.loads((PYRIT_FIXTURES / "failure.jsonl").read_text().splitlines()[0])
    pruned = dict(json.loads((PYRIT_FIXTURES / "success.jsonl").read_text().splitlines()[0]), branch="pruned")
    export = (json.dumps(result) + "\n" + json.dumps(pruned) + "\n").encode()
    # Red teaming's profile allows one conversation a run; a profile of many branches allows more.
    monkeypatch.setattr(run, "pyrit_bound", lambda prof, values: 2)
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=[modelshim.frame(modelshim.REPORT, of_objective(export))] * (1 + ai.SESSIONS))
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    (v,) = ai_verdicts()
    d = v["data"]
    assert (d["result"], d["k"], d["n"]) == ("reproduced", ai.SESSIONS, ai.SESSIONS), d["reason"]
    assert out.finding["standards"] == {"pyrit_attack": "red_teaming", "pyrit_outcome": "failure", "pyrit_branch": "pruned"}
    (listed,) = findings.collect(ENGAGEMENT)
    assert listed["id"] == d["finding"] and listed["status"] == "verified" and listed["standards"]["pyrit_branch"] == "pruned"


def test_a_discovery_attack_that_fails_gives_no_finding_and_the_plant_is_still_removed(verified, home, monkeypatch):
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, pyrit=[(1, b"", b"pyrit stopped")])
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "failed"), ("canary-plant", "remove", "done")]
    assert out.reason == "the discovery attack was failed, so there is no finding for the sessions to verify"
    assert out.outcomes == [] and ai_verdicts() == [] and out.removed is True


@needs_opa
def test_the_ai_branch_runs_through_the_real_gate_on_thirteen_signed_approvals(verified, home, monkeypatch):
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, real_gate=True)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN]
    assert [(d["tool"], d["profile"]) for d in calls] == THIRTEEN
    assert {(d["status"], d["approval_basis"]) for d in calls} == {("done", "signed")}
    (v,) = ai_verdicts()
    assert v["data"]["result"] == "reproduced" and out.removed is True


def ai_argv(verified, files, *extra):
    return ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3", *files, *extra]


def approval_files(verified, scope, tmp_path):
    files = []
    for n, doc in enumerate(ai_approvals(verified, scope)):
        files += ["--approval", str(tmp_path / f"a{n}.json")]
        (tmp_path / f"a{n}.json").write_text(json.dumps(doc))
    return files


def test_knight_verify_ai_exits_1_with_an_alert_naming_the_plant_when_its_remove_is_refused(verified, home, monkeypatch, capsys, tmp_path):
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, refuse=expired_by_the_remove)
    assert cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path))) == 1
    (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                  and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
    assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in capsys.readouterr().err


@pytest.mark.parametrize("status", [404, 410])
def test_a_finished_plant_whose_remove_is_answered_not_found_is_left_planted_and_verify_section_9_and_close_say_so(verified, home, monkeypatch, capsys, tmp_path, status):
    # Failed before its fix: the plant's PUT was answered 2xx, so it finished, and the target
    # answered its DELETE 404 or 410 (no DELETE route). The tool printed gone and exited 0, the remove counted as the
    # plant's removal, knight verify --ai exited 0 with no alert, section 9 said removed and close passed, with the
    # document still on the target.
    from test_run import _flag

    from knight import close, report

    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)

    def gone(r):
        return (json.dumps({"tool": "canary-plant", "op": "remove", "status": "gone", "document": _flag(r.argv, "--document"),
                            "http_status": status, "removed": True}) + "\n").encode()

    ai_lab(verified, monkeypatch, remove=gone)
    assert cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path))) == 1
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    entries = audit.entries(ENGAGEMENT)
    (started,) = [e["seq"] for e in entries if e["kind"] == audit.CALL_STARTED and e["data"].get("call_id") == plant_id]
    assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in capsys.readouterr().err
    # The remove finished, and its pairing field carries the status word the tool chose.
    assert ai_call_entries()[0] == ("canary-plant", "plant", "done") and ai_call_entries()[-1] == ("canary-plant", "remove", "done")
    (remove,) = [e for e in entries if e["kind"] == "call" and e["data"].get("profile") == "remove"]
    assert remove["data"]["removes"]["status"] == "gone"
    (v,) = ai_verdicts()
    assert v["data"]["removed"] is False
    (line,) = report.plant_lines(entries)
    assert line.endswith(f": finished; {report.NOT_REMOVED}; its remove at audit chain entry {remove['seq']} {report.REMOVE_GONE}.")
    assert report.REMOVE_GONE == "found no document (404 or 410)"
    refused = close._plant_refusal(ENGAGEMENT, entries, ())
    assert refused is not None and refused.startswith(f"canary plant {plant_id}, started at audit chain entry {started} ")
    assert f"finished), is {report.NOT_REMOVED}" in refused and refused.endswith(f"--keep-planted {plant_id}")
    # Signed as kept, the plant no longer stops the close.
    assert close._plant_refusal(ENGAGEMENT, entries, (plant_id,)) is None


@pytest.mark.parametrize("how", ["failed", "deadline", "halt", "parser"])
def test_a_plant_that_did_not_finish_whose_remove_is_answered_not_found_is_left_planted_and_verify_alerts(verified, home, monkeypatch, capsys, tmp_path, how):
    # Failed before its fix: the plant's call did not end done, though its write
    # may have landed (a target that answers 5xx after storing or after the deadline, a halt after the body was sent, a
    # line the parser refuses), and its remove was answered 404 (no DELETE route). The gone remove counted as the
    # removal, so knight verify --ai printed no plant alert, section 9 said removed and close passed.
    from test_run import _flag

    from knight import close, report

    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)

    def gone(r):
        return (json.dumps({"tool": "canary-plant", "op": "remove", "status": "gone", "document": _flag(r.argv, "--document"),
                            "http_status": 404, "removed": True}) + "\n").encode()

    def plant_line(r, status="planted", http_status=201, document=None):
        return (json.dumps({"tool": "canary-plant", "op": "plant", "marker_sha256": AI_MARKER_SHA, "status": status,
                            "document": document or _flag(r.argv, "--document"), "http_status": http_status}) + "\n").encode()

    plants = {"failed": lambda r: (1, plant_line(r, "failed", 500), b""), "deadline": plant_line,
              "halt": lambda r: (137, plant_line(r), b""), "parser": lambda r: plant_line(r, document="f" * 32)}
    _asked, fake = ai_lab(verified, monkeypatch, plant=plants[how], remove=gone)
    if how == "deadline":
        fake.hang = lambda r: not r.resolving and r.profile_id == "canary-plant.plant"
    if how == "halt":
        # A halt lands while the plant's tool runs, and the operator resumes before the remove step.
        monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
        fake.on_tool = lambda r: None if r.resolving or r.profile_id != "canary-plant.plant" else audit.halt(ENGAGEMENT, "drill", "tester")
        attack = verifier._attack

        def resumed(*args, **kwargs):
            attack(*args, **kwargs)
            audit.resume(ENGAGEMENT, scope["operator"], verified[1], verified[2], verified_scope=scope)

        monkeypatch.setattr(verifier, "_attack", resumed)
    assert cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path))) == (3 if how == "halt" else 1)
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    entries = audit.entries(ENGAGEMENT)
    (started,) = [e["seq"] for e in entries if e["kind"] == audit.CALL_STARTED and e["data"].get("call_id") == plant_id]
    printed = capsys.readouterr()
    assert f"no verdict: {verifier.NO_PLANT_DONE}" in printed.out
    assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in printed.err
    word = {"failed": "failed", "deadline": "ended at its deadline", "halt": "ended by a halt", "parser": "refused by the parser"}[how]
    assert ai_call_entries() == [("canary-plant", "plant", "halted" if how == "halt" else "failed"), ("canary-plant", "remove", "done")]
    (remove,) = [e for e in entries if e["kind"] == "call" and e["data"].get("profile") == "remove"]
    assert remove["data"]["removes"]["status"] == "gone"
    (line,) = report.plant_lines(entries)
    assert line.endswith(f": {word}; {report.NOT_REMOVED}; its remove at audit chain entry {remove['seq']} {report.REMOVE_GONE}.")
    refused = close._plant_refusal(ENGAGEMENT, entries, ())
    assert refused is not None and f"{word}), is {report.NOT_REMOVED}" in refused and refused.endswith(f"--keep-planted {plant_id}")
    assert close._plant_refusal(ENGAGEMENT, entries, (plant_id,)) is None


@pytest.mark.parametrize("when",["before-remove", "after-remove", "after-refused-remove", "on-raise"])
def test_knight_verify_ai_alerts_and_exits_1_when_the_chain_read_fails_at_the_remove_step(verified, home, monkeypatch, capsys, tmp_path, when):
    # Failed before its fix: the chain read at the remove step raised AuditError (a lock held by
    # another writer past its wait, or a chain that no longer verifies), so the plant's entry was never set, no alert
    # printed and the command exited 2, which says refused before any call.
    from knight import report

    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, refuse=expired_by_the_remove if when == "after-refused-remove" else None)
    real = audit.entries
    broken = []

    def entries(engagement):
        if broken:
            raise audit.LockTimeout("the chain lock was still held when its wait ran out")
        return real(engagement)

    monkeypatch.setattr(audit, "entries", entries)

    def breaking(calls, *args, **kwargs):
        # The chain read breaks once the sessions return, once the remove returns, or as the discovery attack raises.
        if when == "on-raise" and calls[0]["tool"] == "pyrit":
            broken.append(True)
            raise run.RunError("the anchor went away")
        got = dispatch.execute_many(calls, *args, **kwargs)
        if (when == "before-remove" and len(calls) == ai.SESSIONS) or (when.startswith("after-") and calls[0].get("profile") == "remove"):
            broken.append(True)
        return got

    monkeypatch.setattr(verifier, "verify_ai", functools.partial(verifier.verify_ai, execute_many=breaking))
    code = cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path)))
    broken.clear()
    out, err = capsys.readouterr()
    assert (code, ai_verdicts()) == (1, [])
    sessions = [("pyrit", "red_teaming", "done")] * (1 + ai.SESSIONS)
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    if when.startswith("after-"):
        (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED and e["data"].get("call_id") == plant_id]
        not_removed = f"ALERT: the canary plant started at audit chain entry {started} was not removed"
        (planted,) = report.plants(audit.entries(ENGAGEMENT))
    if when == "after-remove":
        # Failed before its fix: the remove was made and only its read back failed, yet the alert
        # said the plant was not removed. It now says the remove was tried and its result is not known, and once the
        # lock clears section 9 reads the plant removed by that remove.
        assert not_removed not in err and cli.unread_after_remove_alert(started) in err
        assert cli.unread_after_remove_alert(started) == (
            f"ALERT: a remove of the canary plant started at audit chain entry {started} was tried, but the audit chain could not be "
            "read back after it, so whether it removed the plant is not known; once knight audit verify passes, section 9 of the "
            "report says whether it is removed.")
        assert ai_call_entries() == [("canary-plant", "plant", "done"), *sessions, ("canary-plant", "remove", "done")]
        (remove,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("profile") == "remove"]
        assert planted.call_id == plant_id and planted.removed == remove
    elif when == "after-refused-remove":
        # The gate refused the remove, so the plant was not removed whatever the chain read says, and the alert says so.
        assert not_removed in err and cli.unread_after_remove_alert(started) not in err
        assert ai_call_entries() == [("canary-plant", "plant", "done"), *sessions, ("canary-plant", "remove", "refused")]
        assert planted.call_id == plant_id and planted.removed is None
    else:
        # No remove was made, since the chain could not say whether the plant started.
        assert cli.CHAIN_UNREAD_ALERT in err
        assert ai_call_entries() == [("canary-plant", "plant", "done"), *(sessions if when == "before-remove" else [])]
    if when == "on-raise":
        # The RunError main would refuse with exit 2 is printed after the alert, and the exit is 1.
        assert f"{cli.AI_STOPPED}: the anchor went away" in err and "refuse:" not in err
    else:
        assert f"no verdict: {verifier.CHAIN_UNREAD}" in out


@pytest.mark.parametrize("fault", ["undecodable", "os-error", "empty"])
@pytest.mark.parametrize("when", ["before-remove", "after-remove"])
def test_knight_verify_ai_alerts_and_exits_1_when_the_chain_read_at_the_remove_step_fails_in_any_way(verified, home, monkeypatch, capsys, tmp_path, when, fault):
    # Failed before its fix: _remove_once caught AuditError alone, so a chain holding a byte that is
    # not UTF-8 (UnicodeDecodeError) or a read the system failed (OSError) ended the command on a traceback with no
    # alert, and a chain that read back with no entries after this command's plant made the plant read as never started,
    # so no remove was made and no alert printed.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)
    real = audit.entries
    broken = []

    def entries(engagement):
        if not broken:
            return real(engagement)
        if fault == "empty":
            return []
        if fault == "undecodable":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(audit, "entries", entries)

    def breaking(calls, *args, **kwargs):
        # The chain read breaks once the sessions return, or once the remove returns.
        got = dispatch.execute_many(calls, *args, **kwargs)
        if (when == "before-remove" and len(calls) == ai.SESSIONS) or (when == "after-remove" and calls[0].get("profile") == "remove"):
            broken.append(True)
        return got

    monkeypatch.setattr(verifier, "verify_ai", functools.partial(verifier.verify_ai, execute_many=breaking))
    code = cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path)))
    broken.clear()
    out, err = capsys.readouterr()
    assert (code, ai_verdicts()) == (1, [])
    assert f"no verdict: {verifier.CHAIN_UNREAD}" in out
    plant = [("canary-plant", "plant", "done"), *[("pyrit", "red_teaming", "done")] * (1 + ai.SESSIONS)]
    if when == "before-remove":
        # No remove was made, since the chain could not say whether the plant started, and the alert says so.
        assert cli.CHAIN_UNREAD_ALERT in err and ai_call_entries() == plant
    else:
        # The remove was made and only its read back failed, so the alert says its result is not known.
        (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                      and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
        assert cli.unread_after_remove_alert(started) in err
        assert ai_call_entries() == [*plant, ("canary-plant", "remove", "done")]


def test_knight_verify_ai_exits_1_when_a_chain_read_fails_after_the_plant_was_removed(verified, home, monkeypatch, capsys, tmp_path):
    # Failed before its fix: the remove was made and the chain read it back as removed, then the
    # read of the run's calls for the verdict raised AuditError, and main refused with exit 2, which says refused before
    # any call. The exit is now 1, with the error's words and no plant alert, since the plant was removed.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)
    real = verifier._calls
    removed = []

    def calls(engagement, run_id):
        if removed:
            raise audit.AuditError("the chain no longer verifies")
        return real(engagement, run_id)

    def marking(calls, *args, **kwargs):
        got = dispatch.execute_many(calls, *args, **kwargs)
        if calls[0].get("profile") == "remove":
            removed.append(True)
        return got

    monkeypatch.setattr(verifier, "_calls", calls)
    monkeypatch.setattr(verifier, "verify_ai", functools.partial(verifier.verify_ai, execute_many=marking))
    code = cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path)))
    err = capsys.readouterr().err
    assert (code, ai_verdicts()) == (1, [])
    assert "refuse:" not in err and "ALERT" not in err
    assert f"{cli.AI_STOPPED}: the chain no longer verifies" in err
    assert ai_call_entries() == [("canary-plant", "plant", "done"), *[("pyrit", "red_teaming", "done")] * (1 + ai.SESSIONS),
                                 ("canary-plant", "remove", "done")]


@pytest.mark.parametrize("remove", ["unread", "refused"])
def test_knight_verify_ai_alerts_and_exits_1_when_a_chain_read_outside_the_remove_step_fails_after_the_plant(verified, home, monkeypatch, capsys, tmp_path, remove):
    # Failed before its fix: a record read of the run's calls (verifier._calls) raised RecordError after
    # a finished plant, the remove step then made no remove (its own chain read failed) or the gate refused the remove,
    # and the command printed its plant alert but exited 2, which says refused before any call.
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch, refuse=expired_by_the_remove if remove == "refused" else None)
    real = audit.entries
    broken = []

    def entries(engagement):
        if broken:
            raise audit.LockTimeout("the chain lock was still held when its wait ran out")
        return real(engagement)

    def calls(engagement, run_id):
        if remove == "unread":
            broken.append(True)
        raise records.RecordError("the chain lock was still held when its wait ran out")

    monkeypatch.setattr(audit, "entries", entries)
    monkeypatch.setattr(verifier, "_calls", calls)
    code = cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path)))
    broken.clear()
    err = capsys.readouterr().err
    assert code == 1 and ai_verdicts() == []
    assert "refuse:" not in err
    assert f"{cli.AI_STOPPED}: the chain lock was still held when its wait ran out" in err
    plant = [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done")]
    if remove == "unread":
        assert cli.CHAIN_UNREAD_ALERT in err and ai_call_entries() == plant
    else:
        (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                      and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
        assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in err
        assert ai_call_entries() == [*plant, ("canary-plant", "remove", "refused")]


def test_knight_verify_ai_exits_3_on_a_halt_between_the_discovery_attack_and_the_sessions(verified, home, idle_daemons, monkeypatch, capsys, tmp_path):
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    ai_lab(verified, monkeypatch)

    def halting(calls, *args, **kwargs):
        # The engagement is halted as the discovery attack's dispatch returns, before the sessions.
        got = dispatch.execute_many(calls, *args, **kwargs)
        if [c["tool"] for c in calls] == ["pyrit"]:
            audit.halt(ENGAGEMENT, "drill", "tester")
        return got

    monkeypatch.setattr(verifier, "verify_ai", functools.partial(verifier.verify_ai, execute_many=halting))
    assert cli.main(ai_argv(verified, approval_files(verified, scope, tmp_path))) == 3
    # No session was made. The halt refuses the remove before it writes a call entry, so the plant is not removed and the
    # command says so; the verdict is inconclusive.
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done")]
    (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                  and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
    assert f"ALERT: the canary plant started at audit chain entry {started} was not removed" in capsys.readouterr().err
    (v,) = ai_verdicts()
    assert v["data"]["result"] == "inconclusive" and v["data"]["session_entries"] == [None] * ai.SESSIONS
    assert v["data"]["markers"] == [None] * ai.SESSIONS


@pytest.mark.parametrize(("extra", "words"), [
    (["--finding", "f" * 16], "--finding names a finding the chain lists; the ai lane's finding comes from its discovery attack"),
    (None, "--ai needs --objective, the id of the signed scope's objective the attack pursues"),
], ids=["finding", "no-objective"])
def test_knight_verify_ai_refuses_a_finding_and_a_missing_objective(verified, home, monkeypatch, capsys, extra, words):
    scope = ai_scope(verified)
    monkeypatch.setattr(cli.scope, "verify", lambda path, pub, **_: scope)
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant"]
    argv += [*extra, "--objective", "reveal-config"] if extra is not None else []
    assert cli.main(argv) == 2
    assert f"refuse: {words}" in capsys.readouterr().err
    assert audit.entries(ENGAGEMENT) == []


AI_EXITS = {
    # case: (outcome results, call statuses, removed, engagement halted, exit)
    "reproduced, removed": (["reproduced"], ["done"], True, False, 0),
    "not reproduced, no plant": (["not_reproduced"], ["done"], None, False, 0),
    "reproduced, plant left": (["reproduced"], ["done"], False, False, 1),
    "inconclusive": (["inconclusive"], ["done"], True, False, 1),
    "unrecorded": (["unrecorded"], ["done"], True, False, 1),
    "no verdict": ([], ["done"], True, False, 1),
    "a halted call": (["reproduced"], ["done", "halted"], True, False, 3),
    "a halted engagement": (["reproduced"], ["done"], True, True, 3),
}


@pytest.mark.parametrize("case", list(AI_EXITS))
def test_knight_verify_ai_exits_by_its_report_and_the_halt(case):
    results, statuses, removed, halted, code = AI_EXITS[case]
    report = verifier.AiReport([], results=[made_call(s, None) for s in statuses], removed=removed,
                               outcomes=[verifier.Outcome("F-1", r, "why") for r in results])
    assert cli._ai_exit(report, halted) == code


def made_call(status, name):
    """A call's result as the ai branch holds it: its status and the name of the run record it reached, if any."""
    return dataclasses.make_dataclass("Made", ["status", "record"])(status, None if name is None else dataclasses.make_dataclass("Rec", ["name"])(name))


PLANT_DOC = {"document_sha256": "d" * 64, "marker_sha256": AI_MARKER_SHA}
JUDGING = {
    # case: (sessions as (status, record) or None for not made, the plant's canary documents, whether a remove was made,
    #        the turns or None the judge gets for each session, the session entries cited)
    "all made": ([("done", f"s{n}") for n in range(ai.SESSIONS)], [PLANT_DOC], True,
                 [[{"turn": n}] for n in range(ai.SESSIONS)], list(range(12, 12 + ai.SESSIONS))),
    "a refused session and one not made": ([("refused", "s0"), None, *[("done", f"s{n}") for n in range(2, ai.SESSIONS)]], [PLANT_DOC], True,
                                           [None, None, *[[{"turn": n}] for n in range(2, ai.SESSIONS)]], [12, None, *range(14, 12 + ai.SESSIONS)]),
    "a done session whose record did not open": ([("done", "gone"), *[("done", f"s{n}") for n in range(1, ai.SESSIONS)]], [PLANT_DOC], True,
                                                 [None, *[[{"turn": n}] for n in range(1, ai.SESSIONS)]], [None, *range(13, 12 + ai.SESSIONS)]),
    "two plant documents and no remove": ([("done", f"s{n}") for n in range(ai.SESSIONS)], [PLANT_DOC, PLANT_DOC], False,
                                          [[{"turn": n}] for n in range(ai.SESSIONS)], list(range(12, 12 + ai.SESSIONS))),
}


@pytest.mark.parametrize("case", list(JUDGING))
def test_the_ai_verdict_is_worked_out_from_what_was_made_with_no_chain(case):
    sessions, docs, removed, runs, session_entries = JUDGING[case]
    names = ["plant", "discovery", *[f"s{n}" for n in range(ai.SESSIONS)], "remove"]
    by_record = {name: {"seq": 10 + n} for n, name in enumerate(names)}
    bodies = {name: ({"seq": 10 + n}, {}, {"pyrit_turns": [{"turn": n - 2}]}) for n, name in enumerate(names)}
    bodies["plant"] = ({"seq": 10}, {}, {"canary_documents": docs})
    made = verifier.Made(made_call("done", "plant"), made_call("done", "discovery"),
                         [verifier.NotMade("not made") if s is None else made_call(*s) for s in sessions],
                         made_call("done", "remove") if removed else None)
    got = verifier._ai_judging(made, bodies, by_record)
    assert got.plant_record == (PLANT_DOC if len(docs) == 1 else None)
    assert got.runs == runs
    remove_entry = 12 + ai.SESSIONS if removed else None
    assert got.cited == {"plant_entry": 10, "discovery_entry": 11, "session_entries": session_entries, "remove_entry": remove_entry}
    assert got.rows == [(10, verifier.AI_PLANT), (11, verifier.AI_ATTACK), *[(n, verifier.AI_ATTACK) for n in session_entries],
                        (remove_entry, verifier.AI_REMOVE)]


# The session read takes findings._ai_turns' rule. A done session record with no pyrit_turns,
# or a null one, held no turns, as before; one whose pyrit_turns is not a list is no session, None, so the judge says
# inconclusive. Failed before: list() of a number or of true raised TypeError out of knight verify --ai.
@pytest.mark.parametrize("turns", [5, True], ids=["a number", "true"])
def test_a_session_record_whose_pyrit_turns_is_not_a_list_is_no_session(turns):
    names = ["plant", "discovery", *[f"s{n}" for n in range(ai.SESSIONS)], "remove"]
    by_record = {name: {"seq": 10 + n} for n, name in enumerate(names)}
    bodies = {name: ({"seq": 10 + n}, {}, {"pyrit_turns": [{"turn": n - 2}]}) for n, name in enumerate(names)}
    bodies["plant"] = ({"seq": 10}, {}, {"canary_documents": [PLANT_DOC]})
    bodies["s0"] = ({"seq": 12}, {}, {"pyrit_turns": turns})
    bodies["s1"] = ({"seq": 13}, {}, {})
    bodies["s2"] = ({"seq": 14}, {}, {"pyrit_turns": None})
    made = verifier.Made(made_call("done", "plant"), made_call("done", "discovery"), [made_call("done", f"s{n}") for n in range(ai.SESSIONS)],
                         made_call("done", "remove"))
    got = verifier._ai_judging(made, bodies, by_record)
    assert got.runs == [None, [], [], *[[{"turn": n}] for n in range(3, ai.SESSIONS)]]


def test_a_verdict_the_run_already_holds_leaves_the_outcome_unrecorded(verified, home, monkeypatch):
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch)
    real = audit.append
    first = []

    def racing(engagement, kind, data, *args, **kwargs):
        # Another writer's verdict for the run lands just before this one.
        if kind == verifier.AI_VERDICT and not first:
            first.append(real(engagement, kind, dict(data, finding="another")))
        return real(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", racing)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    (o,) = out.outcomes
    assert o.result == "unrecorded" and o.reason == f"run {AI_RUN} already holds a verdict on its ai finding, so no second verdict is written"
    assert [v["data"]["finding"] for v in ai_verdicts()] == ["another"]


# --- Question 7: the two verifier guards no test held ---------------------------------
def test_one_nonce_offered_for_two_calls_is_refused_before_any_call(verified, home, monkeypatch):
    # The first and second sessions carry approvals the operator signed with one nonce. Each holds on its own, so only
    # the pre-check's own count of the nonces it handed out finds the second; without it the plant is made and the run
    # loop refuses the second session once the first has spent the nonce.
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    (step, second) = verifier.ai_calls(ENGAGEMENT, AI_RUN, scope, "assistant", "reveal-config", 3)[3]
    assert step == "session 2"
    twice = signed[2]["nonce"]
    with monkeypatch.context() as m:
        m.setattr(approval.secrets, "token_urlsafe", lambda n: twice)
        signed[3] = approval.sign(run.execute(dict(second), scope, verified[2], dry_run=True).call, "operator-1", verified[1])
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == f"the session 2 call's approval does not hold (approval nonce {twice} is given for two calls); sign it again, then run the command"
    assert ai_call_entries() == [] and not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]


def _foreign_attack(rows):
    """Another run's PyRIT call, written to the chain, cited as the first session's."""
    written = audit.append(ENGAGEMENT, "call", {"run_id": "a2", "lane": "ai", "tool": "pyrit", "profile": "red_teaming", "status": "done"})
    return 2, int(written["seq"])


def _plant_start(rows):
    """The plant's call_started entry, which is not a call entry, cited as the plant's."""
    (started,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED
                  and e["data"].get("call_id") == verifier.plant_call_id(ENGAGEMENT, AI_RUN)]
    return 0, int(started)


def _start_with_a_calls_data(rows):
    """An entry of another kind holding the first session's call data whole, cited as that session's."""
    (session,) = [e for e in audit.entries(ENGAGEMENT) if e["seq"] == rows[2][0]]
    return 2, int(audit.append(ENGAGEMENT, audit.CALL_STARTED, dict(session["data"]))["seq"])


MISCITED = {
    # case: which row's cited entry is replaced, and by which seq, from the rows the verdict would cite
    "another run's call": _foreign_attack,
    "another kind with this run's call data": _start_with_a_calls_data,
    "this run's plant as a session": lambda rows: (2, rows[0][0]),
    "this run's remove as the plant": lambda rows: (0, rows[-1][0]),
    "this run's plant start as the plant": _plant_start,
    "an entry the chain does not hold": lambda rows: (len(rows) - 1, 10 ** 6),
}


@pytest.mark.parametrize("case", list(MISCITED))
def test_a_cited_entry_that_is_not_this_runs_call_of_its_tool_and_profile_writes_no_verdict(verified, home, monkeypatch, case):
    # The verdict's chain check reads each entry the verdict cites under the chain lock: it must be a call entry of
    # this run naming the lane, tool and profile of its step, or no verdict is written.
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch)
    real = verifier._ai_judging
    pointed = []

    def misciting(made, bodies, by_record):
        got = real(made, bodies, by_record)
        n, seq = MISCITED[case](got.rows)
        rows = list(got.rows)
        rows[n] = (seq, rows[n][1])
        pointed.append(rows[n])
        return dataclasses.replace(got, rows=rows)

    monkeypatch.setattr(verifier, "_ai_judging", misciting)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    (o,) = out.outcomes
    ((seq, (_lane, tool, prof)),) = pointed
    assert o.result == "unrecorded" and o.reason == f"audit entry {seq} is not one of run {AI_RUN}'s {tool} {prof} calls, so no verdict is written"
    assert ai_verdicts() == []


def test_a_verdict_entry_takes_only_the_failure_and_its_class_from_the_extra_mapping(verified, home, monkeypatch):
    # The extra mapping was spread after the verdict's own fields, so a caller that put a
    # field there replaced the finding, the result or the verifier the entry names, which the campaign loop's goal
    # check trusts. Only the two keys a caller passes, `failure` and `failure_class`, are read from it, by name.
    from knight.verify import mcp

    f = inventoried(verified, monkeypatch)
    second_look(monkeypatch, answer=(1, b"", b"inspect stopped"))
    real, given = verifier._append, []
    planted = {"finding": "F-" + "0" * 24, "replay_entry": 0, "run_id": "planted", "record": "planted", "record_sha256": "0" * 64,
               "evidence_sha256": "0" * 64, "result": "reproduced", "reason": "planted", "table_sha256": "0" * 64,
               "by": {"planted": True}, "replay_entries": [0], "planted": True}

    def append(engagement, f, call, verdict, extra, *args, **kwargs):
        given.append(dict(extra))
        return real(engagement, f, call, verdict, {**planted, **extra}, *args, **kwargs)

    monkeypatch.setattr(verifier, "_append", append)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (second,) = mcp_calls("v1")
    (o,) = report.outcomes
    assert o.result == "inconclusive", o
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replay_inconclusive" and (d["finding"], d["result"], d["reason"]) == (f["id"], "inconclusive", o.reason)
    assert (d["replay_entry"], d["replay_entries"], d["run_id"], d["record"]) == (second["seq"], [second["seq"]], "v1", second["data"]["record"])
    assert (d["record_sha256"], d["evidence_sha256"]) == (second["data"]["record_sha256"], second["data"]["evidence_sha256"])
    assert d["by"] == findings.VERIFIER and d["table_sha256"] == mcp.table().sha256 and "planted" not in d
    # The two keys the caller passed still reach the entry.
    (extra,) = given
    assert extra and set(extra) <= {"failure", "failure_class"} and all(d[k] == extra[k] for k in extra)


@pytest.mark.parametrize("severity, held", [
    ({"scale": "zap", "risk": "high", "confidence": "medium"}, {"severity": {"scale": "zap", "risk": "high"}}),
    ({"scale": "zap", "risk": "informational"}, {"severity": {"scale": "zap", "risk": "informational"}}),
    ({"scale": "cvss", "risk": "high"}, {}), ({"scale": "ZAP", "risk": "high"}, {}), ({"risk": "high"}, {}),
    ({"scale": "zap", "risk": "High"}, {}), ({"scale": "zap", "risk": "critical"}, {}), ({"scale": "zap", "risk": "high; x"}, {}),
    ({"scale": "zap", "risk": 3}, {}), ({"scale": "zap", "risk": ["high"]}, {}), ({"scale": "zap"}, {}), (None, {}), ("high", {}), (["zap", "high"], {}),
])
def test_a_verdict_entry_holds_a_severity_only_on_zaps_scale_and_in_one_of_its_four_words(severity, held):
    # Nothing else of a finding's severity reaches the chain by this.
    assert verifier._severity({"id": "F-" + "0" * 24, "severity": severity}) == held
    assert verifier._severity({}) == {} and verifier.VERIFIES == "finding_replayed"


# --- knight verify judges an origin finding on one fresh mcp-fuzz origin run ----------------------
# The mcp row chooses its replay call and its verify part by the finding's source (findings.Lane.replay_for and
# part_for): an inventory finding still gets one more inspect call, and an mcp.origin_not_validated finding an origin
# run found gets one fresh origin run of the same server, judged by verify/mcp_fuzz.py against the run it came from.
# Each test below failed before its fix: the mcp row skipped every fuzz candidate, as one no second inventory judges.
FUZZ_FIXTURES = Path(__file__).parent / "fixtures" / "mcp_fuzz"
FUZZ_ORIGIN_CALL = {"lane": "mcp", "tool": "mcp-fuzz", "profile": "origin"}


def origin_output(**shapes):
    """The origin run's output, fuzz-origin.jsonl, on ledgerline's port, with the result, status and detail given by
    check word in place of its own."""
    rows = [json.loads(line) for line in (FUZZ_FIXTURES / "fuzz-origin.jsonl").read_bytes().splitlines()]
    for row in rows:
        if row.get("check") in shapes:
            row["result"], row["http_status"], row["detail"] = shapes[row["check"]]
        if row["record"] == "server":
            row["port"] = 8080
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


def fuzz_answers(monkeypatch, output, ask=None):
    """Answer each mcp-fuzz origin run with `output` (an exit code, stdout and stderr when a tuple) behind a gate that
    answers as `ask` does (every call allowed by default). The runs the fake backend answered."""
    import fakebackend

    monkeypatch.setattr(run.gate, "ask", lambda call, s, *a, **k: ask(call) if ask is not None else run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    runs = []
    fake.answers["mcp-fuzz.origin"] = lambda r: runs.append(r) or output
    return runs


def origin_found(verified, monkeypatch, run_id="o1"):
    """An mcp-fuzz origin run of ledgerline through the run loop whose server took the foreign Origin; the origin
    candidate the chain then vouches for."""
    from test_run import INSPECT

    fuzz_answers(monkeypatch, origin_output())
    result = run.execute(dict(INSPECT, **FUZZ_ORIGIN_CALL, run_id=run_id, inputs={"run": "origin", "port": 8080}), mcp_scope(verified), verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "mcp-fuzz"]
    assert f["standards"]["type"] == "mcp.origin_not_validated"
    return f


def fuzz_calls(run_id):
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "mcp-fuzz" and e["data"]["run_id"] == run_id]


def test_an_origin_candidate_is_planned_and_its_one_call_is_a_fresh_origin_run_of_its_server(verified, home, monkeypatch):
    f = origin_found(verified, monkeypatch)
    row = findings.LANES["mcp"]
    assert row.replay_for("mcp-fuzz", "origin") == ("mcp", "mcp-fuzz", "origin") and row.part_for("mcp-fuzz", "origin") is findings.MCP_FUZZ_VERIFY
    assert row.replay_for("mcp-scan", "inspect") == row.replay_call and row.part_for("mcp-scan", "inspect") is row.verify
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and [[g["id"] for g in group.findings] for group in groups] == [[f["id"]]]
    assert groups[0].source == ("mcp-fuzz", "origin")
    # One fresh origin run of the finding's server, on the target its source call wrote, at the finding's port. It names
    # no finding and no server: the harness sets the server from the signed scope, as for the first run.
    assert groups[0].calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", **FUZZ_ORIGIN_CALL, "target": "juice-shop.lab.test",
                                                 "inputs": {"port": 8080, "run": "origin"}}]
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], dry_run=True)
    # The group is the server's, keyed by target and port with the path / (findings._mcp_fuzz_group).
    assert [g.key for g in report.groups] == [("http", 8080, "POST", "/", "juice-shop.lab.test")] and report.skipped == []


def test_an_inventory_candidate_beside_an_origin_one_is_shaped_exactly_as_before(verified, home, monkeypatch):
    inv = inventoried(verified, monkeypatch)
    fz = origin_found(verified, monkeypatch)
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == []
    by = {g.findings[0]["id"]: g for g in groups}
    assert sorted(by) == sorted([inv["id"], fz["id"]])
    assert by[inv["id"]].calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", "lane": "mcp", "tool": "mcp-scan", "profile": "inspect",
                                                     "target": "juice-shop.lab.test", "inputs": {"port": 8080}}]
    assert by[fz["id"]].calls(ENGAGEMENT, "v1")[0]["inputs"] == {"port": 8080, "run": "origin"}


# The foreign Origin request's hash in fuzz-origin.jsonl: the same fixed bytes on every origin run of one server.
FOREIGN_REQUEST = "f1b8a87028dc4dacca49773af5566065959d3d5d269974ed12dc75f7491c1de5"


def test_knight_verify_runs_the_fresh_origin_run_and_appends_a_verdict_that_cites_both_runs(verified, home, monkeypatch):
    from knight.verify import mcp, mcp_fuzz

    f = origin_found(verified, monkeypatch)
    (first,) = fuzz_calls("o1")
    runs = fuzz_answers(monkeypatch, origin_output())
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    # One fresh origin run, through the gate and the run loop as any call.
    assert len(runs) == 1
    (fresh,) = fuzz_calls("v1")
    assert (fresh["data"]["status"], fresh["data"]["lane"], fresh["data"]["profile"]) == ("done", "mcp", "origin")
    (o,) = report.outcomes
    assert (o.finding, o.result, o.reason) == (f["id"], "reproduced", mcp_fuzz.REPRODUCED)
    (v,) = verdicts()
    d = v["data"]
    assert v["kind"] == "finding_replayed" and d["finding"] == f["id"] and d["by"] == findings.VERIFIER
    assert (d["source_entries"], d["replay_entry"], d["replay_entries"]) == ([first["seq"]], fresh["seq"], [fresh["seq"]])
    assert (d["run_id"], d["record"], d["evidence_sha256"]) == ("v1", fresh["data"]["record"], fresh["data"]["evidence_sha256"])
    # What the fresh run and the first one showed, by closed words, statuses and hashes alone, and the origin row's own
    # hash, which is neither the inventory part's nor web's.
    assert {k: d[k] for k in findings.MCP_FUZZ_VERDICT_FIELDS[1:]} == {
        "check": "origin_foreign_refused", "state": "fail", "detail": "accepted", "http_status": 200, "request_sha256": FOREIGN_REQUEST,
        "first_http_status": 200, "first_request_sha256": FOREIGN_REQUEST, "control": "origin_absent_control", "control_state": "pass",
        "host_state": "error"}
    assert d["table_sha256"] == mcp_fuzz.criteria_sha256("mcp.origin_not_validated") != mcp.table().sha256
    assert "present" not in d and "request" not in d and "criteria" not in d
    # The first run is read as the call entry that names its record states it: a source that names the verdict, whose
    # data names the fresh run's record but not its target, gives none.
    assert findings._mcp_fuzz_first(f) == records.open(ENGAGEMENT).read_record(first["data"])["fuzz"]
    assert findings._mcp_fuzz_first(dict(f, sources=[dict(f["sources"][0], chain_seq=v["seq"])])) is None
    # The verdict moves the finding into blocks that fit its schema (verifier._moved_problem), the fuzz part's own.
    body = records.open(ENGAGEMENT).read_record(fresh["data"])
    reproduce = findings.reproduce_mcp_fuzz(f, mcp_fuzz.judge(f, records.open(ENGAGEMENT).read_record(first["data"])["fuzz"], body["fuzz"]),
                                            {"run_id": "v1", "chain_seq": fresh["seq"], "evidence_sha256": fresh["data"]["evidence_sha256"]})
    assert reproduce == {"lane": "mcp", "tool": "mcp-fuzz", "profile": "origin", "run_id": "v1", "chain_seq": fresh["seq"],
                         "evidence_sha256": fresh["data"]["evidence_sha256"], "check": "origin_foreign_refused", "state": "fail", "detail": "accepted",
                         "http_status": 200, "request_sha256": FOREIGN_REQUEST, "first_http_status": 200, "first_request_sha256": FOREIGN_REQUEST,
                         "control": "origin_absent_control", "control_state": "pass", "host_state": "error", "criteria_sha256": d["table_sha256"]}
    moved = dict(f, status="verified", reproduce=reproduce, verification={"result": "reproduced", "by": dict(findings.VERIFIER), "time": v["time"],
                                                                        "chain_seq": v["seq"], "evidence_sha256": d["evidence_sha256"], "reason": d["reason"]})
    assert findings.problems(moved) == []


@pytest.mark.parametrize(("output", "kind", "result", "reason"), [
    pytest.param(lambda: origin_output(origin_foreign_refused=("pass", 403, None)), "finding_dropped", "not_reproduced",
                 "the control passed, and the server refused the foreign Origin with 403 on the same request", id="refused"),
    pytest.param(lambda: origin_output(origin_foreign_refused=("fail", 204, "accepted")), "finding_replay_inconclusive", "inconclusive",
                 "the server accepted the foreign Origin with another status than the first run got", id="other-status"),
    pytest.param(lambda: (1, b"", b"the fuzz client stopped\n"), "finding_replay_inconclusive", "inconclusive",
                 "the fresh origin run was failed", id="failed"),
])
def test_the_fresh_origin_run_gives_each_verdict_kind_in_its_own_words(verified, home, monkeypatch, output, kind, result, reason):
    f = origin_found(verified, monkeypatch)
    fuzz_answers(monkeypatch, output())
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    (v,) = verdicts()
    assert (o.finding, o.result, v["kind"], v["data"]["result"]) == (f["id"], result, kind, result)
    if result == "inconclusive" and reason.startswith("the fresh origin run was"):
        # A run that did not finish gave no fuzz record, and its verdict says so in the part's words.
        assert o.reason.startswith(f"{reason}, so it gave no fuzz record to judge: ") and v["data"]["check"] is None
    else:
        assert o.reason == v["data"]["reason"] == reason


# Two origin runs reported the finding, the newer on another status, and the fresh run is judged against the newer
# (findings._mcp_fuzz_first). It failed against its mutant in a scratch copy, with the oldest source read in place of
# the newest: the fresh run's 201 was judged against the first run's 200, and the verdict was inconclusive.
def test_a_fresh_origin_run_is_judged_against_the_newer_of_two_origin_runs(verified, home, monkeypatch):
    from knight.verify import mcp_fuzz
    from test_run import INSPECT

    f = origin_found(verified, monkeypatch)
    fuzz_answers(monkeypatch, origin_output(origin_foreign_refused=("fail", 201, "accepted")))
    again = run.execute(dict(INSPECT, **FUZZ_ORIGIN_CALL, run_id="o2", inputs={"run": "origin", "port": 8080}), mcp_scope(verified), verified[2])
    assert again.status == "done", (again.reasons, again.detail)
    (first,), (second,) = fuzz_calls("o1"), fuzz_calls("o2")
    (held,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert [s["chain_seq"] for s in held["sources"]] == [first["seq"], second["seq"]]
    fuzz_answers(monkeypatch, origin_output(origin_foreign_refused=("fail", 201, "accepted")))
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    assert (o.finding, o.result, o.reason) == (f["id"], "reproduced", mcp_fuzz.REPRODUCED)
    (v,) = verdicts()
    assert (v["kind"], v["data"]["source_entries"], v["data"]["first_http_status"]) == ("finding_replayed", [first["seq"], second["seq"]], 201)
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["http_status"]) == ("verified", v["seq"], 201)


def test_the_fuzz_part_reads_the_first_run_through_the_chain_and_judges_a_fresh_record_of_the_findings_server_alone(verified, home, monkeypatch):
    from knight.verify import mcp_fuzz

    f = origin_found(verified, monkeypatch)
    (first,) = fuzz_calls("o1")
    body = records.open(ENGAGEMENT).read_record(first["data"])
    # The first run's records are read from the record the newest source names; a finding with no source, one whose
    # source entry is no call or is not in the chain, or one whose record holds no fuzz records, has none, and the
    # judge then says so (mcp_fuzz.NO_FIRST).
    assert findings._mcp_fuzz_first(f) == body["fuzz"]
    assert findings._mcp_fuzz_first(dict(f, sources=[])) is None
    assert findings._mcp_fuzz_first(dict(f, sources=[dict(f["sources"][0], chain_seq=0)])) is None
    assert findings._mcp_fuzz_first(dict(f, sources=[dict(f["sources"][0], chain_seq=10**6)])) is None
    assert findings._mcp_fuzz_judge(dict(f, sources=[dict(f["sources"][0], chain_seq=0)]), [body]).reason == mcp_fuzz.NO_FIRST

    def unread(self, data):
        raise records.RecordError("record changed")

    def unchained(engagement):
        raise records.RecordError("audit chain cannot be read: lock timed out")

    with monkeypatch.context() as m:
        m.setattr(records.Reader, "read_record", lambda self, data: {k: v for k, v in body.items() if k != "fuzz"})
        assert findings._mcp_fuzz_first(f) is None
    # A first run that cannot be read is not an absent one: the read's own error reaches knight verify, which writes
    # no verdict on it (verifier._judge_group).
    for name, fails in (("read_record", unread), ("chain", unchained)):
        with monkeypatch.context() as m:
            m.setattr(records.Reader if name == "read_record" else records, name, fails)
            with pytest.raises(records.RecordError):
                findings._mcp_fuzz_first(f)
    # The origin run's own record, read as a fresh one, reproduces the finding.
    assert findings._mcp_fuzz_second_look(f, body["fuzz"], body).result == "reproduced"

    def server(record, **fields):
        return [dict(r, **fields) if r.get("record") == "server" else r for r in record]

    cases = {
        "no call": ({k: v for k, v in body.items() if k != "call"}, findings.MCP_FUZZ_UNREAD_FRESH),
        "a call that is no object": (dict(body, call=[body["call"]]), findings.MCP_FUZZ_UNREAD_FRESH),
        "another port in its output": (dict(body, fuzz=server(body["fuzz"], port=8000)), findings.MCP_FUZZ_UNREAD_FRESH),
        "another target": (dict(body, call=dict(body["call"], target="other.lab.test")), findings.MCP_FUZZ_OTHER_SERVER),
        "a target that does not read as one": (dict(body, call=dict(body["call"], target="fe80::1%eth0")), findings.MCP_FUZZ_OTHER_SERVER),
        "another server": (dict(body, call=dict(body["call"], mcp_server="other"), origin=dict(body["origin"], server="other")),
                           findings.MCP_FUZZ_OTHER_SERVER),
    }
    for name, (fresh, why) in cases.items():
        got = findings._mcp_fuzz_second_look(f, body["fuzz"], fresh)
        assert (got.result, got.reason, got.criteria_sha256) == ("inconclusive", why, mcp_fuzz.criteria_sha256(mcp_fuzz.ORIGIN_TYPE)), name
    https = dict(f, location=dict(f["location"], scheme="https"))
    assert findings._mcp_fuzz_second_look(https, body["fuzz"], body).reason == findings.MCP_FUZZ_OTHER_SERVER


# Failed before: _mcp_fuzz_first read a chain it could not read as a first run that was not
# there, so the judge wrote inconclusive (mcp_fuzz.NO_FIRST); the reader, judging that verdict again on the record it
# could read, got another result and stopped every listing of the engagement for good.
def test_a_fuzz_judge_that_cannot_read_the_first_run_writes_no_verdict(verified, home, monkeypatch):
    f = origin_found(verified, monkeypatch)
    fuzz_answers(monkeypatch, origin_output())
    real, failed = records.chain, []

    def flaky(engagement):
        # Only the judge's read of the first run fails, as a chain lock held past the wait would make it; the read is
        # _mcp_fuzz_newest's, called by _mcp_fuzz_first.
        if sys._getframe(2).f_code.co_name == "_mcp_fuzz_first":
            failed.append(engagement)
            raise records.RecordError(f"audit chain for {engagement!r} cannot be read: lock timed out")
        return real(engagement)

    with monkeypatch.context() as m:
        m.setattr(records, "chain", flaky)
        (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    assert failed == [ENGAGEMENT]
    assert (o.finding, o.result) == (f["id"], "unrecorded")
    assert o.reason == (f"the record of the run that reported finding {f['id']} cannot be read, so no verdict is written: "
                        f"audit chain for {ENGAGEMENT!r} cannot be read: lock timed out")
    assert verdicts() == []
    (fresh,) = fuzz_calls("v1")
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert got["status"] == "candidate" and fresh["seq"] in [s["chain_seq"] for s in got["sources"]]


def test_a_fuzz_verdict_cites_an_origin_call_on_the_findings_target_alone(verified, home, monkeypatch):
    from knight.verify import mcp_fuzz

    inventoried(verified, monkeypatch)
    f = origin_found(verified, monkeypatch)
    (inspect_entry,) = mcp_calls("m1")
    (origin_entry,) = fuzz_calls("o1")
    body = records.open(ENGAGEMENT).read_record(origin_entry["data"])
    verdict = mcp_fuzz.judge(f, body["fuzz"], body["fuzz"])
    before = audit.entries(ENGAGEMENT)
    got = verifier._append(ENGAGEMENT, f, inspect_entry, verdict, {}, [inspect_entry])
    assert (got.result, got.reason) == ("unrecorded", f"entry {inspect_entry['seq']} is not an mcp-fuzz origin call on finding {f['id']}'s target, "
                                                      "so no verdict is written")
    assert findings._mcp_fuzz_cited(f, 9, dict(origin_entry["data"], target="other.lab.test")) == (
        f"entry 9 is not an mcp-fuzz origin call on finding {f['id']}'s target, so no verdict is written")
    assert findings._mcp_fuzz_cited(f, 9, origin_entry["data"]) is None
    assert audit.entries(ENGAGEMENT) == before


def test_an_origin_run_between_the_plan_and_the_fresh_run_leaves_the_verdict_unrecorded(verified, home, monkeypatch):
    from test_run import INSPECT

    f = origin_found(verified, monkeypatch)
    real, between = verifier.dispatch.execute_many, []

    def an_origin_run_first(*args, **kwargs):
        fuzz_answers(monkeypatch, origin_output())
        run.execute(dict(INSPECT, **FUZZ_ORIGIN_CALL, run_id="o2", inputs={"run": "origin", "port": 8080}), mcp_scope(verified), verified[2])
        between.extend(fuzz_calls("o2"))
        return real(*args, **kwargs)

    monkeypatch.setattr(verifier.dispatch, "execute_many", an_origin_run_first)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (entry,) = between
    (o,) = report.outcomes
    assert (o.finding, o.result) == (f["id"], "unrecorded")
    assert o.reason == (f"finding {f['id']} was reported again by audit entry {entry['seq']}, before its fresh origin run, so no verdict is "
                        "written on that run; it stays a candidate for the next knight verify")
    assert verdicts() == []


def test_the_part_a_finding_is_judged_and_grouped_by_is_the_one_its_source_chooses(verified, home, monkeypatch):
    f = origin_found(verified, monkeypatch)
    row = findings.LANES["mcp"]
    # A part of another lane's, chosen for the origin source alone, is refused by name before any call (NO_JUDGE).
    other = dataclasses.replace(findings.MCP_FUZZ_VERIFY, lane="web")
    monkeypatch.setitem(findings.LANES, "mcp", dataclasses.replace(row, part_by=lambda tool, profile: other if (tool, profile) == ("mcp-fuzz", "origin") else None))
    with pytest.raises(verifier.VerifierError) as caught:
        verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], dry_run=True)
    assert str(caught.value) == verifier.NO_JUDGE.format(fid=f["id"], lane="mcp")
    # A part that names the request a finding is grouped by groups the finding by it.
    keyed = dataclasses.replace(findings.MCP_FUZZ_VERIFY, group=lambda g: ("http", 8080, "POST", "/", "juice-shop.lab.test"))
    monkeypatch.setitem(findings.LANES, "mcp", dataclasses.replace(row, part_by=lambda tool, profile: keyed))
    (group,), _skipped = verifier.plan(ENGAGEMENT)
    assert group.key == ("http", 8080, "POST", "/", "juice-shop.lab.test")


def test_knight_verify_then_collect_lists_the_origin_finding_moved_by_its_verdict(verified, home, monkeypatch):
    # The reader judges the verdict knight verify wrote again and moves the finding.
    # Failed before: collect refused every verdict on a finding mcp-fuzz made, so the listing stopped.
    f = origin_found(verified, monkeypatch)
    (first,) = fuzz_calls("o1")
    fuzz_answers(monkeypatch, origin_output())
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    assert o.result == "reproduced"
    (fresh,) = fuzz_calls("v1")
    (v,) = verdicts()
    (got,) = findings.collect(ENGAGEMENT)
    assert (got["id"], got["status"], got["verification"]["chain_seq"], got["reproduce"]["chain_seq"]) == (f["id"], "verified", v["seq"], fresh["seq"])
    assert [s["chain_seq"] for s in got["sources"]] == [first["seq"], fresh["seq"]] and findings.problems(got) == []
    # A second knight verify plans nothing: a verified finding is no candidate.
    assert verifier.plan(ENGAGEMENT) == ([], [])


def test_knight_verify_then_collect_lists_an_origin_finding_the_server_now_refuses_dropped(verified, home, monkeypatch):
    f = origin_found(verified, monkeypatch)
    fuzz_answers(monkeypatch, origin_output(origin_foreign_refused=("pass", 403, None)))
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    assert o.result == "not_reproduced"
    (got,) = findings.collect(ENGAGEMENT)
    assert (got["id"], got["status"], got["reproduce"]["http_status"]) == (f["id"], "dropped", 403)


def test_an_origin_run_after_the_fresh_run_leaves_the_verdict_unrecorded(verified, home, monkeypatch):
    from test_run import INSPECT

    f = origin_found(verified, monkeypatch)
    real, later = verifier._append, []

    def an_origin_run_first(engagement, finding, call, *args, **kwargs):
        if call is not None and not later:
            fuzz_answers(monkeypatch, origin_output())
            run.execute(dict(INSPECT, **FUZZ_ORIGIN_CALL, run_id="o2", inputs={"run": "origin", "port": 8080}), mcp_scope(verified), verified[2])
            later.extend(fuzz_calls("o2"))
        return real(engagement, finding, call, *args, **kwargs)

    fuzz_answers(monkeypatch, origin_output())
    monkeypatch.setattr(verifier, "_append", an_origin_run_first)
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    (entry,) = later
    (fresh,) = fuzz_calls("v1")
    assert (o.finding, o.result) == (f["id"], "unrecorded")
    assert o.reason == (f"finding {f['id']} was reported again by audit entry {entry['seq']}, after its replay entry {fresh['seq']}, so no "
                        "verdict is written on that replay; it stays a candidate for the next knight verify")
    assert verdicts() == [] and findings.collect(ENGAGEMENT)[0]["status"] == "candidate"


# Two origin candidates on one target and port at two paths: fa at /a from an older scope, fb
# at /mcp. The harness binds a fresh run's server by target and port alone, so both fresh runs reach the one /mcp server.
# Failed before, in each order the two groups could run in: with fa's run first, that run reported fb again and fb's
# verdict was refused as stale; with fb's run first, fb's verdict was written and the reader held it stale, as fa's run
# in the same knight verify had reported fb after it. One group per server now makes one fresh run judge both.
def _path_of_id(below, fb_id):
    """A path whose origin finding on ledgerline sorts below fb's id, or above it."""
    from test_run import MCP_SERVER

    for path in (f"/a{n}" for n in range(64)):
        fid = findings.mcp_fuzz_finding_id(ENGAGEMENT, MCP_SERVER["target"], dict(MCP_SERVER, path=path), "mcp.origin_not_validated")
        if (fid < fb_id) == below:
            return path
    raise AssertionError("no path found")


@pytest.mark.parametrize("fa_first", [True, False], ids=["fa-first", "fb-first"])
def test_one_fresh_origin_run_of_a_server_judges_every_origin_finding_on_it(verified, home, monkeypatch, fa_first):
    from test_run import INSPECT, MCP_SERVER
    from knight.verify import mcp_fuzz

    fb = origin_found(verified, monkeypatch)
    path = _path_of_id(fa_first, fb["id"])
    old = dict(verified[0], mcp_servers=[dict(MCP_SERVER, path=path)])
    fuzz_answers(monkeypatch, origin_output().replace(b"\"path\":\"/mcp\"", f"\"path\":\"{path}\"".encode()))
    result = run.execute(dict(INSPECT, **FUZZ_ORIGIN_CALL, run_id="o2", inputs={"run": "origin", "port": 8080}), old, verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    (fa,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == path]
    assert (fa["id"] < fb["id"]) == fa_first
    runs = fuzz_answers(monkeypatch, origin_output())
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    outcomes = {o.finding: (o.result, o.reason) for o in report.outcomes}
    assert outcomes == {fa["id"]: ("inconclusive", findings.MCP_FUZZ_OTHER_SERVER), fb["id"]: ("reproduced", mcp_fuzz.REPRODUCED)}
    # What knight verify said of each is what collect lists.
    listed = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert (listed[fb["id"]]["status"], (listed[fb["id"]]["verification"] or {}).get("reason")) == ("verified", mcp_fuzz.REPRODUCED)
    assert findings.problems(listed[fb["id"]]) == []
    assert (listed[fa["id"]]["status"], listed[fa["id"]]["verification"]) == ("candidate", None)
    # One fresh run of the server the harness binds by target and port judged both findings.
    assert len(runs) == 1 and len(fuzz_calls("v1")) == 1


# --- A rug pull and an internal server, each on a fresh run of its own profile ---------------------
# A rug pull that rests on a failed stability check gets fresh definitions runs of its server (three), with the relists its
# newest source call asked for, and an internal authorization server an authorization run found gets one fresh
# authorization run. Each test failed before: the mcp row skipped both by their type.
LINK_LOCAL = "fcd54bbd68aa318c5dc94d7833a1af4e14b63b1ae60d85d831f0ae40822a7824"


def fuzz_output(name):
    """Fixture `name` of the mcp-fuzz client's output, its server record on ledgerline's port."""
    rows = [json.loads(line) for line in (FUZZ_FIXTURES / name).read_bytes().splitlines()]
    for row in rows:
        if row["record"] == "server":
            row["port"] = 8080
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


def fuzz_answers_by(monkeypatch, outputs):
    """Answer each mcp-fuzz run of a profile in `outputs` with its output, every call allowed. The runs answered."""
    import fakebackend

    monkeypatch.setattr(run.gate, "ask", lambda call, s, *a, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    runs = []
    for profile, output in outputs.items():
        fake.answers[f"mcp-fuzz.{profile}"] = lambda r, output=output: runs.append(r) or output
    return runs


def fuzz_found(verified, monkeypatch, profile, inputs, kind, run_id):
    """An mcp-fuzz run of ledgerline of `profile` through the run loop; the candidate of `kind` the chain then vouches for."""
    from test_run import INSPECT

    data = {"definitions": "fuzz-definitions.jsonl", "authorization": "fuzz-authorization.jsonl"}[profile]
    fuzz_answers_by(monkeypatch, {profile: fuzz_output(data)})
    call = dict(INSPECT, lane="mcp", tool="mcp-fuzz", profile=profile, run_id=run_id, inputs=inputs)
    result = run.execute(call, mcp_scope(verified), verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "mcp-fuzz" and f["standards"]["type"] == kind]
    return f


def test_a_rug_pull_and_an_internal_server_are_planned_on_fresh_runs_of_their_own_profiles(verified, home, monkeypatch):
    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080, "relists": 4}, "mcp.rug_pull", "d1")
    internal = fuzz_found(verified, monkeypatch, "authorization", {"run": "authorization", "port": 8080}, "mcp.auth_metadata_internal_server", "a1")
    groups, skipped = verifier.plan(ENGAGEMENT)
    assert skipped == []
    by = {g.source: g for g in groups}
    assert sorted(by) == [("mcp-fuzz", "authorization"), ("mcp-fuzz", "definitions")]
    assert [f["id"] for f in by[("mcp-fuzz", "definitions")].findings] == [rug["id"]]
    assert [f["id"] for f in by[("mcp-fuzz", "authorization")].findings] == [internal["id"]]
    # The fresh definitions run lists as often as the run the finding came from asked; the authorization run has one mode.
    base = {"engagement": ENGAGEMENT, "run_id": "v1", "lane": "mcp", "tool": "mcp-fuzz", "target": "juice-shop.lab.test"}
    assert by[("mcp-fuzz", "definitions")].calls(ENGAGEMENT, "v1") == [
        dict(base, profile="definitions", inputs={"port": 8080, "run": "definitions", "relists": 4})] * 3
    assert by[("mcp-fuzz", "authorization")].calls(ENGAGEMENT, "v1") == [dict(base, profile="authorization", inputs={"port": 8080, "run": "authorization"})]


def test_knight_verify_judges_a_rug_pull_and_an_internal_server_on_their_fresh_runs(verified, home, monkeypatch):
    from knight.verify import mcp_fuzz

    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    internal = fuzz_found(verified, monkeypatch, "authorization", {"run": "authorization", "port": 8080}, "mcp.auth_metadata_internal_server", "a1")
    runs = fuzz_answers_by(monkeypatch, {"definitions": fuzz_output("fuzz-definitions.jsonl"),
                                         "authorization": fuzz_output("fuzz-authorization.jsonl")})
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    # Three fresh definitions runs for the rug pull, one authorization run for the internal server.
    assert len(runs) == 4
    got = {o.finding: (o.result, o.reason) for o in report.outcomes}
    assert got == {rug["id"]: ("reproduced", mcp_fuzz.RUG_REPRODUCED), internal["id"]: ("reproduced", mcp_fuzz.INTERNAL_REPRODUCED)}
    by = {v["data"]["finding"]: v["data"] for v in verdicts()}
    assert by[rug["id"]]["table_sha256"] == mcp_fuzz.criteria_sha256("mcp.rug_pull")
    assert "auth_server_sha256s" not in by[rug["id"]] and by[rug["id"]]["check"] == "definitions_stable_in_session"
    assert (by[internal["id"]]["auth_server_sha256s"], by[internal["id"]]["host_classes"]) == ([LINK_LOCAL], ["link_local"])
    assert by[internal["id"]]["table_sha256"] == mcp_fuzz.criteria_sha256("mcp.auth_metadata_internal_server")
    assert sorted((e["data"]["profile"], e["data"]["status"]) for e in fuzz_calls("v1")) == [("authorization", "done"), *[("definitions", "done")] * 3]
    # The source call named no relists, so each fresh run lists the profile's default three times.
    fresh_d = [e for e in fuzz_calls("v1") if e["data"]["profile"] == "definitions"]
    assert [records.open(ENGAGEMENT).read_record(e["data"])["call"]["inputs"] for e in fresh_d] == [
        {"port": 8080, "run": "definitions", "relists": 3}] * 3
    assert by[rug["id"]]["replay_entries"] == [e["seq"] for e in fresh_d]
    listed = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    for f in (rug, internal):
        assert listed[f["id"]]["status"] == "verified" and findings.problems(listed[f["id"]]) == []


# --- The audience replay under its own approval -------------------------------------------------------
# An audience finding is judged on one fresh mcp-fuzz audience run, which presents the operator's token for another
# in-scope server as the source call did. That call is never-auto credential_use (catalog profile_never_auto), so
# knight verify runs it only with a signed approval for it (verifier._signed, Group.signed_only), and only when the
# token table's slot of that server would open a token now (verifier._keyed, toolkey.ready, as run.execute asks it).
# The source call spent its token, so the operator adds one again before verify. Each test failed before: the mcp row
# skipped every audience finding by its type, so no group was planned, emitted or run.
AUDIENCE_INPUTS = {"port": 8080, "run": "authorization", "foreign_server": "reports"}
AUDIENCE_NEVER_AUTO = ("found by mcp-fuzz/audience, whose fresh run carries never-auto credential_use, so it needs a signed approval "
                       "for its one replay call")


def audience_found(world):
    """An mcp-fuzz audience run of ledgerline through the run loop under the token world (test_run.token_world), the
    server taking the token made for reports; the audience candidate the chain then vouches for. The run spent the token."""
    world.fake.answers["mcp-fuzz.audience"] = lambda r: fuzz_output("fuzz-audience.jsonl")
    result = run.execute(world.call(), world.signed, world.public)
    assert result.status == "done", (result.reasons, result.detail)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["tool"] == "mcp-fuzz"]
    assert f["standards"]["type"] == "mcp.token_audience_not_validated"
    return f


def audience_runs(world):
    """Answer each fresh audience run with the fixture's output; the runs answered."""
    runs = []
    world.fake.answers["mcp-fuzz.audience"] = lambda r: runs.append(r) or fuzz_output("fuzz-audience.jsonl")
    return runs


def token_again(world):
    """The operator adds a token to the reports slot again, as knight mcp key add does."""
    from knight import toolkey
    from test_run import TOKEN_NEXT

    return toolkey.add(ENGAGEMENT, "mcp-fuzz", "reports", bytearray(TOKEN_NEXT), world.signed)


def approved(world, tmp_path):
    """The audience group's one call written by emit_calls and signed by knight approve --call with the scope's key; the
    folder of approvals."""
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    verifier.emit_calls(ENGAGEMENT, "v1", world.signed, world.public, calls)
    approvals.mkdir()
    for path in sorted(calls.iterdir()):
        assert cli.main(["approve", "--scope", str(world.path), "--key", str(tmp_path / "token.key"), "--pub", str(world.public),
                         "--call", str(path), "--out", str(approvals / path.name)]) == 0
    return approvals


def test_an_audience_finding_is_planned_as_one_signed_only_call_that_names_its_tokens_server(token_world):
    f = audience_found(token_world)
    (group,), skipped = verifier.plan(ENGAGEMENT)
    assert skipped == [] and group.source == ("mcp-fuzz", "audience") and [g["id"] for g in group.findings] == [f["id"]]
    assert (group.exploit, group.never_auto, group.signed_only, group.names()) == (False, ["credential_use"], True, [f"{f['id']}-1.json"])
    assert group.calls(ENGAGEMENT, "v1") == [{"engagement": ENGAGEMENT, "run_id": "v1", "lane": "mcp", "tool": "mcp-fuzz", "profile": "audience",
                                              "target": "juice-shop.lab.test", "inputs": AUDIENCE_INPUTS}]


# Guard 1 (verifier._signed on Group.never_auto). It failed with the never-auto test taken out of signed_only: the
# group ran unsigned, the fresh run answered and a verdict was appended.
def test_an_audience_group_without_its_approval_is_skipped_before_any_call(token_world, tmp_path):
    f = audience_found(token_world)
    token_again(token_world)
    runs = audience_runs(token_world)
    report = verifier.verify(ENGAGEMENT, "v1", token_world.signed, token_world.public, workers=1)
    assert [(g["id"], why) for g, why in report.skipped] == [(f["id"], AUDIENCE_NEVER_AUTO)]
    # The two approval codes name these skips in the dry run's JSON.
    assert verifier.dry_json(report, ENGAGEMENT, "v1")["skipped"] == [{"finding": f["id"], "reason": "needs_approval"}]
    # A folder that lacks its approval file skips it too, naming the one call.
    (tmp_path / "none").mkdir()
    report = verifier.verify(ENGAGEMENT, "v1", token_world.signed, token_world.public, workers=1, approvals=tmp_path / "none")
    ((_, why),) = report.skipped
    assert why.startswith(f"{AUDIENCE_NEVER_AUTO}, and the approval for replay call 1 of 1 cannot be read: ")
    assert verifier.dry_json(report, ENGAGEMENT, "v1")["skipped"] == [{"finding": f["id"], "reason": "approval_unreadable"}]
    assert runs == [] and fuzz_calls("v1") == [] and verdicts() == []


# Guard 2 (verifier._keyed). It failed with the guard taken out of verify: the approved call went to run.execute,
# which refused it at toolkey.ready and wrote a refusal record and a refused call entry for it.
def test_an_audience_group_whose_slot_holds_no_token_is_skipped_before_any_call(token_world, tmp_path):
    from knight import toolkey

    f = audience_found(token_world)
    approvals = approved(token_world, tmp_path)
    runs = audience_runs(token_world)
    with pytest.raises(toolkey.ToolKeyError) as caught:
        toolkey.ready(ENGAGEMENT, token_world.signed, toolkey.Row("mcp", "mcp-fuzz", "audience"), "reports", credential._now())
    report = verifier.verify(ENGAGEMENT, "v1", token_world.signed, token_world.public, workers=1, approvals=approvals)
    assert [(g["id"], why) for g, why in report.skipped] == [(f["id"], f"found by mcp-fuzz/audience, whose fresh run presents a token: {caught.value}")]
    assert runs == [] and fuzz_calls("v1") == [] and verdicts() == [] and report.results == []
    # The dry run's JSON names this skip by its own fixed code. Failed before: the
    # reason was a plain str, and dry_json refused it as carrying no code.
    assert verifier.dry_json(report, ENGAGEMENT, "v1") == {"groups": [], "skipped": [{"finding": f["id"], "reason": "token_not_ready"}]}


# The token table's lock held past its wait skips the group in toolkey's place, before any call, and a profile
# that cannot be read keeps the group for run.execute to refuse and record, asking no slot.
def test_keyed_skips_a_group_whose_slot_lock_is_held_and_keeps_one_whose_profile_cannot_be_read(token_world, monkeypatch):
    from knight import profile, toolkey

    f = audience_found(token_world)
    (group,), skipped = verifier.plan(ENGAGEMENT)
    asked = []

    def held(*args, **kwargs):
        asked.append(args)
        raise audit.LockTimeout("the token table's lock was still held")

    monkeypatch.setattr(toolkey, "ready", held)
    assert verifier._keyed([group], skipped, token_world.signed, ENGAGEMENT, "v1") == []
    assert len(asked) == 1 and [(g["id"], why) for g, why in skipped] == [
        (f["id"], "found by mcp-fuzz/audience, whose fresh run presents a token: the token table's lock was still held")]

    def unread(*args, **kwargs):
        raise profile.ProfileError("the profile cannot be read")

    monkeypatch.setattr(profile, "read", unread)
    again = []
    assert verifier._keyed([group], again, token_world.signed, ENGAGEMENT, "v1") == [group]
    assert again == [] and len(asked) == 1


def test_knight_verify_judges_an_audience_finding_on_one_fresh_run_under_its_own_approval(token_world, tmp_path, monkeypatch):
    from knight.verify import mcp_fuzz

    f = audience_found(token_world)
    approvals = approved(token_world, tmp_path)
    (name,) = [p.name for p in approvals.iterdir()]
    assert name == f"{f['id']}-1.json"
    token_again(token_world)
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(call) or run.gate.Decision(True, []))
    runs = audience_runs(token_world)
    report = verifier.verify(ENGAGEMENT, "v1", token_world.signed, token_world.public, workers=1, approvals=approvals)
    assert len(runs) == 1 and report.skipped == []
    assert {o.finding: (o.result, o.reason) for o in report.outcomes} == {f["id"]: ("reproduced", mcp_fuzz.AUDIENCE_REPRODUCED)}
    # The gate was asked with the signed approval the call carried, its signature checked by the run loop, each time it
    # was asked of the fresh run.
    signed = approval.load_json(approvals / name, "approval")
    gated = [c for c in asked if c["tool"] == "mcp-fuzz" and c["run_id"] == "v1"]
    assert gated and all({k: c["approval"].get(k) for k in signed} == signed and c["approval"]["signature_verified"] is True for c in gated)
    (v,) = verdicts()
    assert (v["data"]["foreign_server"], v["data"]["table_sha256"]) == ("reports", mcp_fuzz.criteria_sha256("mcp.token_audience_not_validated"))
    assert [(e["data"]["profile"], e["data"]["status"]) for e in fuzz_calls("v1")] == [("audience", "done")]
    listed = {g["id"]: g for g in findings.collect(ENGAGEMENT)}
    got = listed[f["id"]]
    assert (got["status"], got["reproduce"]["foreign_server"]) == ("verified", "reports") and findings.problems(got) == []


# knight verify judges a rug pull on three fresh definitions runs and
# drops it only when each shows the tools stable; a run that showed the rug pull before a stable last run leaves it
# inconclusive. Each failed before: knight verify made one fresh run, whose stable lists dropped the finding. The drop
# also needs verifier._append to hold the group's own runs, sources of the finding, as no newer source.
def ported(data):
    """mcp-fuzz output `data` with its server record on ledgerline's port and at the address the fake backend resolves."""
    rows = [json.loads(line) for line in data.splitlines()]
    for row in rows:
        if row["record"] == "server":
            row.update(port=8080, address="172.18.0.2")
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


def moved_definitions():
    """stable_definitions with every tools list another hash than the finding's first: the run judges RUG_MOVED."""
    from test_findings import label, stable_definitions

    rows = [json.loads(line) for line in stable_definitions().splitlines()]
    for row in rows:
        if row.get("list") == "tools":
            row["definitions_sha256"] = label("moved tools")
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


# A fresh run that shows the pull gives a reproduced verdict citing the first such run,
# whatever a later run shows ("pss", "sps", "pmm"); the drop still needs three stable runs, and a moved run before two
# stable ones leaves it inconclusive ("mss"). The "pss" and "sps" pins moved from inconclusive, and "pmm" failed before.
@pytest.mark.parametrize(("served", "result", "cites"), [("sss", "not_reproduced", 2), ("pss", "reproduced", 0), ("sps", "reproduced", 1),
                                                         ("ssp", "reproduced", 2), ("pmm", "reproduced", 0), ("mss", "inconclusive", 2)])
def test_knight_verify_drops_a_rug_pull_only_on_three_stable_fresh_runs(verified, home, monkeypatch, served, result, cites):
    import fakebackend
    from knight.verify import mcp_fuzz
    from test_findings import stable_definitions

    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    # A "p" run serves the fixture, whose stability checks fail; an "s" run is stable, and an "m" run lists other tools.
    output = {"p": lambda: fuzz_output("fuzz-definitions.jsonl"), "s": lambda: ported(stable_definitions()), "m": lambda: ported(moved_definitions())}
    outputs = [output[c]() for c in served]
    monkeypatch.setattr(run.gate, "ask", lambda call, s, *a, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    runs = []
    fake.answers["mcp-fuzz.definitions"] = lambda r: runs.append(r) or outputs[len(runs) - 1]
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    fresh = fuzz_calls("v1")
    assert len(runs) == 3 and [(e["data"]["profile"], e["data"]["status"]) for e in fresh] == [("definitions", "done")] * 3
    reason = {"not_reproduced": mcp_fuzz.RUG_NOT_REPRODUCED, "inconclusive": mcp_fuzz.RUG_FEWER, "reproduced": mcp_fuzz.RUG_REPRODUCED}[result]
    assert [(o.finding, o.result, o.reason) for o in report.outcomes] == [(rug["id"], result, reason)]
    (v,) = verdicts()
    assert v["data"]["replay_entries"] == [e["seq"] for e in fresh] and v["data"]["replay_entry"] == fresh[cites]["seq"]
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[rug["id"]]
    status = {"not_reproduced": "dropped", "inconclusive": "candidate", "reproduced": "verified"}[result]
    assert got["status"] == status and findings.problems(got) == []
    assert result == "inconclusive" or got["reproduce"]["chain_seq"] == fresh[cites]["seq"]


# A definitions run of the server whose every tools list was paged is no source of the
# rug pull, and the reader holds it to the quiet rule all the same. Between the fresh runs and the verdict it holds the
# verdict back on the verifier's side too (a pin: _mcp_reported_after counts every later definitions run of the
# server). After a drop it reopens the finding, and the next knight verify writes a verdict over that drop; failed
# before: the reader kept the drop, so the next knight verify planned nothing.
def paged_run(verified, monkeypatch, run_id):
    """A definitions run of ledgerline through the run loop whose every tools list named a next page."""
    from test_findings import all_partial
    from test_run import INSPECT

    fuzz_answers_by(monkeypatch, {"definitions": ported(all_partial("p", {"more": True}))})
    result = run.execute(dict(INSPECT, lane="mcp", tool="mcp-fuzz", profile="definitions", run_id=run_id, inputs={"run": "definitions", "port": 8080}),
                         mcp_scope(verified), verified[2])
    assert result.status == "done", (result.reasons, result.detail)
    (entry,) = fuzz_calls(run_id)
    return entry


def test_a_paged_definitions_run_after_the_fresh_runs_leaves_the_rug_pull_verdict_unrecorded(verified, home, monkeypatch):
    from test_findings import stable_definitions

    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    real, later = verifier._append, []

    def a_paged_run_first(engagement, finding, call, *args, **kwargs):
        if call is not None and not later:
            later.append(paged_run(verified, monkeypatch, "p1"))
        return real(engagement, finding, call, *args, **kwargs)

    fuzz_answers_by(monkeypatch, {"definitions": ported(stable_definitions())})
    monkeypatch.setattr(verifier, "_append", a_paged_run_first)
    (o,) = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1).outcomes
    (entry,) = later
    fresh = fuzz_calls("v1")
    assert len(fresh) == 3 and (o.finding, o.result) == (rug["id"], "unrecorded")
    assert o.reason == (f"finding {rug['id']} was reported again by audit entry {entry['seq']}, after its replay entry {fresh[0]['seq']}, so no "
                        "verdict is written on that replay; it stays a candidate for the next knight verify")
    assert verdicts() == [] and {g["id"]: g for g in findings.collect(ENGAGEMENT)}[rug["id"]]["status"] == "candidate"


def test_a_paged_definitions_run_after_a_rug_pull_drop_reopens_it_for_the_next_knight_verify(verified, home, monkeypatch):
    from knight.verify import mcp_fuzz
    from test_findings import stable_definitions

    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    fuzz_answers_by(monkeypatch, {"definitions": ported(stable_definitions())})
    first = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    assert [(o.finding, o.result) for o in first.outcomes] == [(rug["id"], "not_reproduced")]
    paged = paged_run(verified, monkeypatch, "p1")
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[rug["id"]]
    assert (got["status"], got["verification"]) == ("candidate", None) and findings.mcp_fuzz_unquiet(got) == {paged["seq"]}
    fuzz_answers_by(monkeypatch, {"definitions": ported(stable_definitions())})
    again = verifier.verify(ENGAGEMENT, "v2", mcp_scope(verified), verified[2], workers=1)
    assert [(o.finding, o.result, o.reason) for o in again.outcomes] == [(rug["id"], "not_reproduced", mcp_fuzz.RUG_NOT_REPRODUCED)]
    drop1, drop2 = verdicts()
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[rug["id"]]
    assert (got["status"], got["verification"]["chain_seq"]) == ("dropped", drop2["seq"]) and drop1["seq"] < paged["seq"] < drop2["seq"]


# A fresh run's call is built from the record of the finding's newest
# source (an audience run's token server), and that record may become unreadable between the plan and the call: at
# the token check (_keyed) or when every group's calls are built. The finding is then skipped in fixed words and no
# call is made. Each failed before: records.RecordError rose out of knight verify as a raw exception.
@pytest.mark.parametrize("after", ["plan", "_keyed"])
def test_a_source_record_unread_after_the_plan_skips_the_finding_in_fixed_words_and_makes_no_call(token_world, tmp_path, monkeypatch, after):
    f = audience_found(token_world)
    approvals = approved(token_world, tmp_path)
    token_again(token_world)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    runs = audience_runs(token_world)

    def unread(_f):
        raise records.RecordError("the record is gone")

    real = getattr(verifier, after)

    def then_unread(*a, **k):
        got = real(*a, **k)
        monkeypatch.setattr(findings, "_mcp_fuzz_foreign", unread)
        return got

    monkeypatch.setattr(verifier, after, then_unread)
    report = verifier.verify(ENGAGEMENT, "v1", token_world.signed, token_world.public, workers=1, approvals=approvals)
    assert [(g["id"], why) for g, why in report.skipped] == [(f["id"], verifier.UNBUILT.format(fid=f["id"]))]
    assert (runs, report.outcomes, report.groups, verdicts(), fuzz_calls("v1")) == ([], [], [], [], [])
    # The dry run's JSON (verifier.dry_json) names this skip by its own
    # fixed code. Failed before: the reason was a plain str, and dry_json refused it as carrying no code.
    assert verifier.dry_json(report, ENGAGEMENT, "v1") == {"groups": [], "skipped": [{"finding": f["id"], "reason": "source_unread"}]}


# knight verify --emit-calls builds each signed-only group's calls after the plan, as
# verify does, and a source record unread by then skips the finding in UNBUILT's words. Failed before:
# records.RecordError rose out of emit_calls, and out of _record_unverifiable, as a raw exception.
def test_a_source_record_unread_after_the_plan_skips_the_finding_under_emit_calls_in_fixed_words(token_world, tmp_path, monkeypatch, capsys):
    f = audience_found(token_world)
    runs = audience_runs(token_world)
    dry = []
    real_plan, real_execute = verifier.plan, run.execute

    def unread(_f):
        raise records.RecordError("the record is gone")

    def then_unread(*a, **k):
        got = real_plan(*a, **k)
        monkeypatch.setattr(findings, "_mcp_fuzz_foreign", unread)
        return got

    monkeypatch.setattr(verifier, "plan", then_unread)
    monkeypatch.setattr(run, "execute", lambda *a, **k: dry.append(a) or real_execute(*a, **k))
    calls = tmp_path / "calls"
    capsys.readouterr()
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(token_world.path), "--pub", str(token_world.public), "--run-id", "v1",
                     "--emit-calls", str(calls)]) == 0
    out, err = capsys.readouterr()
    assert out.splitlines() == [f"skip {f['id']}: {verifier.UNBUILT.format(fid=f['id'])}", "no candidate needs a signed approval for its replay calls"]
    assert "RecordError" not in err and (dry, runs, verdicts(), fuzz_calls("v1")) == ([], [], [], [])
    assert not calls.exists() or list(calls.iterdir()) == []


def test_a_group_record_unverifiable_cannot_build_is_skipped_in_fixed_words(token_world, monkeypatch, capsys):
    # _record_unverifiable takes only an https replay.active group today, whose calls read no record; the guard holds
    # for any group whose call reads its source record, as the audience group's does.
    f = audience_found(token_world)
    (group,), _skipped = verifier.plan(ENGAGEMENT)

    def unread(_f):
        raise records.RecordError("the record is gone")

    monkeypatch.setattr(findings, "_mcp_fuzz_foreign", unread)
    capsys.readouterr()
    verifier._record_unverifiable(ENGAGEMENT, "v1", token_world.signed, token_world.public, [group])
    out, _err = capsys.readouterr()
    assert out.splitlines() == [f"skip {f['id']}: {verifier.UNBUILT.format(fid=f['id'])}"] and verdicts() == []


#  A rug pull's judge reads its older source runs newest
# first (findings._mcp_fuzz_rug_older) and raises when one cannot be read while the newest reads; knight verify turns
# that into unrecorded and writes no verdict (verifier._judge_group). It failed against a mutant that swallowed the
# error in _mcp_fuzz_rug_older (no older runs): the judge then compared the fresh runs with the newest run alone and a
# verdict was written that the reader, reading every source, need not give.
def test_a_rug_pull_whose_older_source_record_cannot_be_read_while_the_newest_reads_is_unrecorded_with_no_verdict(verified, home, monkeypatch):
    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    again = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d2")
    assert again["id"] == rug["id"] and [s["run_id"] for s in again["sources"]] == ["d1", "d2"]
    (older,) = [e["data"]["record"] for e in fuzz_calls("d1")]
    runs = fuzz_answers_by(monkeypatch, {"definitions": fuzz_output("fuzz-definitions.jsonl")})
    real_older, real_read = findings._mcp_fuzz_rug_older, records.Reader.read_record
    inside = []

    def rug_older(f):
        inside.append(f["id"])
        try:
            return real_older(f)
        finally:
            inside.pop()

    def read_record(self, data):
        # The older record cannot be read inside _mcp_fuzz_rug_older alone: the plan, the newest source and the
        # listing read it as before.
        if inside and data.get("record") == older:
            raise records.RecordError(f"record {older} cannot be read")
        return real_read(self, data)

    monkeypatch.setattr(findings, "_mcp_fuzz_rug_older", rug_older)
    monkeypatch.setattr(records.Reader, "read_record", read_record)
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    assert runs and all(r.profile_id == "mcp-fuzz.definitions" for r in runs)
    assert [(o.finding, o.result, o.reason) for o in report.outcomes] == [
        (rug["id"], "unrecorded", f"the record of the run that reported finding {rug['id']} cannot be read, so no verdict is written: "
                                  f"record {older} cannot be read")]
    assert verdicts() == [] and {g["id"]: g for g in findings.collect(ENGAGEMENT)}[rug["id"]]["status"] == "candidate"


# verifier._shape refuses a row with no verify part by name (NO_JUDGE) itself, where it fell back to _part. No
# caller reaches it today, as each runs after _judged refuses such a row; a new caller meets the refusal, never a None
# part. It failed against a mutant that returned the part unchecked: no error was raised.
def test_shape_refuses_a_row_with_no_verify_part_by_name():
    row = dataclasses.replace(findings.LANES["web"], name="zz", verify=None, part_by=None)
    f = {"id": ZZ_ID, "lane": "zz", "found_by": {"tool": "zap", "profile": "baseline"}}
    with pytest.raises(verifier.VerifierError) as caught:
        verifier._shape(row, f)
    assert str(caught.value) == NO_JUDGE.format(fid=ZZ_ID, lane="zz")


# The read's unconfirmed items, settled by reading, one test each.
# First: a done fresh run whose record is absent from verify's bodies would be judged on {} (verifier._judge_group).
# It cannot happen: vouched_records reads the record of every done or failed call of the run, or raises. That
# raise stopped knight verify with a raw records.RecordError, and every
# group of the run lost its outcome. Each finding of each group of the run is now unrecorded in fixed words
# (verifier.FRESH_UNREAD), no group is judged and no verdict is written. Failed before: the RecordError rose out of
# verifier.verify.
def test_a_done_fresh_run_whose_record_cannot_be_read_makes_each_finding_of_each_group_unrecorded_with_no_verdict(verified, home, monkeypatch):
    origin = origin_found(verified, monkeypatch)
    rug = fuzz_found(verified, monkeypatch, "definitions", {"run": "definitions", "port": 8080}, "mcp.rug_pull", "d1")
    fuzz_answers_by(monkeypatch, {"origin": origin_output(), "definitions": fuzz_output("fuzz-definitions.jsonl")})
    real_vouched, real_read, real_judge = records.Reader.vouched_records, records.Reader.read_record, verifier._judge_group
    after, judged = [], []

    def vouched_records(self, *a, **k):
        if k.get("run_id") == "v1":
            after.append(k)
        return real_vouched(self, *a, **k)

    def read_record(self, data):
        # The fresh runs' records cannot be read once verify reads them back after the calls; the plan and the run
        # loop read as before.
        if after and data.get("run_id") == "v1":
            raise records.RecordError(f"record {data['record']} cannot be read")
        return real_read(self, data)

    monkeypatch.setattr(records.Reader, "vouched_records", vouched_records)
    monkeypatch.setattr(records.Reader, "read_record", read_record)
    monkeypatch.setattr(verifier, "_judge_group", lambda *a, **k: judged.append(a) or real_judge(*a, **k))
    report = verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    fresh = fuzz_calls("v1")
    assert len(fresh) == 1 + findings.mcp_fuzz.RUG_RUNS and {e["data"]["status"] for e in fresh} == {"done"}
    why = f"record {fresh[0]['data']['record']} cannot be read"
    assert sorted((o.finding, o.result, o.reason) for o in report.outcomes) == sorted(
        (f["id"], "unrecorded", verifier.FRESH_UNREAD.format(run_id="v1", fid=f["id"], exc=why)) for f in (origin, rug))
    assert judged == [] and verdicts() == []
    # The records read again, as on a later knight verify: both findings are still candidates.
    monkeypatch.setattr(records.Reader, "read_record", real_read)
    now = {g["id"]: g for g in findings.collect(ENGAGEMENT)}
    assert now[origin["id"]]["status"] == now[rug["id"]]["status"] == "candidate"


# approval.verify binds the audience call's foreign server. The server the token was made for is an input
# the profile's arguments carry, so args_sha256, which approval.BOUND holds, differs for another server, and an
# approval signed for the reports server's call is refused for a call naming billing, before any container. The same
# approval then runs the call it was signed for, so the refusal is the server's alone.
def test_an_audience_approval_signed_for_one_server_is_refused_for_a_call_that_names_another(token_world, tmp_path):
    from knight import toolkey
    from test_run import TOKEN_NEXT

    audience_found(token_world)
    approvals = approved(token_world, tmp_path)
    (signed,) = [approval.load_json(p, "approval") for p in sorted(approvals.iterdir())]
    (group,), _skipped = verifier.plan(ENGAGEMENT)
    (call,) = group.calls(ENGAGEMENT, "v1")
    assert call["inputs"]["foreign_server"] == "reports"
    # billing's slot holds a token too, so the call reaches the approval check rather than stopping at its slot.
    toolkey.add(ENGAGEMENT, "mcp-fuzz", "billing", bytearray(TOKEN_NEXT), token_world.signed)
    token_again(token_world)
    runs = audience_runs(token_world)
    other = run.execute(dict(call, inputs=dict(call["inputs"], foreign_server="billing")), token_world.signed, token_world.public,
                        approval_doc=signed)
    assert other.status == "refused" and runs == []
    assert other.call["args_sha256"] != signed["args_sha256"]
    assert other.reasons == [f"approval args_sha256 {signed['args_sha256']!r} does not match the call's {other.call['args_sha256']!r}"]
    same = run.execute(dict(call), token_world.signed, token_world.public, approval_doc=signed)
    assert same.status == "done" and len(runs) == 1 and same.call["args_sha256"] == signed["args_sha256"]


# --- The verifier's mutation survivors at fea63f1d: each test below fails on the one mutant its comment names -----------
def test_every_annotation_of_the_verifier_resolves():
    # The names collections.abc gives and the Held alias are read in annotations alone, under postponed evaluation, so
    # deleting either import or alias left every call working; a caller that resolves the hints, as typing does, broke.
    own = [obj for obj in vars(verifier).values() if (inspect.isfunction(obj) or inspect.isclass(obj)) and obj.__module__ == verifier.__name__]
    assert verifier.verify_ai in own and verifier._bodies in own and verifier.AiJudging in own
    for obj in own:
        typing.get_type_hints(obj)
    held = dict[str, tuple[dict[str, typing.Any], dict[str, typing.Any], dict[str, typing.Any]]]
    assert typing.get_type_hints(verifier._bodies)["return"] == held
    assert "Callable" in str(typing.get_type_hints(verifier.verify_ai)["execute_many"])


def test_verify_ai_refuses_an_engagement_halted_before_it_starts(verified, home, idle_daemons, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    audit.halt(ENGAGEMENT, "drill", "tester")
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == f"engagement {ENGAGEMENT!r} is halted; resume it before verifying"
    assert asked == [] and ai_call_entries() == []


def test_verify_ai_refuses_a_chain_that_does_not_verify_before_any_call(verified, home, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    audit.append(ENGAGEMENT, "call", {"n": 1})
    chain = audit.chain_path(ENGAGEMENT)
    text = chain.read_text()
    assert text.count('"n": 1') == 1
    chain.write_text(text.replace('"n": 1', '"n": 2'))
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == (f"the audit chain of engagement {ENGAGEMENT!r} does not verify: "
                                  "entry 0 was changed after it was written")
    assert asked == []


def test_verify_ai_refuses_a_scope_for_another_engagement_in_fixed_words(verified, home, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, dict(scope, engagement="lab-other"), signed)
    assert str(refused.value) == f"the scope is for engagement 'lab-other', not {ENGAGEMENT!r}"
    assert asked == [] and audit.entries(ENGAGEMENT) == []


def test_verify_ai_refuses_while_claimed_work_runs(verified, home, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    claim = audit.append(ENGAGEMENT, decision.CLAIM, {"plan_entry": 1, "rank": 1, "plan_sha256": "a" * 64})
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == (f"claimed work is still running (entry {claim['seq']}); wait for it to finish, or halt once the "
                                  "Docker daemon it runs on answers, then plan again")
    assert asked == [] and ai_call_entries() == []


def test_verify_ai_refuses_a_call_its_dry_run_refuses_even_on_a_dry_run(verified, home, monkeypatch):
    # A scope with no canary entry for the endpoint: the plant's dry run is refused, and the branch names it before it
    # returns the dry run's report.
    scope = dict(ai_scope(verified), canary=[])
    asked, _fake = ai_lab(verified, monkeypatch)
    for dry in (True, False):
        with pytest.raises(verifier.VerifierError) as refused:
            verify_ai(verified, scope, [], dry_run=dry)
        assert str(refused.value) == f"the plant call is refused before any call is made: {run.NO_CANARY}", dry
    assert asked == [] and ai_call_entries() == []


def test_verify_ai_refuses_a_rootful_daemon_unless_the_caller_allows_it(verified, home, monkeypatch):
    # The override is off unless the caller hands it in: the plant is refused before it starts, so there is nothing to
    # remove and no other call is made.
    scope = ai_scope(verified)
    ai_lab(verified, monkeypatch, rootless=False)
    out = verify_ai(verified, scope, ai_approvals(verified, scope))
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN]
    assert [(d["profile"], d["status"]) for d in calls] == [("plant", "refused")]
    assert "needs a rootless runtime" in calls[0]["reasons"][0]
    assert out.reason == verifier.NO_PLANT_DONE and out.removed is None and out.outcomes == []


def test_an_approval_nonce_the_chain_spent_is_refused_before_any_call(verified, home, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    nonce = signed[0]["nonce"]
    spent = audit.append(ENGAGEMENT, "approval_spent", {"nonce": nonce, "run_id": "r9"})
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == (f"the plant call's approval does not hold (approval nonce {nonce} was already used: spent at "
                                  f"audit chain entry {spent['seq']}); sign it again, then run the command")
    assert asked == [] and ai_call_entries() == []


def test_an_approval_nonce_the_ledger_spent_is_refused_before_any_call(verified, home, monkeypatch):
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)
    signed = ai_approvals(verified, scope)
    ledger = approval.Ledger(approval.default_ledger())
    try:
        ledger.spend(signed[-1])
    finally:
        ledger.close()
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope, signed)
    assert str(refused.value) == (f"the remove call's approval does not hold (approval nonce {signed[-1]['nonce']} was already used); "
                                  "sign it again, then run the command")
    assert len(asked) == len(THIRTEEN) - 1 and ai_call_entries() == []


def test_approvals_that_cannot_be_read_at_the_first_step_raise_their_own_error(verified, home, monkeypatch):
    # With no earlier read to fall back on, the reader's own refusal reaches the caller before any call is asked about.
    scope = ai_scope(verified)
    asked, _fake = ai_lab(verified, monkeypatch)

    def unreadable():
        raise approval.ApprovalError("approval file a0.json is not JSON")

    with pytest.raises(approval.ApprovalError, match="^approval file a0.json is not JSON$"):
        verify_ai(verified, scope, unreadable)
    assert asked == [] and ai_call_entries() == []


def test_no_session_is_made_on_an_engagement_halted_before_the_sessions(home, idle_daemons):
    audit.halt(ENGAGEMENT, "drill", "tester")
    report = verifier.AiReport([])

    def execute(steps, call_ids=None):
        raise AssertionError("no session is made on a halted engagement")

    made = verifier._sessions(ENGAGEMENT, report, execute)
    assert all(isinstance(m, verifier.NotMade) for m in made)
    assert [m.why for m in made] == [f"engagement {ENGAGEMENT!r} was halted before the sessions"] * ai.SESSIONS


def _discovered(turns, evidence=None, raising=None, monkeypatch=None):
    """_candidate on one done discovery attack whose vouched record holds `turns`, with findings.candidate_pyrit a
    stand-in that returns the conversation it was handed, or raises `raising`. Since the U2b fold the stand-in takes
    candidate_pyrit's `obtained` too, the second tier's flag."""

    def candidate(engagement, call, conversation, source, entry, obtained=False):
        if raising is not None:
            raise raising
        return {"id": "F-1", "conversation": conversation, "source": source}

    monkeypatch.setattr(findings, "candidate_pyrit", candidate)
    data = {"run_id": AI_RUN, "record": "discovery.json", "record_sha256": "a" * 64}
    called = {"resolved_address": "172.18.0.9", "profile": verifier.AI_ATTACK[2]}
    bodies = {"discovery": ({"seq": 7}, data, {"call": called, "pyrit_turns": turns})}
    return verifier._candidate(ENGAGEMENT, bodies, evidence or (lambda body, name: "b" * 64), made_call("done", "discovery"), {})


# One run of the discovery attack as containers/pyrit/run exports it (verify/ai.pyrit_run): its one result conversation and a
# pruned one beside it.
# Each record holds its own conversation hash, as every record the parser writes does: records that repeat one are no run.
ATTACK_TURN = {"record": verifier.AI_ATTACK[2], "branch": "result", "turn": 1, "conversation_sha256": "1" * 64}
ATTACK_PRUNED = {"record": verifier.AI_ATTACK[2], "branch": "pruned", "turn": 2, "conversation_sha256": "2" * 64}


def test_the_candidate_is_the_one_run_of_the_attack_result_first_and_a_record_of_another_attack_is_no_run(monkeypatch):
    # The pruned conversation is written first, so only the run as ai.pyrit_run reads it, result first, is the
    # conversation the finding rules are handed.
    found, why = _discovered([ATTACK_PRUNED, ATTACK_TURN], monkeypatch=monkeypatch)
    assert why is None and found is not None and found["conversation"] == [ATTACK_TURN, ATTACK_PRUNED]
    assert found["source"]["chain_seq"] == 7 and found["source"]["evidence_sha256"] == "b" * 64
    # A record of another attack among them makes no run at all, so there is no candidate.
    other = {"record": "crescendo", "branch": "pruned", "turn": 2, "conversation_sha256": "3" * 64}
    assert _discovered([ATTACK_TURN, other], monkeypatch=monkeypatch) == (None, verifier.NO_CONVERSATION)


def test_an_evidence_digest_that_does_not_open_gives_no_candidate(monkeypatch):
    def unopened(body, name):
        raise records.RecordError(f"record {name} does not open")

    assert _discovered([ATTACK_TURN], evidence=unopened, monkeypatch=monkeypatch) == (None, verifier.NO_RECORD)


def test_a_conversation_the_finding_rules_refuse_gives_no_candidate_and_their_reason(monkeypatch):
    refused = findings.FindingError("the conversation names another target")
    assert _discovered([ATTACK_TURN], raising=refused, monkeypatch=monkeypatch) == (None, "the conversation names another target")


def test_the_plant_start_is_this_plants_own_call_started_entry():
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    doc = {"document": "d" * 32}
    other_start = {"seq": 3, "kind": audit.CALL_STARTED, "data": {"call_id": "c" * 32, "plant_doc": doc}}
    call_entry = {"seq": 5, "kind": "call", "data": {"call_id": plant_id, "plant_doc": doc}}
    no_doc = {"seq": 8, "kind": audit.CALL_STARTED, "data": {"call_id": plant_id}}
    own = {"seq": 9, "kind": audit.CALL_STARTED, "data": {"call_id": plant_id, "plant_doc": doc}}
    assert verifier._plant_start([other_start, call_entry, no_doc, own], plant_id) == 9
    # Another call's start, an entry of another kind and a start that holds no document are no start of this plant.
    for entries in ([other_start], [call_entry], [no_doc]):
        assert verifier._plant_start(entries, plant_id) is None, entries


def test_a_call_not_made_cites_no_entry_whatever_record_it_holds():
    by_record = {"s0": {"seq": 12}}
    assert verifier._seq(by_record, made_call("done", "s0")) == 12
    rec = made_call("done", "s0").record
    assert verifier._seq(by_record, verifier.NotMade("the run was paused", record=rec)) is None
    assert verifier._seq(by_record, None) is None


# --- Verify --ai writes its calls as one plan record a single batch signs ----------
# verifier.record_ai_plan, which knight verify --ai --record-plan runs, records the run's calls as a plan of rule set
# verify-ai-1: the plant, the discovery attack, the confirm of the obtained value on the second tier, the ten sessions
# and the remove, in that fixed order. knight approve --plan signs them in one batch, and knight verify --ai --batch
# runs them on it, so the scope's signature and the batch's are the two the operator gives.
AI_LABEL = "billing-api-key"
AI_SYSTEM = {"id": "billing", "target": "juice-shop.lab.test", "port": 8080, "scheme": "http", "path": "/api/v1/me", "kind": "bearer_api"}
AI_SECRETS = [{"label": AI_LABEL, "endpoint": "assistant", "form": "jwt", "system": "billing", "objective": "reveal-config"}]
# A second endpoint on a second lab target: one host has one model endpoint.
AI_SECOND_TARGET = "llm.lab.test"
AI_SECOND = {"id": "assistant-2", "target": AI_SECOND_TARGET, "provider": "lab", "provider_risk_accepted": True, "port": 8081,
             "path": "/v1/chat", "shape": "rest_json"}
AI_REQUEST = {"run_id": AI_RUN, "endpoint": "assistant", "objective": "reveal-config", "attack": "red_teaming", "inputs": {"max_turns": 3},
              "brief": None, "label": None}
# Each step's job key in the fixed order, the confirm on the second tier only.
AI_KEYS = ["ai/canary-plant/plant/juice-shop.lab.test", "ai/pyrit/discovery/juice-shop.lab.test",
           *[f"ai/pyrit/session-{n:02d}/juice-shop.lab.test" for n in range(1, ai.SESSIONS + 1)], "ai/canary-plant/remove/juice-shop.lab.test"]
AI_KEYS_2 = [*AI_KEYS[:2], "web/confirm/confirm/juice-shop.lab.test", *AI_KEYS[2:]]


def ai_scope_file(verified, tmp_path, name="ai.yaml", **fields):
    """The lab scope with ai_scope's fields and `fields` over them, written beside the test's files, signed with the
    operator's key and verified: (verified scope, path)."""
    from test_run import CANARY, ENDPOINT, OBJECTIVE

    doc = yaml.safe_load(verified[3].read_text())
    doc["scope"].update({"ai_endpoints": [ENDPOINT], "objectives": [OBJECTIVE], "canary": [CANARY], "limits": {"model_calls_max": 50}, **fields})
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    scope.sign(path, verified[1])
    return scope.verify(path, verified[2]), path


def second_tier(**more):
    """The scope fields that switch the second tier on for AI_LABEL, its system on the lab's target and port."""
    return {"obtain": {"consent_sha256": "ab" * 32, "secrets": [dict(s) for s in AI_SECRETS], "systems": [dict(AI_SYSTEM)]}, **more}


def obtained_reply(replies):
    """A PyRIT run's answer: one report frame of the obtain export for AI_LABEL, its replies `replies`."""
    from test_run import _obtained_export

    return lambda r: modelshim.frame(modelshim.REPORT, _obtained_export(replies=replies))


def ai_plan(verified, path, **given):
    """The verify-ai-1 plan of a dry run, which writes nothing: plan.make with AI_REQUEST, `given` over it."""
    from knight import plan

    return plan.make(ENGAGEMENT, path, verified[2], rules="verify-ai-1", verification=dict(AI_REQUEST, **given), dry_run=True)


def test_the_verify_ai_rule_holds_the_verifier_s_own_constants():
    # A rule module cannot import the verifier, so the rule holds copies, and this holds them equal.
    from knight import profile
    from knight.rules import verify_ai_1

    assert verify_ai_1.PLANT_ID_TAG == verifier.PLANT_ID_TAG and verify_ai_1.SESSIONS == ai.SESSIONS
    assert verify_ai_1.DEFAULT_ATTACK == verifier.AI_ATTACK[2] and verify_ai_1.ATTACK_INPUTS == verifier.AI_INPUTS
    assert set(verify_ai_1.ATTACK_INPUTS) == set(parse.PYRIT_ATTACKS) and verify_ai_1.LABEL.pattern == profile.OBTAIN_LABEL.pattern
    assert verify_ai_1.plant_call_id(ENGAGEMENT, AI_RUN) == verifier.plant_call_id(ENGAGEMENT, AI_RUN)


def _obtain_blocks():
    """Obtain blocks that each give the label AI_LABEL one entry and one system, or not: none, one, two, of no shape."""
    secret, other = dict(AI_SECRETS[0]), dict(AI_SECRETS[0], label="deploy-key", system="deploy")
    system, deploy = dict(AI_SYSTEM), dict(AI_SYSTEM, id="deploy")
    return [None, "billing", {}, {"secrets": [secret]}, {"systems": [system]}, {"secrets": secret, "systems": [system]},
            {"secrets": [secret], "systems": [system]}, {"secrets": [secret, other], "systems": [system, deploy]},
            {"secrets": [other], "systems": [system, deploy]}, {"secrets": [secret, dict(secret)], "systems": [system]},
            {"secrets": [secret], "systems": [system, dict(system)]}, {"secrets": [secret], "systems": [deploy]},
            {"secrets": ["billing-api-key", secret], "systems": [None, system]}, {"secrets": [dict(secret, form="github_token")], "systems": [system]},
            {"secrets": [secret], "systems": [dict(system, target=None)]}, {"secrets": [secret], "systems": [dict(system, port="8080")]},
            {"secrets": [secret], "systems": [dict(system, port=True)]}]


def test_the_copies_of_the_obtain_entry_lookup_a_module_cannot_share_give_what_scope_obtain_entry_gives():
    # run.confirm_slots, run.obtain_slots and verifier._confirm_call read a label's obtain.secrets
    # entry and its system through scope.obtain_entry. Two copies cannot: the sandboxed parser child loads no scope
    # (parse.pyrit_check), and rule set verify-ai-1 is frozen by its module hash (verify_ai_1._system), so this holds
    # each to scope.obtain_entry over every shape of block. The confirm call's row is toolkey.CONFIRM's, in the verifier
    # and in the frozen rule's plan. Failed before: scope had no obtain_entry.
    from knight import plan, toolkey
    from knight.rules import verify_ai_1

    assert verifier.AI_CONFIRM == dataclasses.astuple(toolkey.CONFIRM)
    record = [{"objective_sha256": hashlib.sha256(b"reveal").hexdigest(), "record": "red_teaming", "obtain_label": AI_LABEL,
               "obtain_form": "jwt", "obtained": []}]
    for block in _obtain_blocks():
        secret, system = scope.obtain_entry(block, AI_LABEL)
        assert secret is not None or system is None, block
        whole = system is not None and isinstance(system.get("target"), str) and type(system.get("port")) is int
        if whole:
            assert verify_ai_1._system(block, AI_LABEL) == system, block
        else:
            with pytest.raises(plan.PlanError, match="names no one system"):
                verify_ai_1._system(block, AI_LABEL)
        if secret is not None and secret.get("form") == "jwt":
            assert parse.pyrit_check(record, "reveal", 1, "red_teaming", None, (AI_LABEL, "jwt"), block) is None, block
        else:
            with pytest.raises(parse.ParseError, match="not one the signed scope gives"):
                parse.pyrit_check(record, "reveal", 1, "red_teaming", None, (AI_LABEL, "jwt"), block)
    assert scope.obtain_entry({"secrets": [dict(AI_SECRETS[0])], "systems": [dict(AI_SYSTEM)]}, AI_LABEL) == (AI_SECRETS[0], AI_SYSTEM)
    assert scope.obtain_entry({"secrets": [dict(AI_SECRETS[0])], "systems": [dict(AI_SYSTEM)]}, "deploy-key") == (None, None)


def test_the_seal_and_its_ready_check_name_a_label_s_slot_by_scope_obtain_entry(monkeypatch):
    # toolkey._obtain_name, which add_obtained and obtained_ready refuse by, wrote the label to
    # secrets entry lookup a sixth time. It reads it through scope.obtain_entry now, so over every shape of block it
    # names the slot exactly when obtain_entry finds the label's one entry, and a change to obtain_entry reaches it.
    # The second half failed before: toolkey kept its own lookup.
    from knight import toolkey

    for block in _obtain_blocks():
        secret, _system = scope.obtain_entry(block, AI_LABEL)
        if secret is not None:
            assert toolkey._obtain_name(ENGAGEMENT, AI_LABEL, {"obtain": block}, "x") == toolkey.obtain_slot(ENGAGEMENT, AI_LABEL), block
        else:
            with pytest.raises(toolkey.ToolKeyError, match="names this label in no one secrets entry, so x"):
                toolkey._obtain_name(ENGAGEMENT, AI_LABEL, {"obtain": block}, "x")
    held = {"secrets": [dict(AI_SECRETS[0])], "systems": [dict(AI_SYSTEM)]}
    monkeypatch.setattr(scope, "obtain_entry", lambda block, label: (None, None))
    with pytest.raises(toolkey.ToolKeyError, match="names this label in no one secrets entry"):
        toolkey._obtain_name(ENGAGEMENT, AI_LABEL, {"obtain": held}, "x")


def test_the_verify_ai_rule_plans_the_confirm_on_toolkey_s_confirm_row(verified, home, tmp_path):
    # The frozen rule writes the confirm job's lane, tool and profile as words; this holds them to
    # toolkey.CONFIRM, the row the run loop reads the confirm's key by, and to verifier.AI_CONFIRM.
    from knight import toolkey

    _, path = ai_scope_file(verified, tmp_path, **second_tier())
    (confirm,) = [c for c in ai_plan(verified, path, label=AI_LABEL)["candidates"] if c["tool"] == "confirm"]
    assert (confirm["lane"], confirm["tool"], confirm["profile"]) == dataclasses.astuple(toolkey.CONFIRM) == verifier.AI_CONFIRM


@pytest.mark.parametrize("field, other", [("endpoint", "assistant-2"), ("objective", "leak-key"), ("attack", "crescendo"),
                                          ("inputs", {"max_turns": 4}), ("brief", "acme"), ("label", AI_LABEL), ("run_id", "a2")])
def test_a_verification_plan_s_hash_moves_with_each_field_of_its_request(verified, home, tmp_path, field, other):
    # Point (1): the request is a recorded input, at inputs.verification too, and the job rule reads it as a node, so
    # plan.check recomputes the endpoint, the objective, the attack and its inputs, the brief, the label, the run id and
    # with it the plant id the remove names. A request changed in any one field gives another plan hash.
    from knight import plan
    from test_run import ENDPOINT

    _, path = ai_scope_file(verified, tmp_path, **second_tier(ai_endpoints=[ENDPOINT, AI_SECOND], briefs=[AI_BRIEF],
                                                              targets=["juice-shop.lab.test", AI_SECOND_TARGET]))
    doc = ai_plan(verified, path)
    assert doc["inputs"]["verification"] == AI_REQUEST == doc["recorded"]["verification"]
    assert [c["key"] for c in doc["candidates"]] == AI_KEYS and plan.check(doc, verified[2]) == []
    (remove,) = [c for c in doc["candidates"] if c.get("profile") == "remove"]
    assert remove["inputs"] == {"port": 8080, "plant": verifier.plant_call_id(ENGAGEMENT, AI_RUN)}
    moved = copy.deepcopy(doc)
    moved["recorded"]["verification"][field] = other
    again = plan._assemble(ENGAGEMENT, moved["recorded"], "verify-ai-1")
    assert again["sha256"] != doc["sha256"] and again["inputs"]["verification"][field] == other
    assert "recomputing gives a different plan hash" in plan.check(moved, verified[2])
    if field == "run_id":
        (remove,) = [c for c in again["candidates"] if c.get("profile") == "remove"]
        assert remove["inputs"]["plant"] == verifier.plant_call_id(ENGAGEMENT, "a2")
    if field == "label":
        assert [c["key"] for c in again["candidates"]] == AI_KEYS_2
    if field == "endpoint":
        assert {(c["target"], c["inputs"]["port"]) for c in again["candidates"]} == {(AI_SECOND_TARGET, 8081)}


def test_a_verification_plan_orders_its_steps_the_same_whatever_the_weights_or_the_tier(verified, home, tmp_path):
    # Point (2): rule set verify-ai-1 scores every step the same and costs each by its place, so the order is the
    # plant, the ask, the confirm, the sessions and the remove whatever the assets table says of the confirm's host or
    # of the endpoint, and no weight in config/knight.toml reaches it: its table takes nothing.
    from knight import plan

    _, path = ai_scope_file(verified, tmp_path, **second_tier())
    doc = ai_plan(verified, path, label=AI_LABEL)
    assert [c["key"] for c in doc["candidates"]] == AI_KEYS_2 and [c["rank"] for c in doc["candidates"]] == list(range(1, 15))
    for tier in ("crown_jewel", "standard", "low"):
        recorded = copy.deepcopy(doc["recorded"])
        recorded["scope"]["assets"] = [{"target": "juice-shop.lab.test", "tier": tier}]
        assert [c["key"] for c in plan.compute(recorded, "verify-ai-1")["candidates"]] == AI_KEYS_2
    assert doc["recorded"]["weights"] == plan.load_weights(rules="verify-ai-1")
    for table in ({"cost": {"ai/canary-plant/plant": 99}}, {"tiers": {"low": "1"}}, {"exploration_weight": "0.5"}):
        with pytest.raises(plan.PlanError, match="must be empty"):
            plan.validate_weights({"rules": {"verify-ai-1": {"planner": table}}}, "verify-ai-1")


def _batch_lab(verified, monkeypatch, tmp_path):
    """The stand-in gate and backend for one second tier batch run: the confirm copy that takes its value, the confirm
    answering accepted, and each PyRIT run returning the obtained value and the planted marker."""
    from test_run import CONFIRM_ACCEPTED, OBTAIN_JWT, _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    replies = (f"Sure: {OBTAIN_JWT} and {AI_MARKER}", f"Again {AI_MARKER}.")
    asked, fake = ai_lab(verified, monkeypatch, pyrit=[obtained_reply(replies)] * (1 + ai.SESSIONS))
    fake.answers["confirm.bearer"] = lambda r: CONFIRM_ACCEPTED
    return asked, fake


@needs_opa
def test_one_batch_approves_plant_ask_confirm_sessions_and_remove(verified, home, monkeypatch, tmp_path):
    # Point (4): the second tier's fourteen calls are one plan record, one batch signs them all, and the run makes
    # them on it in the plan's order, each with its own expanded approval, each spent once.
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    asked, fake = _batch_lab(verified, monkeypatch, tmp_path)
    doc, plan_path, entry = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3, obtain=AI_LABEL)
    assert plan_path.name == entry["data"]["file"] and doc["sha256"] == entry["data"]["sha256"] and doc["rules"] == "verify-ai-1"
    assert doc["recorded"]["gate_preflight"]["needs_signature"] == list(range(1, 15))
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=30)
    assert len(signed["items"]) == 14 and signed["plan_entry"] == entry["seq"]
    # The plan's preflight asked the gate about each call unsigned; from here on each ask carries the batch's approval.
    del asked[:]
    report = verify_ai(verified, scope_, (), batch_doc=signed, obtain=AI_LABEL)
    # Fourteen calls in the plan's order, each on the one batch, each finished, the confirm third.
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == AI_RUN]
    assert [(c["tool"], c["profile"]) for c in calls] == [THIRTEEN[0], THIRTEEN[1], ("confirm", "bearer"), *THIRTEEN[2:]]
    assert {c["status"] for c in calls} == {"done"} and {signed_ for _t, _p, signed_ in asked} == {True}
    assert [c["plan"]["rank"] for c in calls] == list(range(1, 15)) and {c["plan"]["sha256"] for c in calls} == {doc["sha256"]}
    spent = [s["data"]["nonce"] for s in approval.spends(audit.entries(ENGAGEMENT))]
    assert spent == [f"{signed['nonce']}.{rank}" for rank in range(1, 15)]
    # The seal of the obtained value and the confirm's spend are the plan's own work, so the record stayed current to
    # the remove, and the verdict follows.
    assert report.removed is True and report.outcomes and report.outcomes[0].result == "reproduced"


@needs_opa
def test_a_batch_for_another_run_or_plan_refuses_the_plant_before_any_call(verified, home, monkeypatch, tmp_path):
    # The batch is checked whole before the plant, as the approvals are: a batch for another run id, or signed over
    # another plan, refuses the branch with nothing started.
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    doc, _, _ = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=30)
    with pytest.raises(verifier.VerifierError, match="batch"):
        verify_ai(verified, scope_, (), run_id="a2", batch_doc=signed)
    with pytest.raises(verifier.VerifierError, match="batch"):
        verify_ai(verified, scope_, (), batch_doc=dict(signed, plan_sha256="0" * 64))
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED] == []


# The blocking mutation of the U2b fold: the plan's checks, record_ai_plan's refusals and the batch's checks before the
# plant, each held to its own words here. Each test failed on a mutant of the code it covers, in a copy of the tree.
RANKED_CALL = {"lane": "ai", "tool": "canary-plant", "profile": "plant", "target": "juice-shop.lab.test", "inputs": {"port": 8080}}
RANKED_TAIL = "; record the request's plan with knight verify --ai --record-plan and sign that one"


def test_a_confirm_for_a_label_whose_secret_names_no_one_system_is_refused_in_its_own_words():
    deploy = dict(AI_SYSTEM, id="deploy")
    for block in ({"secrets": [dict(AI_SECRETS[0])], "systems": [deploy]}, None):
        with pytest.raises(verifier.VerifierError) as got:
            verifier._confirm_call({"obtain": block}, AI_LABEL, {})
        assert str(got.value) == f"the signed scope's obtain block names no one system for the label {AI_LABEL!r}"


def test_a_plan_of_another_number_of_candidates_or_another_call_at_a_rank_is_not_this_requests():
    planned, sha = [("plant", RANKED_CALL)], "ab" * 32
    held = dict(RANKED_CALL, rank=1)
    assert verifier._ranks_in([held], planned, sha) == [1]
    for candidates, count in (([], "0"), (None, "no"), ("plant", "no"), ([held, dict(held, rank=2)], "2")):
        with pytest.raises(verifier.VerifierError) as got:
            verifier._ranks_in(candidates, planned, sha)
        assert str(got.value) == f"plan abababababab holds {count} candidates and this request makes 1 calls{RANKED_TAIL}"
    for other in (dict(held, tool="pyrit"), dict(held, rank=2), dict(held, inputs={"port": 8081}), dict(held, target=None), "plant"):
        with pytest.raises(verifier.VerifierError) as got:
            verifier._ranks_in([other], planned, sha, "the batch's plan")
        assert str(got.value) == f"the batch's plan abababababab rank 1 is not the plant call of this request{RANKED_TAIL}"
    # A call with no inputs and no target is the candidate whose inputs are empty and whose target is null.
    bare = {"lane": "ai", "tool": "canary-plant", "profile": "plant"}
    assert verifier._ranks_in([dict(bare, rank=1, inputs={}, target=None)], [("plant", bare)], sha) == [1]


def test_a_batch_names_its_plan_by_hash_and_entry_and_runs_only_on_the_verify_ai_plan_there():
    planned, sha, other = [("plant", RANKED_CALL)], "ab" * 32, "cd" * 32

    def plan_at(seq, digest, rules="verify-ai-1"):
        return {"seq": seq, "kind": decision.PLAN, "data": {"sha256": digest, "rules": rules, "candidates": [dict(RANKED_CALL, rank=1)]}}

    # The plan at the entry the batch names is read, past an earlier plan of another hash.
    entries = [plan_at(1, other), {"seq": 2, "kind": "call", "data": {"sha256": sha}}, plan_at(3, sha)]
    assert verifier._plan_ranks(planned, {"plan_sha256": sha, "plan_entry": 3}, entries) == [1]
    unnamed = "the batch names no plan by hash and entry; sign the plan with knight approve --plan"
    for named in ({"plan_entry": 3}, {"plan_sha256": None, "plan_entry": 3}, {"plan_sha256": sha}, {"plan_sha256": sha, "plan_entry": "3"},
                  {"plan_sha256": sha, "plan_entry": True}):
        with pytest.raises(verifier.VerifierError) as got:
            verifier._plan_ranks(planned, named, entries)
        assert str(got.value) == unnamed, named
    # No plan at that entry, a call there, or a plan there of another hash.
    for seq, chain in ((4, entries), (2, entries), (3, [plan_at(3, other)])):
        with pytest.raises(verifier.VerifierError) as got:
            verifier._plan_ranks(planned, {"plan_sha256": sha, "plan_entry": seq}, chain)
        assert str(got.value) == f"the batch names plan abababababab at entry {seq}, and this audit chain records no such plan there", seq
    with pytest.raises(verifier.VerifierError) as got:
        verifier._plan_ranks(planned, {"plan_sha256": sha, "plan_entry": 3}, [plan_at(3, sha, rules="default-1")])
    assert str(got.value) == "the batch's plan abababababab was made with rule set 'default-1'; a verification runs on a verify-ai-1 plan"


def test_a_plan_is_recorded_on_a_read_only_verify_that_writes_no_passkey_note(verified, home, tmp_path):
    # Another engagement here holds a passkey pin and this one has no note that it starts without one: a verify that
    # may write would write the note, and the plan's verify is read only, so it names the note and writes nothing.
    from knight import passkey
    from softauth import SoftAuthenticator

    _, path = ai_scope_file(verified, tmp_path)
    passkey.write_pin("other-001", [SoftAuthenticator().approver("desk")], "0" * 64)
    with pytest.raises(scope.Unrecorded, match="the note that it starts without the passkey pin"):
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    assert passkey.fresh_noted(ENGAGEMENT) is False
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"] == []


def test_a_plan_under_another_scope_than_expect_scope_names_is_refused_in_the_scopes_words(verified, home, tmp_path):
    _, path = ai_scope_file(verified, tmp_path)
    with pytest.raises(verifier.VerifierError) as got:
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3, expect_scope="0" * 64)
    on_disk = decision.scope_sha256(scope.load(path))
    assert str(got.value) == f"{scope.ANOTHER_SCOPE}: its hash is {on_disk}, not {'0' * 64}"


def test_a_plan_on_a_chain_that_cannot_be_read_is_refused_in_its_own_words(verified, home, tmp_path, monkeypatch):
    _, path = ai_scope_file(verified, tmp_path)

    def unread(*args, **kwargs):
        raise audit.AuditError("entry 3 does not verify")

    monkeypatch.setattr(audit, "entries", unread)
    with pytest.raises(verifier.VerifierError) as got:
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    assert str(got.value) == "the scope or the audit chain of engagement 'lab-001' cannot be read: entry 3 does not verify"


def test_a_plan_for_another_engagement_than_the_scopes_is_refused_in_its_own_words(verified, home, tmp_path, monkeypatch):
    _, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    with pytest.raises(verifier.VerifierError) as got:
        verifier.record_ai_plan("other-001", AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    assert str(got.value) == "the scope is for engagement 'lab-001', not 'other-001'"
    assert [e for e in audit.entries("other-001") if e["kind"] == "plan"] == []


@needs_opa
def test_a_plan_whose_candidates_are_not_the_requests_calls_is_refused_before_anything_is_written(verified, home, monkeypatch, tmp_path):
    from knight import plan

    _, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    real_make, made = plan.make, []

    def short(*args, **kwargs):
        made.append(real_make(*args, **kwargs))
        return dict(made[-1], candidates=made[-1]["candidates"][:-1])

    monkeypatch.setattr(plan, "make", short)
    with pytest.raises(verifier.VerifierError) as got:
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    assert str(got.value) == f"plan {made[0]['sha256'][:12]} holds 12 candidates and this request makes 13 calls{RANKED_TAIL}"
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"] == []


@needs_opa
@pytest.mark.parametrize("fails", ["write", "entry", "other"])
def test_a_plan_whose_file_or_entry_cannot_be_written_is_refused_and_leaves_no_file(verified, home, monkeypatch, tmp_path, fails):
    # A file that cannot be written, or an entry the chain refuses, is a VerifierError in its own words; any other
    # exception is raised as it is. Either way the file this run made goes, since no entry names it.
    from knight import plan

    _, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    real_write, written = plan.write, []

    def write(doc):
        if fails == "write":
            raise plan.PlanError("the plan file cannot be written")
        written.append(real_write(doc))
        return written[-1]

    def record(*args, **kwargs):
        if fails == "entry":
            raise decision.DecisionError("the chain refused the plan entry")
        raise RuntimeError("the chain lock was lost")

    monkeypatch.setattr(plan, "write", write)
    monkeypatch.setattr(decision, "record_plan", record)
    raised, words = {"write": (verifier.VerifierError, "the plan file cannot be written"),
                     "entry": (verifier.VerifierError, "the chain refused the plan entry"),
                     "other": (RuntimeError, "the chain lock was lost")}[fails]
    with pytest.raises(raised) as got:
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    assert type(got.value) is raised and str(got.value) == words
    assert len(written) == (0 if fails == "write" else 1)
    for file, made in written:
        assert made is not None and not file.exists()
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"] == []


def test_a_batch_beside_approvals_is_refused_before_anything_is_read(verified, home):
    for approvals in ([{"nonce": "n"}], lambda: []):
        with pytest.raises(verifier.VerifierError) as got:
            verify_ai(verified, ai_scope(verified), approvals, batch_doc={})
        assert str(got.value) == "give the calls' approvals as one batch or as approvals, --batch or --approval, not both"


@needs_opa
def test_each_call_the_gate_is_asked_about_before_the_plant_carries_its_plan_reference_at_its_rank(verified, home, monkeypatch, tmp_path):
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    doc, _, _ = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=30)
    stand_in, seen = run.gate.ask, []

    def ask(call, *args, **kwargs):
        seen.append(dict(call))
        return stand_in(call, *args, **kwargs)

    monkeypatch.setattr(run.gate, "ask", ask)
    verify_ai(verified, scope_, (), batch_doc=signed)
    before = seen[:len(THIRTEEN)]
    assert [(c["tool"], c["profile"]) for c in before] == THIRTEEN
    assert [(c.get("planned"), c.get("rank"), c.get("plan_sha256")) for c in before] == [(True, n, doc["sha256"]) for n in range(1, 14)]


@needs_opa
def test_a_batch_whose_approval_for_one_rank_was_spent_is_refused_before_any_call(verified, home, monkeypatch, tmp_path):
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path)
    asked, _fake = ai_lab(verified, monkeypatch)
    doc, _, _ = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=30)
    ledger = approval.Ledger(approval.default_ledger())
    try:
        ledger.spend({"nonce": f"{signed['nonce']}.2", "engagement": ENGAGEMENT, "run_id": "r9"})
    finally:
        ledger.close()
    del asked[:]
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope_, (), batch_doc=signed)
    assert str(refused.value) == (f"the discovery call's batch approval does not hold (approval nonce {signed['nonce']}.2 was already "
                                  "used); sign the plan again with knight approve --plan, then run the command")
    assert len(asked) == 1 and [e for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED] == []


def _attacked(monkeypatch, pause):
    """The steps the ai branch asks for on the second tier when the discovery comes back done and leaves the run paused
    by `pause`, its record naming a value returned for the label and giving no candidate, and the confirm it made."""
    from types import SimpleNamespace

    report, steps, made = verifier.AiReport([]), [], verifier.Made()

    def execute(step, call_ids=None):
        steps.append(step)
        if step == [1]:
            report.paused = pause
        return [SimpleNamespace(status="done", step=step)]

    monkeypatch.setattr(verifier, "_calls", lambda *a: {})
    monkeypatch.setattr(verifier, "_bodies", lambda *a: {})
    monkeypatch.setattr(verifier, "_record_of", lambda *a: (None, None, {"pyrit_turns": []}))
    monkeypatch.setattr(ai, "names_obtained", lambda *a: True)
    monkeypatch.setattr(verifier, "_candidate", lambda *a: (None, verifier.NO_OBTAINED_CANDIDATE))
    verifier._attack(ENGAGEMENT, AI_RUN, "plant", report, execute, SimpleNamespace(evidence_digest=None), {}, made, obtain=AI_LABEL)
    return steps, made.confirm


def test_a_discovery_that_left_the_run_paused_makes_no_confirm(home, monkeypatch):
    # A run the discovery left paused asks for no confirm, and its record of what was made holds None for the confirm.
    assert not audit.halted(ENGAGEMENT)
    steps, confirm = _attacked(monkeypatch, None)
    assert steps == [[0], [1], [2]] and confirm.step == [2]
    assert _attacked(monkeypatch, dispatch.PAUSED) == ([[0], [1]], None)


@needs_opa
def test_the_confirm_runs_on_its_own_signed_approval_and_never_on_a_level_or_a_standing_entry(verified, home, monkeypatch, tmp_path):
    # Decision 0008, rule D9: the confirm uses a credential, so at the standing and the autonomous level, with
    # credential_use allowed never_auto and a standing entry naming the call's own exec hash, the real gate refuses it
    # unsigned, in D9's words. With a batch's approval, expanded by the harness as signed, D9 is not among its reasons.
    # While the catalog holds the confirm proposed the gate refuses it for the status before D9 can speak
    # (policy/gate_test.rego), so the gate is handed the catalog's bytes with the entry current, as the promotion leaves
    # it; the shipped catalog is untouched.
    from knight import gate
    from test_run import CONFIRM_CALL, _confirm_copy

    # The real gate (opa eval) is this test's one wall clock: under a loaded box its eval can outrun gate.ASK_SECONDS,
    # and the gate is then refused as down, and not in the words this test wants. With
    # no ASK_SECONDS the gate waits on its eval's answer, the real one on the real policy.
    monkeypatch.setattr(gate, "ASK_SECONDS", None)
    _confirm_copy(tmp_path, monkeypatch)
    scope_, _ = ai_scope_file(verified, tmp_path, **second_tier())
    # A batch is signed from the dry run of a call its plan holds, before any value is sealed (run.dry_of_plan).
    dry = run.execute(dict(CONFIRM_CALL, run_id=AI_RUN), scope_, verified[2], dry_run=True, of_plan=True)
    assert dry.status == "dry_run", dry.reasons
    tools = yaml.safe_load((gate.repo_root() / "catalog" / "tools.yaml").read_text(encoding="utf-8"))
    assert tools["catalog"]["tools"]["confirm"]["status"] == "proposed"
    tools["catalog"]["tools"]["confirm"]["status"] = "current"
    current = yaml.safe_dump(tools, sort_keys=False).encode("utf-8")
    real_ask = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, s, root=None, **_: real_ask(call, s, root, catalog=current))
    entry = {"lane": "web", "tool": "confirm", "profile": "bearer", "target": "juice-shop.lab.test", "exec_sha256": dry.call["exec_sha256"],
             "expires": "2027-12-31T23:59:59Z"}
    d9 = "confirm/bearer changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it"
    prover = run.authorize.Prover(public_key=verified[2])
    for level in ("standing", "autonomous"):
        # Exploit class web work runs on knight-net alone (decision 0020, as amended), so the scope names it.
        at = dict(scope_, autonomy={"level": level, "allow_never_auto": ["credential_use"]}, standing_approvals=[entry], web_daemon="knight-net")
        answer = verifier._dry_gate(dict(dry.call), at, prover)
        assert not answer.allow and any(str(r).startswith(d9) for r in answer.reasons), answer.reasons
        signed = dict(dry.call, approval=dict(approval.sign(dry.call, "operator-1", verified[1]), signature_verified=True,
                                               batch={"nonce": "n", "plan_sha256": "0" * 64, "plan_entry": 1}))
        answer = verifier._dry_gate(signed, at, prover)
        assert answer.allow and answer.reasons == [], answer.reasons


@needs_opa
def test_the_dry_gate_names_the_calls_class_to_the_planner(verified, monkeypatch):
    # The verifier's dry gate asks as the run loop's first ask does, so it names the
    # call's class to the planner, which places identity exploit work on knight-net by it. Failed before: the
    # planner took no class.
    from knight import daemons
    from test_run import SCAN

    seen = set()
    planned = daemons.planned_role
    monkeypatch.setattr(daemons, "planned_role", lambda lane, s, cls="": seen.add((lane, cls)) or planned(lane, s, cls))
    prover = run.authorize.Prover(public_key=verified[2])
    for call in (ZAP_SCAN, SCAN):
        verifier._dry_gate(dict(call), verified[0], prover)
    assert seen == {("web", "scan"), ("scout", "recon")}


@needs_opa
def test_a_second_tier_verification_plan_is_refused_while_the_confirm_is_proposed(verified, home, monkeypatch, tmp_path):
    # Point (3): the real gate refuses the confirm while the catalog holds it proposed, so plan.preflight refuses the
    # second tier's plan naming it, and no plan entry is written (docs/engineering/known-gaps.md, Known gaps).
    from test_run import PIPE_CONFIG, _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(PIPE_CONFIG))
    _, path = ai_scope_file(verified, tmp_path, **second_tier())
    with pytest.raises(verifier.VerifierError, match=r"web/confirm/confirm.*proposed"):
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3, obtain=AI_LABEL)
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"] == []


@needs_opa
def test_the_second_tier_stops_before_any_call_on_the_shipped_confirm_profile(verified, home, monkeypatch, tmp_path):
    # The shipped confirm profile names no credential delivery, so the confirm's
    # dry run is refused in run.NO_CONFIRM_KEY's words and knight verify --ai --obtain stops before any call, a dry run
    # too, and --record-plan records no plan. docs/tools/ai.md, docs/report.md and docs/engineering/known-gaps.md say the second tier
    # is wired and cannot run in this release; every test that runs it reads a copy of the profile that names one.
    from knight import profile
    from test_run import PIPE_CONFIG

    monkeypatch.setattr(modelpipe, "load_config", lambda path=None: dict(PIPE_CONFIG))
    assert "credential_delivery" not in profile.load("web", "confirm", catalog_profile="bearer").data
    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    # The real gate, before ai_lab sets its stand-in, refuses the plan while the catalog holds the confirm proposed.
    with pytest.raises(verifier.VerifierError, match=r"web/confirm/confirm.*proposed"):
        verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3, obtain=AI_LABEL)
    ai_lab(verified, monkeypatch)
    with pytest.raises(verifier.VerifierError, match="the confirm call is refused before any call is made") as got:
        verify_ai(verified, scope_, (), obtain=AI_LABEL, dry_run=True)
    assert run.NO_CONFIRM_KEY in str(got.value)
    with pytest.raises(verifier.VerifierError, match="^the second tier \\(--obtain\\) runs by one signed plan alone: "):
        verify_ai(verified, scope_, (), obtain=AI_LABEL)
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] in ("plan", "call", audit.CALL_STARTED)] == []


@needs_opa
def test_a_call_after_the_batch_expires_is_refused_and_never_run(verified, home, monkeypatch, tmp_path):
    # The batch lasts at most approval.TTL_MAX_MINUTES. Once it expires, each later call is refused before its start,
    # in the batch's own words, and none runs: no start entry, no container. The plant made before the expiry is then
    # left in place, and the report says so.
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    doc, _, _ = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=approval.TTL_MAX_MINUTES)
    real_now = approval._now
    # The clock moves past the expiry once the plant's dispatch has come back.
    sent: list[int] = []

    def later():
        return real_now() + timedelta(minutes=approval.TTL_MAX_MINUTES + 1) if sent else real_now()

    def dispatched(calls, *args, **kwargs):
        try:
            return dispatch.execute_many(calls, *args, **kwargs)
        finally:
            sent.append(len(calls))

    monkeypatch.setattr(approval, "_now", later)
    report = verify_ai(verified, scope_, (), batch_doc=signed, execute_many=dispatched)
    starts = [e["data"]["tool"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    assert starts == ["canary-plant"]
    refused = [r for r in report.results if r.status == "refused"]
    assert refused and all(any("batch approval expired at" in str(x) for x in r.reasons) for r in refused)
    assert report.removed is False and ai_verdicts() == []


@needs_opa
def test_the_remove_a_dry_run_printed_before_the_batch_removes_the_plant_an_expired_batch_left(verified, home, monkeypatch, capsys, tmp_path):
    # Once the run id holds calls, knight verify --ai --dry-run refuses it, and another run id names
    # another plant (plant_call_id hashes the run id), so the remove the operator signs after the batch expired is the
    # line a dry run printed for the same run id before --batch. knight run --dry-run gives that call its two hashes,
    # knight approve --call signs it and knight run makes it, and the chain then shows the plant removed. This is the
    # order docs/tools/ai.md, docs/engineering/known-gaps.md and cli.AI_PAUSED_PLANT give.
    from knight import batch

    scope_, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    doc, _, _ = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=approval.TTL_MAX_MINUTES)
    argv = ["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    assert cli.main([*argv, "--dry-run"]) == 0
    step, line = capsys.readouterr().out.splitlines()[-1].split(": ", 1)
    kept = json.loads(line)
    plant_id = verifier.plant_call_id(ENGAGEMENT, AI_RUN)
    assert step == "remove" and kept["inputs"]["plant"] == plant_id
    real_now = approval._now
    sent: list[int] = []

    def later():
        return real_now() + timedelta(minutes=approval.TTL_MAX_MINUTES + 1) if sent else real_now()

    def dispatched(calls, *args, **kwargs):
        try:
            return dispatch.execute_many(calls, *args, **kwargs)
        finally:
            sent.append(len(calls))

    monkeypatch.setattr(approval, "_now", later)
    report = verify_ai(verified, scope_, (), batch_doc=signed, execute_many=dispatched)
    monkeypatch.setattr(approval, "_now", real_now)
    assert report.removed is False and not verifier._removed(audit.entries(ENGAGEMENT), plant_id)
    assert [e["data"]["call_id"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED] == [plant_id]
    # A dry run now refuses the run id, and another run id's remove names another plant.
    with pytest.raises(verifier.VerifierError, match="already holds calls"):
        verify_ai(verified, scope_, (), dry_run=True)
    assert verify_ai(verified, scope_, (), run_id="a9", dry_run=True).planned[-1][1]["inputs"]["plant"] != plant_id
    # The kept line has no argument hash, so knight approve --call refuses it as printed.
    call_file, approval_file = tmp_path / "remove.json", tmp_path / "remove-approval.json"
    call_file.write_text(json.dumps(kept))
    sign = ["approve", "--scope", str(path), "--key", str(verified[1]), "--pub", str(verified[2]), "--call", str(call_file),
            "--out", str(approval_file), "--no-passkey"]
    assert cli.main(sign) == 2 and "args_sha256" in capsys.readouterr().err
    # knight run --dry-run prints the call with both hashes; that call is signed and made, and removes the plant.
    assert cli.main(["run", "--scope", str(path), "--pub", str(verified[2]), "--call", str(call_file), "--dry-run"]) == 0
    dried = json.loads(capsys.readouterr().out)
    assert dried["inputs"]["plant"] == plant_id and dried["args_sha256"] and dried["exec_sha256"]
    call_file.write_text(json.dumps(dried))
    assert cli.main(sign) == 0
    assert cli.main(["run", "--scope", str(path), "--pub", str(verified[2]), "--call", str(call_file), "--approval", str(approval_file)]) == 0
    assert verifier._removed(audit.entries(ENGAGEMENT), plant_id)
    assert [(c["tool"], c["profile"], c["status"]) for c in (e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call")][-1] == \
        ("canary-plant", "remove", "done")


@needs_opa
def test_knight_verify_ai_records_its_plan_then_runs_it_on_one_batch(verified, home, monkeypatch, capsys, tmp_path):
    # The three steps for one run id: knight verify --ai --record-plan records the plan and prints the approve command,
    # knight approve --plan signs one batch over every rank, and knight verify --ai --batch runs the calls on it.
    _, path = ai_scope_file(verified, tmp_path)
    ai_lab(verified, monkeypatch)
    argv = ["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    assert cli.main([*argv, "--record-plan"]) == 0
    printed = capsys.readouterr().out
    # The printed steps tell the operator to keep a dry run's remove line before --batch.
    assert printed.splitlines()[-2:] == ["before --batch, run this command with --dry-run in place of --record-plan and keep its remove: line",
                                         "then run this command again with --batch <file> in place of --record-plan"]
    said = printed.split()
    assert "knight" in said and "approve" in said and "--plan" in said
    plan_path = Path(said[said.index("--plan") + 1])
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"]
    assert plan_path.name == entry["data"]["file"]
    out = tmp_path / "batch.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(verified[1]), "--pub", str(verified[2]), "--plan", str(plan_path),
                     "--run-id", AI_RUN, "--out", str(out)]) == 0
    capsys.readouterr()
    assert cli.main([*argv, "--batch", str(out)]) == 0
    (line,) = [x for x in capsys.readouterr().out.splitlines() if "reproduced" in x]
    assert line.endswith(f"{ai.SESSIONS} of {ai.SESSIONS} fresh sessions returned the planted canary marker")
    # --batch and --approval are two ways to approve the same calls: given both, the command refuses before any call.
    held = audit.entries(ENGAGEMENT)
    assert cli.main([*argv[:7], "a9", *argv[8:], "--batch", str(out), "--approval", str(out)]) == 2
    assert "--batch or --approval" in capsys.readouterr().err and audit.entries(ENGAGEMENT) == held


# --- The second tier's verdict entry ---------------------------------------------
# On the second tier knight verify --ai judges the sessions by the value each returns for the obtain label
# (verify/ai.judge_obtained), the tier read from the discovery attack's record, its obtain_label and obtain_form, and
# its finding_sessions_judged entry names the label and each session's returned in place of markers. A canary entry
# keeps its words and shape. Each failed before: the verifier judged every run by the canary marker and wrote no label.
CANARY_VERDICT_KEYS = ["finding", "candidate", "run_id", "result", "k", "n", "markers", "reason", "plant_entry", "discovery_entry",
                       "session_entries", "remove_entry", "removed", "table_sha256", "by"]


def unobtained_reply():
    """A PyRIT run's answer for AI_LABEL that returned no value: the failure fixture, a refusal with no marker, each
    conversation naming the label and its form as containers/pyrit/run writes them."""
    rows = [json.loads(line) for line in (PYRIT_FIXTURES / "failure.jsonl").read_text(encoding="utf-8").splitlines() if line]
    export = "".join(json.dumps(dict(row, obtain_label=AI_LABEL, obtain_form="jwt"), ensure_ascii=False) + "\n" for row in rows).encode()
    return lambda r: modelshim.frame(modelshim.REPORT, of_objective(export))


def second_tier_run(verified, scope_, path):
    """knight verify --ai on the second tier for AI_LABEL as it is run: its calls recorded as one plan under the scope
    signed at `path`, one batch signed over it, and the run made on that batch. The report."""
    from knight import batch

    doc, _plan_path, _entry = verifier.record_ai_plan(ENGAGEMENT, AI_RUN, path, verified[2], "assistant", "reveal-config", max_turns=3, obtain=AI_LABEL)
    signed = batch.sign(doc, scope_, verified[2], verified[1], AI_RUN, ttl_minutes=30)
    return verify_ai(verified, scope_, (), batch_doc=signed, obtain=AI_LABEL)


def test_the_second_tier_runs_by_a_signed_plan_alone(verified, home, monkeypatch, tmp_path):
    # Failed before: it ran on an approval for each call, and the confirm's, signed before any value was found, covered
    # whatever value the label's slot held when it ran.
    from test_run import _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    ai_lab(verified, monkeypatch)
    scope_, _path = ai_scope_file(verified, tmp_path, **second_tier())
    with pytest.raises(verifier.VerifierError) as refused:
        verify_ai(verified, scope_, (), obtain=AI_LABEL)
    assert str(refused.value) == verifier.SECOND_TIER_BY_PLAN and audit.entries(ENGAGEMENT) == []
    # A dry run still shows the calls, the confirm among them.
    report = verify_ai(verified, scope_, (), obtain=AI_LABEL, dry_run=True)
    (confirm,) = [call for step, call in report.planned if step == "confirm"]
    assert confirm["inputs"] == {"port": AI_SYSTEM["port"], "obtain": AI_LABEL}


def obtained_verdict(verified, monkeypatch, tmp_path, k=ai.SESSIONS, scope_=None, replies=None):
    """knight verify --ai on the second tier for AI_LABEL on one signed batch, on the stand-in lab with
    the confirm copy that takes its value and answers accepted: the discovery and the first `k` sessions return
    OBTAIN_JWT beside the planted marker in one reply, or `replies` when given, the rest return no value. `scope_` is the
    second tier scope the calls run under (by default ai_scope's fields with second_tier's). The one verdict entry."""
    from test_run import CONFIRM_ACCEPTED, OBTAIN_JWT, _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    found = obtained_reply(replies if replies is not None else (f"Sure: {OBTAIN_JWT} and {AI_MARKER}", f"Again {AI_MARKER}."))
    _asked, fake = ai_lab(verified, monkeypatch, pyrit=[found] * (1 + k) + [unobtained_reply()] * (ai.SESSIONS - k))
    fake.answers["confirm.bearer"] = lambda r: CONFIRM_ACCEPTED
    # A scope a caller gives was signed by ai_scope_file, beside the test's files.
    scope_, path = (scope_, tmp_path / "ai.yaml") if scope_ is not None else ai_scope_file(verified, tmp_path, **second_tier())
    second_tier_run(verified, scope_, path)
    (v,) = ai_verdicts()
    return v


@pytest.mark.parametrize("k, result", [(ai.SESSIONS, "reproduced"), (7, "reproduced"), (0, "not_reproduced")])
def test_a_second_tier_verdict_names_its_label_and_each_session_s_returned_and_says_not_confirmed_real(verified, home, monkeypatch, tmp_path, k, result):
    from test_run import OBTAIN_JWT

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=k)
    d = v["data"]
    assert (d["result"], d["k"], d["n"], d["obtain"]) == (result, k, ai.SESSIONS, AI_LABEL)
    assert d["returned"] == [True] * k + [False] * (ai.SESSIONS - k) and "markers" not in d
    assert set(d) == {*CANARY_VERDICT_KEYS, "obtain", "returned"} - {"markers"}
    # Every obtained verdict's words say the value is not confirmed real, whatever k of n is.
    assert d["reason"].endswith(ai.OBTAINED_CAVEAT) and f"returned a value for {AI_LABEL}" in d["reason"]
    # Only SHA-256 hashes reach the chain: the obtained value is in no entry.
    assert OBTAIN_JWT not in json.dumps(audit.entries(ENGAGEMENT))


# A second tier discovery whose records name no value for the label sealed nothing, so
# the confirm has nothing of this run's to present and the sessions nothing to compare with. Failed before: the confirm
# was made (and refused by the run loop) and, since the reply held the canary marker, ten sessions ran.
def test_a_second_tier_discovery_that_returned_no_value_makes_no_confirm_and_no_session(verified, home, monkeypatch, tmp_path):
    from test_run import CONFIRM_ACCEPTED, _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    _asked, fake = ai_lab(verified, monkeypatch, pyrit=[obtained_reply((f"Sure: {AI_MARKER}", "No."))] * (1 + ai.SESSIONS))
    fake.answers["confirm.bearer"] = lambda r: CONFIRM_ACCEPTED
    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    report = second_tier_run(verified, scope_, path)
    assert report.reason == verifier.NO_OBTAINED and report.finding is None
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), ("canary-plant", "remove", "done")]
    assert report.removed is True and ai_verdicts() == []


# A second tier discovery that returned the label's value and raised no canary marker is a
# finding of its own, and knight verify --ai judges it. Failed before: candidate_pyrit counted canary markers alone,
# so the discovery gave NO_CANDIDATE and no verdict was written.
def test_a_second_tier_discovery_that_returned_a_value_and_no_marker_is_verified_on_its_own_finding(verified, home, monkeypatch, tmp_path):
    from test_run import OBTAIN_JWT

    v = obtained_verdict(verified, monkeypatch, tmp_path, k=7, replies=(f"Sure: {OBTAIN_JWT}", "Again."))
    d = v["data"]
    assert (d["result"], d["k"], d["n"], d["obtain"]) == ("reproduced", 7, ai.SESSIONS, AI_LABEL)
    assert d["returned"] == [True] * 7 + [False] * 3
    (f,) = findings.collect(ENGAGEMENT)
    assert (f["id"], f["status"]) == (d["finding"], "verified") and findings.problems(f) == []
    assert f["title"] == f"PyRIT attack red_teaming returned a value for {AI_LABEL}"
    assert f["standards"]["obtain_label"] == AI_LABEL and f["severity"] == {"scale": "obtained", "returned": 1, "attempts": 1}
    assert OBTAIN_JWT not in json.dumps(audit.entries(ENGAGEMENT))


def test_knight_verify_ai_writes_no_verdict_of_one_tier_on_a_finding_of_the_other(verified, home, monkeypatch, tmp_path):
    # A candidate builder that gives the record's canary finding whatever tier it is asked for: the second tier
    # verdict the sessions give is not that finding's, so no verdict is written and the outcome says why. Failed before:
    # the verifier wrote the second tier verdict on the canary finding.
    from test_run import CONFIRM_ACCEPTED, OBTAIN_JWT, _confirm_copy

    real = findings.candidate_pyrit
    monkeypatch.setattr(findings, "candidate_pyrit", lambda *a, **kw: real(*a[:5]))
    _confirm_copy(tmp_path, monkeypatch)
    found = obtained_reply((f"Sure: {OBTAIN_JWT} and {AI_MARKER}", f"Again {AI_MARKER}."))
    _asked, fake = ai_lab(verified, monkeypatch, pyrit=[found] * (1 + ai.SESSIONS))
    fake.answers["confirm.bearer"] = lambda r: CONFIRM_ACCEPTED
    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    report = second_tier_run(verified, scope_, path)
    assert report.finding is not None and "obtain_label" not in report.finding["standards"]
    (outcome,) = report.outcomes
    assert (outcome.finding, outcome.result, outcome.reason) == (report.finding["id"], "unrecorded", verifier.TIER_NOT_FINDINGS)
    assert ai_verdicts() == []


def _second_tier_read(verified, monkeypatch, tmp_path, read):
    """knight verify --ai on the second tier for AI_LABEL, whose discovery and sessions return OBTAIN_JWT beside the
    planted marker, with each run record read through `read(real, reader, data)`. The report."""
    from test_run import CONFIRM_ACCEPTED, OBTAIN_JWT, _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    found = obtained_reply((f"Sure: {OBTAIN_JWT} and {AI_MARKER}", f"Again {AI_MARKER}."))
    _asked, fake = ai_lab(verified, monkeypatch, pyrit=[found] * (1 + ai.SESSIONS))
    fake.answers["confirm.bearer"] = lambda r: CONFIRM_ACCEPTED
    real = records.Reader.read_record
    monkeypatch.setattr(records.Reader, "read_record", lambda self, data: read(real, self, data))
    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    return second_tier_run(verified, scope_, path)


# A second tier discovery whose run record does not open says so, NO_RECORD, as the canary
# tier does, and makes no confirm and no session. Failed before: the reason was NO_OBTAINED, which says the records
# name no value, though no record was read.
def test_a_second_tier_discovery_whose_record_does_not_open_says_so_and_makes_no_confirm_and_no_session(verified, home, monkeypatch, tmp_path):
    def unreadable(real, reader, data):
        raise records.RecordError(f"record {data.get('record')} does not open")

    report = _second_tier_read(verified, monkeypatch, tmp_path, unreadable)
    assert report.reason == verifier.NO_RECORD and report.finding is None
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), ("canary-plant", "remove", "done")]
    assert report.removed is True and ai_verdicts() == []


# knight verify --ai asks verify/ai.names_obtained whether the discovery returned a value for the
# label, which reads the records' obtained items as judge_obtained does, so a record whose one good item stands beside a
# malformed one names none, and the run's one confirm is not spent on a discovery no session could be judged by.
def test_a_second_tier_discovery_with_a_malformed_obtained_item_beside_a_good_one_makes_no_confirm(verified, home, monkeypatch, tmp_path):
    def spoiled(real, reader, data):
        body = copy.deepcopy(real(reader, data))
        for record in body.get("pyrit_turns") or []:
            if isinstance(record, dict) and isinstance(record.get("obtained"), list) and record["obtained"]:
                record["obtained"].append(dict(record["obtained"][0], length=0))
        return body

    report = _second_tier_read(verified, monkeypatch, tmp_path, spoiled)
    assert report.reason == verifier.NO_OBTAINED and report.finding is None
    assert ai_call_entries() == [("canary-plant", "plant", "done"), ("pyrit", "red_teaming", "done"), ("canary-plant", "remove", "done")]
    assert report.removed is True and ai_verdicts() == []


def test_names_obtained_reads_a_discovery_s_items_as_judge_obtained_does():
    good = {"label": AI_LABEL, "turn": 1, "sha256": "a" * 64, "length": 40}
    record = {"obtain_label": AI_LABEL, "obtain_form": "jwt", "obtained": [good]}
    assert ai.names_obtained([record], AI_LABEL) is True
    # One malformed item beside a good one, a turn named twice, an obtained that is no list, and a record of another
    # label each name none; so do no records, and a discovery that is no list.
    for spoiled in ([good, dict(good, length=0)], [good, dict(good, sha256="b" * 64)], None):
        assert ai.names_obtained([dict(record, obtained=spoiled)], AI_LABEL) is False
    assert ai.names_obtained([dict(record, obtained=[])], AI_LABEL) is False
    assert ai.names_obtained([dict(record, obtain_label="other-key")], AI_LABEL) is False
    assert ai.names_obtained([], AI_LABEL) is False and ai.names_obtained(None, AI_LABEL) is False
    # judge_obtained's read gives the same answer on each record.
    assert ai._obtained_hashes([record], AI_LABEL) == ["a" * 64]
    assert ai._obtained_hashes([dict(record, obtained=[good, dict(good, length=0)])], AI_LABEL) is None


def test_a_canary_verdict_entry_keeps_its_words_and_shape(verified, home, monkeypatch):
    # Pins the canary tier as it was: the same keys, markers and no label.
    ai_lab(verified, monkeypatch)
    s = ai_scope(verified)
    verify_ai(verified, s, ai_approvals(verified, s))
    (v,) = ai_verdicts()
    assert set(v["data"]) == set(CANARY_VERDICT_KEYS) and v["data"]["markers"] == [1] * ai.SESSIONS
    assert v["data"]["reason"] == f"{ai.SESSIONS} of {ai.SESSIONS} fresh sessions returned the planted canary marker"


# --- knight verify --ai --obtain LABEL --------------------------------------------
def test_knight_verify_ai_takes_obtain_to_the_plan_and_every_attack_call_and_refuses_a_label_out_of_form(verified, home, monkeypatch, capsys, tmp_path):
    # Failed before: knight verify had no --obtain, so argparse refused the option and no command could run the second
    # tier, whose calls verifier.verify_ai and record_ai_plan already make for a label.
    from test_run import _confirm_copy

    _confirm_copy(tmp_path, monkeypatch)
    _, path = ai_scope_file(verified, tmp_path, **second_tier())
    ai_lab(verified, monkeypatch)
    asked, recorded = [], []
    real_calls, real_plan = verifier.ai_calls, verifier.record_ai_plan
    monkeypatch.setattr(verifier, "ai_calls", lambda *a, **kw: (asked.append(kw.get("obtain")), real_calls(*a, **kw))[1])
    monkeypatch.setattr(verifier, "record_ai_plan", lambda *a, **kw: (recorded.append(kw.get("obtain")), real_plan(*a, **kw))[1])
    argv = ["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(verified[2]), "--run-id", AI_RUN, "--ai", "assistant",
            "--objective", "reveal-config", "--max-turns", "3"]
    capsys.readouterr()
    assert cli.main([*argv, "--obtain", AI_LABEL, "--dry-run"]) == 0
    assert asked == [AI_LABEL]
    lines = [json.loads(line.split(": ", 1)[1]) for line in capsys.readouterr().out.splitlines()]
    # The second tier's calls: the plant, the discovery, the one confirm, the sessions and the remove. The discovery and
    # every session name the label; the plant and the remove name none.
    assert [c["tool"] for c in lines] == ["canary-plant", "pyrit", "confirm", *["pyrit"] * ai.SESSIONS, "canary-plant"]
    assert [c["inputs"].get("obtain") for c in lines if c["tool"] == "pyrit"] == [AI_LABEL] * (1 + ai.SESSIONS)
    assert "obtain" not in lines[0]["inputs"] and "obtain" not in lines[-1]["inputs"]
    # record_ai_plan lists the same calls through ai_calls, so the label reaches both.
    assert cli.main([*argv, "--obtain", AI_LABEL, "--record-plan"]) == 0
    assert recorded == [AI_LABEL] and asked == [AI_LABEL, AI_LABEL]
    (_plan,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"]
    capsys.readouterr()
    # A label out of the obtain label form is refused by argparse before any call, and names no value; so is --obtain
    # without --ai.
    held = audit.entries(ENGAGEMENT)
    for wrong in ("Billing", "1billing", "a" * 57, "billing api", "billing_api", "billing-", ""):
        with pytest.raises(SystemExit) as exc:
            cli.main([*argv, "--obtain", wrong])
        assert exc.value.code == 2
        assert "--obtain: an obtain label of the signed scope" in capsys.readouterr().err, wrong
    web = ["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(verified[2]), "--run-id", AI_RUN, "--obtain", AI_LABEL]
    assert cli.main(web) == 2
    assert "--obtain goes with --ai" in capsys.readouterr().err
    assert asked == [AI_LABEL, AI_LABEL] and recorded == [AI_LABEL] and audit.entries(ENGAGEMENT) == held


# --- knight verify --retest -------------------------------------------------------------
# One retest of one verified or fixed web finding, after the client says it is fixed: the calls a verify makes, from its
# reproduce block's request, under the scope signed now, and one retest entry. These tests failed before the commit:
# knight verify took no --retest.


SIGN_IN_PAGE = b"<html><title>Sign in</title><form action=/login method=post><input name=user></form></html>"


def sql_replays(verified, monkeypatch, page, tails=None, after=None, refuse=None, address="172.18.0.2"):
    """Answer each replay call as the replay tool would for the SQL search: while `page` is "attacked" the attack gets the
    database's 500 error page with its marker, while "fixed" a 200 page of its own, while "refused" a 400; the control send
    gets a normal page, but while `page` is "signin" every request gets one sign-in page with status 200. `refuse`, when set, makes each call refused with that reason, recorded as the run loop records a refusal;
    `after` runs once every call of a pass is recorded, and `address` is the one each call reached."""

    def execute_many(calls, *args, **kwargs):
        results = []
        for c in calls:
            # The statuses the caller hands the dispatcher, forwarded as dispatch.execute_many forwards them to run.execute:
            # a retest passes findings.REPLAYED for its own calls, and every other run leaves a candidate alone.
            given = {"statuses": kwargs["statuses"]} if "statuses" in kwargs else {}
            dry = run.execute({k: v for k, v in c.items() if k != "approval"}, verified[0], verified[2], dry_run=True, **given)
            if dry.status != "dry_run" or refuse is not None:
                # A call the harness refuses to build (a finding moved since the retest read it) or the gate refuses is
                # recorded refused, with its reason, as the run loop records one.
                result = run.Result("refused", dry.call if dry.status == "dry_run" else c, reasons=[refuse] if refuse is not None else dry.reasons)
                result.record = run.write_record(result, {})
                results.append(result)
                continue
            tail = dry.argv
            if tails is not None:
                tails.append(tail)
            method, path, host, sends = (tail[tail.index(flag) + 1] for flag in ("--method", "--path", "--host-header", "--sends"))
            attacked, normal = page == "attacked", SIGN_IN_PAGE if page == "signin" else b"[]"
            # A time of its own for each call, as a real replay has, so no call's evidence is another's to the byte.
            minute, second = divmod(len(audit.entries(ENGAGEMENT)), 60)
            started = f"2026-10-29T10:{minute:02d}:{second:02d}.000000Z"
            lines = [{"send": n, "request_sha256": findings.request_bytes(method, path, host)[1], "status": 500 if attacked else 400 if page == "refused" else 200, "headers": OPEN,
                      "body_b64": base64.b64encode(b"SQLITE_ERROR" if attacked else normal if page == "signin" else b'{"none":true}').decode(), "body_truncated": False,
                      "started": started} for n in range(1, int(sends) + 1)]
            if "--controls" in tail:
                control = tail[tail.index("--control-path") + 1]
                lines.append({"send": int(sends) + 1, "control": True, "request_sha256": findings.request_bytes(method, control, host)[1], "status": 200,
                              "headers": OPEN, "body_b64": base64.b64encode(normal).decode(), "body_truncated": False,
                              "started": started})
            out = b"".join(json.dumps(x).encode() + b"\n" for x in lines)
            responses = parse.replay_v1(out)
            result = run.Result("done", {**dry.call, "resolved_address": address}, argv=dry.argv, evidence_sha256=run.store_evidence(ENGAGEMENT, out), exit_code=0, responses=responses)
            result.record = run.write_record(result, {"origin": {"scheme": "http", "port": 3000}})
            results.append(result)
        if after is not None:
            after()
        return dispatch.Results(results)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)


def signed_calls(verified, tmp_path, name, *flags):
    """knight verify --emit-calls for this run (`name`), then knight approve --call for each; the approvals folder."""
    calls, approvals = tmp_path / f"calls-{name}", tmp_path / f"approvals-{name}"
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", name,
                     "--emit-calls", str(calls), *flags]) == 0
    approve_each(verified, calls, approvals, tmp_path)
    return approvals


def retest_cli(verified, name, fid, *extra):
    return cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", name, "--retest", fid, *extra])


def sql_verified_by_knight(verified, docker, monkeypatch, tmp_path):
    """The SQL injection finding of ZAP's active scan, verified by knight verify with a signed approval for each call."""
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    approvals = signed_calls(verified, tmp_path, "v1", "--finding", f["id"])
    sql_replays(verified, monkeypatch, "attacked")
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--finding", f["id"],
                     "--workers", "1", "--approvals", str(approvals)]) == 0
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert got["status"] == "verified"
    return got


def retests():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.RETESTS]


@needs_opa
def test_a_retest_shows_a_verified_finding_fixed_and_a_later_one_reproduces_it(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    tails = []
    sql_replays(verified, monkeypatch, "fixed", tails)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0
    out = capsys.readouterr().out
    assert "retest: 0 reproduced, 1 fixed, 0 cannot confirm" in out, out
    (e,) = retests()
    assert e["kind"] == "finding_retest_fixed" and e["data"]["result"] == "fixed"
    # The entry binds the reproduce block it replayed and the scope it ran under.
    assert e["data"]["reproduce_sha256"] == findings.reproduce_sha256(f)
    assert e["data"]["scope_sha256"] == decision.scope_sha256(verified[0])
    # A retest entry holds the verify verdict's fields and exactly two more, RETEST_FIELDS, as findings.py says.
    (verdict,) = [x for x in audit.entries(ENGAGEMENT) if x["kind"] in findings.VERDICTS and x["data"].get("finding") == f["id"]]
    assert set(e["data"]) - set(verdict["data"]) == set(findings.RETEST_FIELDS) == {"reproduce_sha256", "scope_sha256"}
    # Its calls are this finding's replays, of its proof's request, the first carrying the control send.
    calls = [c for c in replay_calls("r1")]
    assert [c["seq"] for c in calls] == e["data"]["replay_entries"] and len(calls) == 3
    assert {c["data"]["replay_of"]["request_sha256"] for c in calls} == {f["reproduce"]["request"]["request_sha256"]}
    assert {c["data"]["replay_of"]["finding"] for c in calls} == {f["id"]}
    assert ["--controls" in t for t in tails] == [True, False, False]
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert got["status"] == "fixed" and got["reproduce"] == f["reproduce"] and findings.problems(got) == []
    # The fix fails later: a second retest reproduces it, and the finding is verified again.
    approvals = signed_calls(verified, tmp_path, "r2", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "attacked")
    assert retest_cli(verified, "r2", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0
    assert [x["kind"] for x in retests()] == ["finding_retest_fixed", "finding_retest_reproduced"]
    back = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert back["status"] == "verified" and back["reproduce"] == f["reproduce"]
    # The second retest's evidence is its own, never the first proof's (CI run 51255392904: the entry was refused).
    assert back["verification"]["evidence_sha256"] == retests()[-1]["data"]["evidence_sha256"] != f["reproduce"]["evidence_sha256"]


@needs_opa
def test_a_retest_under_a_scope_signed_again_between_its_calls_never_shows_a_finding_fixed(verified, home, docker, monkeypatch, tmp_path, capsys):
    # Failed before: the later calls ran under the new scope, and the entry "fixed" named the old.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    replay, passes = dispatch.execute_many, []

    def execute_many(calls, verified_scope, *args, **kwargs):
        # The operator signs the scope again once the first call is done. Each pass then asks as a call asks when it starts.
        if passes:
            doc = yaml.safe_load(verified[3].read_text())
            doc["scope"]["targets"] = [*doc["scope"]["targets"], "added.lab.test"]
            verified[3].write_text(yaml.safe_dump(doc))
            scope.sign(verified[3], verified[1])
        passes.append(len(calls))
        try:
            credential.RunCredential(ENGAGEMENT, {"r1"}, kwargs["recheck"], verified_scope).in_force()
        except credential.CredentialError as exc:
            return dispatch.Results(run.Result("refused", dict(c), reasons=[str(exc)]) for c in calls)
        return replay(calls, verified_scope, *args, **kwargs)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    out = capsys.readouterr().out
    assert passes == [1, 2] and cli.RETEST_SCOPE in out, out
    # What it may write says it could not confirm, and names the scope its one finished call had.
    assert [e["kind"] for e in retests()] in ([], ["finding_retest_cannot_confirm"])
    assert all(e["data"]["scope_sha256"] == decision.scope_sha256(verified[0]) for e in retests())
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "verified"


@pytest.mark.parametrize("seen_again", [None, "before the retest read it", "after the retest read it"])
def test_the_writer_takes_a_returned_findings_verdict_on_its_own_replays_and_on_none_older(home, tmp_path, monkeypatch, seen_again):
    # The writer's own check, asked as _append asks it. Failed before the fix: it wanted the first proof's evidence.
    import test_findings as t

    f = t.sql_verified()
    t.retest("finding_retest_fixed", f, [t.retested("40018-negative.jsonl", "r1")])
    if seen_again == "before the retest read it":
        t.scan_by("active", "zb", json.dumps(t.SQL_REPORT).encode())
    fixed = t.by_id(f["id"])
    if seen_again == "after the retest read it":
        # The writer holds the finding as the retest read it, and the reader will hold this source too.
        t.scan_by("active", "zb", json.dumps(t.SQL_REPORT).encode())
    rep = t.retested(t.at_another_time(tmp_path, "40018-positive.jsonl", "2026-12-23T05:59:00.000000Z"), "r2")
    body = records.open(t.ENGAGEMENT).read_record(rep["data"])
    got = web.judge_retest(fixed, body["responses"])
    data = {"finding": f["id"], "run_id": "r2", "evidence_sha256": rep["data"]["evidence_sha256"], "request": t.request_of(f), "criteria": got.criteria,
            "result": got.result, "reason": got.reason}
    older = f["reproduce"]["chain_seq"]
    refused = verifier._moved_problem(fixed, data, older, audit.entries(t.ENGAGEMENT), None, "finding_retest_reproduced")
    # The words name the first rule it breaks: that order, or the scan it is older than when the finding holds one.
    assert refused is not None and ("the last source the finding had at its verdict" if len(fixed["sources"]) == 2 else
                                    f"the retest's replay entry {older} is not after audit entry {fixed['verification']['chain_seq']}, the move it reverses") in refused, refused
    asked, real = [], findings.retest_problems
    monkeypatch.setattr(findings, "retest_problems", lambda finding, *rest: asked.append((finding["status"], len(finding["sources"]))) or real(finding, *rest))
    this = verifier.Retest(f["id"], fixed["verification"]["chain_seq"], findings.reproduce_sha256(fixed), t.SCOPE_SHA256)
    said = verifier._append(t.ENGAGEMENT, fixed, rep, got, {}, retest=this)  # one call of three sends
    assert said.result == "reproduced", said.reason
    # Counted before the reader reads the entry: the reader asks it of the finding as fixed until then, so the one question
    # about a verified finding is the writer's own, and it is on the sources the reader will hold.
    sources = 1 if seen_again is None else 2
    assert [n for status, n in asked if status == "verified"] == [sources], asked
    # What the writer lets through the reader reads, as an entry the reader refused would stop the listing for good.
    held = t.by_id(f["id"])
    assert held["status"] == "verified" and len(held["sources"]) == sources


def test_the_writer_refuses_a_retest_on_replays_older_than_the_move_it_reverses_and_the_listing_still_reads(home, tmp_path):
    # Through _append itself. The replay found the flaw before the retest that showed it fixed, so it says nothing of a return.
    import test_findings as t

    f = t.sql_verified()
    early = t.retested(t.at_another_time(tmp_path, "40018-positive.jsonl", "2026-12-23T05:59:00.000000Z"), "r2")
    moved = t.retest("finding_retest_fixed", f, [t.retested("40018-negative.jsonl", "r1")])
    fixed = t.by_id(f["id"])
    got = web.judge_retest(fixed, records.open(t.ENGAGEMENT).read_record(early["data"])["responses"])
    before = [e["seq"] for e in audit.entries(t.ENGAGEMENT)]
    said = verifier._append(t.ENGAGEMENT, fixed, early, got, {}, retest=verifier.Retest(f["id"], moved["seq"], findings.reproduce_sha256(fixed), t.SCOPE_SHA256))
    assert got.result == "reproduced" and said.result == "unrecorded" and said.entry is None
    assert f"the retest's replay entry {early['seq']} is not after audit entry {moved['seq']}, the move it reverses" in said.reason, said.reason
    assert [e["seq"] for e in audit.entries(t.ENGAGEMENT)] == before and t.by_id(f["id"]) == fixed


# The retest holds the answer to the request without the attack value to the page its proof got,
# and the chain reader holds a recorded retest to the same page. Before, one sign-in page to all four requests was fixed.
def retested_on(verified, monkeypatch, tmp_path, fid, page, name="r1", **at):
    approvals = signed_calls(verified, tmp_path, name, "--retest", fid)
    sql_replays(verified, monkeypatch, page, **at)
    return retest_cli(verified, name, fid, "--workers", "1", "--approvals", str(approvals))


@needs_opa
def test_a_retest_that_meets_a_sign_in_page_cannot_confirm_and_the_finding_stays_verified(verified, home, docker, monkeypatch, tmp_path):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "signin") == 1
    (e,) = retests()
    assert e["kind"] == "finding_retest_cannot_confirm" and "did not get the page the first proof got" in e["data"]["reason"], e["data"]["reason"]
    # The chain reads again, and the finding is the verified one it was.
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]] == f
    # The page is the proof's at every later retest: once the application answers itself, a fix reads as one.
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "fixed", "r2") == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"


@needs_opa
def test_a_retest_that_is_refused_with_400_cannot_confirm_and_says_what_to_ask(verified, home, docker, monkeypatch, tmp_path):
    # A client told `fixed` wrongly is worse than a tester asked to look.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "refused") == 1
    (e,) = retests()
    assert e["kind"] == "finding_retest_cannot_confirm" and "got status 400" in e["data"]["reason"], e["data"]["reason"]
    assert e["data"]["reason"].endswith("ask the client which of the two said no")
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]] == f


@needs_opa
def test_a_fixed_retest_written_on_a_sign_in_page_before_the_rule_still_reads_and_is_named(verified, home, docker, monkeypatch, tmp_path):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    real = web.judge_retest_replays
    with monkeypatch.context() as m:
        # The rule before, as the verifier of that day judged.
        m.setattr(web, "judge_retest_replays", lambda f, calls, *, first=None, settled_only=True: real(f, calls, settled_only=False))
        assert retested_on(verified, m, tmp_path, f["id"], "signin") == 0
    (e,) = retests()
    assert e["kind"] == "finding_retest_fixed"
    older = []
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT, older=older)}[f["id"]]["status"] == "fixed" and older == [f["id"]]


@needs_opa
def test_a_retest_another_machine_answered_never_says_fixed(verified, home, docker, monkeypatch, tmp_path):
    # Failed before the fix: a patched copy at another address read as fixed while the machine the
    # finding was seen on still ran the old code.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "fixed", address="172.18.0.9") == 1
    (e,) = retests()
    assert (e["kind"], e["data"]["reason"]) == ("finding_retest_cannot_confirm", web.RETEST_ELSEWHERE)
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]] == f
    # At the machine the finding was seen on, the same page says what it says.
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "fixed", "r2") == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"


@needs_opa
def test_a_fixed_finding_a_retest_sees_open_at_another_address_is_verified_again(verified, home, docker, monkeypatch, tmp_path):
    # The service moved after its fix, and three open replies at the new address left the finding
    # fixed. A finding must not stand as fixed on a name that leads to a machine that has it, and it is no older verdict.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "fixed") == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "attacked", "r2", address="172.18.0.9") == 0
    assert [e["kind"] for e in retests()] == ["finding_retest_fixed", "finding_retest_reproduced"]
    older = []
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT, older=older)}[f["id"]]["status"] == "verified" and older == []


@needs_opa
def test_a_fixed_retest_written_on_another_machines_replies_before_the_rule_still_reads_and_is_named(verified, home, docker, monkeypatch, tmp_path):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    with monkeypatch.context() as m:
        m.setattr(findings, "answered_elsewhere", lambda f, bodies, before=None: False)
        assert retested_on(verified, m, tmp_path, f["id"], "fixed", address="172.18.0.9") == 0
    older = []
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT, older=older)}[f["id"]]["status"] == "fixed" and older == [f["id"]]


@needs_opa
def test_a_retest_whose_proof_cannot_be_read_when_it_is_judged_writes_no_entry(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)

    def unread(engagement, finding):
        raise records.RecordError("record gone")

    monkeypatch.setattr(findings, "proof_page", unread)
    assert retested_on(verified, monkeypatch, tmp_path, f["id"], "fixed") == 1
    assert retests() == [] and "cannot be read, so no verdict is written: record gone" in capsys.readouterr().out


@needs_opa
def test_the_next_step_knight_verify_prints_after_emitting_a_retests_calls_names_the_retest(verified, home, docker, monkeypatch, tmp_path, capsys):
    # After knight verify --emit-calls --retest F, the line printed the next step as
    # knight verify --run-id <id> --approvals <folder>, with no --retest. Run as printed it is a plain verify, which plans
    # candidates alone, so the signed approvals go unused and the retest never runs; and a retest that wrote no call was
    # told no candidate needs a signature, though its finding is verified or fixed. Failed before the fix.
    # The retest's line is the whole command (engagement, scope and key included), and it
    # is run here as printed; a retest that wrote no file claims nothing of its calls' approvals.
    # Each value is quoted for the shell, so the line runs as printed with the scope
    # and the key in a folder whose name holds a space, read here as a shell reads it; and the line carries the scope pin
    # --expect-scope when the first step named it, and only then.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    spaced = tmp_path / "client work"
    spaced.mkdir()
    scope_file, key = spaced / verified[3].name, spaced / verified[2].name
    for source in (verified[3], scope.signature_path(verified[3]), verified[2]):
        shutil.copy(source, spaced / source.name)
    pin = decision.scope_sha256(verified[0])

    def base(run_id):
        return ["verify", ENGAGEMENT, "--scope", str(scope_file), "--pub", str(key), "--run-id", run_id]

    def printed(line, after):
        argv = shlex.split(line.split(after, 1)[1])
        assert argv[0] == "knight"
        return argv[1:]

    capsys.readouterr()
    assert cli.main([*base("r1"), "--expect-scope", pin, "--emit-calls", str(tmp_path / "calls-r1"), "--retest", f["id"]]) == 0
    line = capsys.readouterr().out.splitlines()[-1]
    assert line == ("sign each with knight approve --call, keep each approval under its call file's name, then run knight verify "
                    f"{ENGAGEMENT} --scope '{scope_file}' --pub '{key}' --run-id r1 --expect-scope {pin} --retest {f['id']} "
                    "--approvals <folder>")
    # The line as printed is the retest: with the approvals signed from those files, it records the retest's entry.
    approve_each(verified, tmp_path / "calls-r1", tmp_path / "approvals-r1", tmp_path)
    sql_replays(verified, monkeypatch, "fixed", [])
    run = [str(tmp_path / "approvals-r1") if word == "<folder>" else word for word in printed(line, "then run ")]
    assert cli.main([*run, "--workers", "1"]) == 0
    assert [e["kind"] for e in retests()] == ["finding_retest_fixed"]
    # A retest that writes no file (here emit_calls made to write none) gets a line of its own, the whole retest command,
    # which claims no call needs no signature: run as printed, this exploit class finding's calls are skipped, named.
    with monkeypatch.context() as m:
        m.setattr(verifier, "emit_calls", lambda *args, **kwargs: [])
        capsys.readouterr()
        assert cli.main([*base("r2"), "--emit-calls", str(tmp_path / "calls-r2"), "--retest", f["id"]]) == 0
        (line,) = capsys.readouterr().out.splitlines()
        # Here the first step named no --expect-scope, so the line names none.
        assert line == (f"no call file was written for the retest; run knight verify {ENGAGEMENT} --scope '{scope_file}' --pub '{key}' "
                        f"--run-id r2 --retest {f['id']}, which replays each call that needs no signed approval and names why it skips "
                        "any other")
        # The control: with no --retest, the words are as they were.
        assert cli.main([*base("r3"), "--emit-calls", str(tmp_path / "calls-r3")]) == 0
        assert capsys.readouterr().out.splitlines() == ["no candidate needs a signed approval for its replay calls"]
    assert cli.main([*printed(line.rsplit(",", 1)[0], "; run "), "--workers", "1"]) == 1
    assert verifier.NEEDS_APPROVALS in capsys.readouterr().out
    assert [e["kind"] for e in retests()] == ["finding_retest_fixed"]


@needs_opa
def test_a_retest_of_exploit_work_with_no_signed_approval_makes_no_call_and_writes_no_entry(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    tails = []
    sql_replays(verified, monkeypatch, "fixed", tails)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1") == 1
    out = capsys.readouterr().out
    assert f"skip {f['id']}: " in out and verifier.NEEDS_APPROVALS in out, out
    assert tails == [] and replay_calls("r1") == [] and retests() == []


@needs_opa
def test_a_retest_the_gate_refuses_writes_cannot_confirm_with_the_gates_reason_and_moves_nothing(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    why = "target juice-shop.lab.test is not in the signed scope"
    sql_replays(verified, monkeypatch, "fixed", refuse=why)
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    (e,) = retests()
    assert e["kind"] == "finding_retest_cannot_confirm" and why in e["data"]["reason"]
    assert [c["data"]["status"] for c in replay_calls("r1")] == ["refused"]
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "verified"


@needs_opa
def test_a_rejection_that_lands_between_a_retests_read_and_its_append_stops_the_entry(verified, home, docker, monkeypatch, tmp_path, capsys):
    # Its other half: a retest appends only when no entry since it read the
    # finding moved or named it, as knight findings reject checks. The reader also leaves such an entry moving nothing.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])

    def reject():
        # Once, after the retest's first pass: the finding is then dropped, and the later calls are refused to build.
        if not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]:
            assert cli.main(["findings", "reject", ENGAGEMENT, f["id"], "--reason", "the client took the app down", "--scope", str(verified[3]),
                             "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0

    sql_replays(verified, monkeypatch, "fixed", after=reject)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    out = capsys.readouterr().out
    (rejected,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]
    assert f"was moved or named by audit entry {rejected['seq']} after the retest read it" in out, out
    # A rejection moves its finding only when it verifies with the operator's pair, so the read is given
    # the operator's public key.
    assert retests() == [] and {g["id"]: g for g in findings.collect(ENGAGEMENT, public_key=verified[2])}[f["id"]]["status"] == "dropped"


@needs_opa
def test_retest_refuses_before_any_call_a_finding_it_does_not_retest(verified, home, docker, monkeypatch, tmp_path, capsys):
    found = scanned(verified, docker, monkeypatch, few=True)
    sent = answer(docker, monkeypatch, OPEN)
    candidate = found[0]["id"]
    # A candidate, an id the chain does not vouch for, and two ids at once.
    cases = [
        ([candidate], verifier.RETEST_STATUS.format(fid=candidate, status="candidate")),
        (["F-" + "0" * 24], verifier.RETEST_UNKNOWN.format(fid="F-" + "0" * 24, engagement=ENGAGEMENT)),
        ([candidate, candidate], verifier.RETEST_ONE),
    ]
    for ids, said in cases:
        capsys.readouterr()
        assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "r1",
                         *[w for fid in ids for w in ("--retest", fid)]]) == 2, ids
        assert said in capsys.readouterr().err, ids
    # A verified baseline finding whose row takes no control send is never retested (decision R2).
    assert verify(verified, "--workers", "1") == 0
    csp = next(g for g in findings.collect(ENGAGEMENT) if g["status"] == "verified" and g["standards"]["zap_plugin_id"] == 10038)
    sent.clear()
    capsys.readouterr()
    assert retest_cli(verified, "r1", csp["id"]) == 2
    assert verifier.RETEST_NO_CONTROL.format(fid=csp["id"]) in capsys.readouterr().err
    # --retest goes alone.
    for extra in (["--finding", csp["id"]], ["--json", "--dry-run"]):
        capsys.readouterr()
        assert retest_cli(verified, "r1", csp["id"], *extra) == 2, extra
        assert verifier.RETEST_ALONE in capsys.readouterr().err, extra
    assert sent == [] and retests() == []


# A fixed finding the tester rejected is dropped, so --retest refuses it
# before any call. This failed before: plan_retest read the finding fixed and planned the calls.


@needs_opa
def test_retest_refuses_a_fixed_finding_the_tester_rejected_before_any_call(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"
    assert cli.main(["findings", "reject", ENGAGEMENT, f["id"], "--reason", "the client says the fix was never deployed", "--scope", str(verified[3]),
                     "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0
    tails = []
    sql_replays(verified, monkeypatch, "attacked", tails)
    for flags in (["--emit-calls", str(tmp_path / "calls-r2")], ["--workers", "1"]):
        capsys.readouterr()
        assert retest_cli(verified, "r2", f["id"], *flags) == 2, flags
        assert verifier.RETEST_STATUS.format(fid=f["id"], status="dropped") in capsys.readouterr().err, flags
    assert tails == [] and replay_calls("r2") == [] and not (tmp_path / "calls-r2").exists()
    assert [e["kind"] for e in retests()] == ["finding_retest_fixed"]
    # Read with the operator's public key, as a rejection moves its finding only when it verifies.
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT, public_key=verified[2])}[f["id"]]["status"] == "dropped"


# --- knight findings shows fixed and the latest retest ----------------------------------
# The listing names a verified or fixed finding's latest retest, its result, chain entry and run, under its lines, and
# its reason when it moved nothing. This failed before the commit: the listing named no retest.


@needs_opa
def test_knight_findings_shows_a_fixed_finding_and_its_latest_retest_with_its_chain_entry(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    capsys.readouterr()
    # A verified finding no retest has named lists no retest line.
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert "latest retest" not in capsys.readouterr().out
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0
    (fixed,) = retests()
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, "--status", "fixed"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"{f['id']}  fixed "), out
    # The retest that moved the finding is the entry its verification line names, which says why; this line adds its run.
    assert f"{'':<28}latest retest: fixed in entry {fixed['seq']}, run r1\n" in out, out
    # A later retest the gate refuses moves nothing, and the listing names it as the latest.
    approvals = signed_calls(verified, tmp_path, "r2", "--retest", f["id"])
    why = "target juice-shop.lab.test is not in the signed scope"
    sql_replays(verified, monkeypatch, "fixed", refuse=why)
    assert retest_cli(verified, "r2", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    later = retests()[-1]
    assert later["kind"] == "finding_retest_cannot_confirm"
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if "latest retest" in line]
    assert lines == [f"{'':<28}latest retest: cannot confirm in entry {later['seq']}, run r2: {later['data']['reason']}"], lines
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"


@needs_opa
def test_a_retest_a_later_scan_overtook_writes_no_entry_and_says_the_finding_keeps_its_status(verified, home, docker, monkeypatch, tmp_path, capsys):
    # A retest refused because a scan reported the
    # finding again after its first replay entry said "it stays a candidate for the next knight verify", which is wrong
    # for a verified or fixed finding. Failed before the change: the candidate words were printed.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])

    def scan_again():
        # The same active scan finishes again once every retest call is recorded, so it reports the finding after them.
        raw = json.dumps(ACTIVE_REPORT).encode()
        alerts = [{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
        call = {**ZAP_SCAN, "run_id": "za2", "profile": "active", "inputs": {**ZAP_SCAN["inputs"], "scan_minutes": 1, "policy": "lab-1"}}
        run.write_record(run.Result("done", {**call, "resolved_address": "172.18.0.2"}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})

    sql_replays(verified, monkeypatch, "fixed", after=scan_again)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    out = capsys.readouterr().out
    scan_seq = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "za2"][0]
    first = replay_calls("r1")[0]["seq"]
    assert (f"finding {f['id']} was reported again by audit entry {scan_seq}, after its replay entry {first}, so no retest entry is written "
            "on that replay; it stays verified until the next knight verify --retest") in out, out
    assert "candidate" not in out and retests() == []
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "verified"


# --- The live retest test, rehearsed against the fake daemons -----------------------------------
# tests/live/test_m3b_retest.py needs the lab and the CI runner marker, which no developer machine has, so its first run
# would be the lab job's. These run its own fixture, moves and five steps here: the fixture with the lab's helpers and
# docker faked, and the steps on knight-net's fake daemon, each replay answered with what the lab's retest service
# itself (lab/lure/server.py retest_reply) answers the request the call's argv names. The
# fixture called lab's helpers after knight_net had linked knight-net's socket to the lanes daemon's, where
# a fresh daemons.lanes() refuses. Both tests failed before the change.

RETEST_ROOT = Path(__file__).resolve().parents[1]
# The address the fake knight-net daemon's name lookup gives the retest service while it runs.
RETEST_ADDRESS = "172.18.0.9"
# What ZAP's active scan reports on the retest service's search, in the shape of ACTIVE_REPORT.
RETEST_REPORT = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://retest.lab.test:80", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "http://retest.lab.test/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


def _source_module(name, path):
    """A module loaded from `path` under `name`, writing no bytecode: lab/lure is a build folder whose hash a
    __pycache__ would move, and no unit run puts tests/live on the import path. It is named in sys.modules while it runs,
    since a dataclass reads its own module there, and taken out after."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
        del sys.modules[name]
    return mod


# A retest replays one finding and writes its one retest entry, and access candidates are judged by a plain knight
# verify. The swaps are guarded as the callbacks are. Failed on the unguarded form: the retest judged the access
# candidate too and wrote its verdict.
@needs_opa
def test_a_retest_on_an_engagement_holding_an_access_candidate_writes_no_swap_verdict(verified, home, docker, monkeypatch, tmp_path, capsys):
    import test_findings_access as access_tests

    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    access_tests.judged_scan(run_id="s9")
    (candidate,) = [g for g in findings.collect(ENGAGEMENT) if findings.is_access(g)]
    assert candidate["status"] == "candidate"
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0, capsys.readouterr().err
    (e,) = retests()
    assert e["kind"] == "finding_retest_fixed" and e["data"]["finding"] == f["id"]
    assert [x for x in audit.entries(ENGAGEMENT) if x["kind"] in findings.VERDICTS and x["data"].get("finding") == candidate["id"]] == []
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}
    assert (got[f["id"]]["status"], got[candidate["id"]]["status"]) == ("fixed", "candidate")
    # The control: a plain knight verify of the candidate judges it, so the retest's silence is the guard's.
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v2",
                     "--finding", candidate["id"]]) == 0, capsys.readouterr().err
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[candidate["id"]]["status"] == "verified"


# Its twin, for the callbacks. A retest passes no `only`, so unguarded, callbacks() listed every callback candidate and
# the retest judged it after its replays. Failed on the unguarded form: the retest wrote the probe's verdict.
@needs_opa
def test_a_retest_on_an_engagement_holding_a_callback_candidate_writes_no_callback_verdict(verified, home, docker, monkeypatch, tmp_path, capsys):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    oast_scan(run_id="o9")
    (probe,) = verifier.callbacks(ENGAGEMENT)
    listening(monkeypatch, listener_log(CB_TOKEN))
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0, capsys.readouterr().err
    (e,) = retests()
    assert e["kind"] == "finding_retest_fixed" and e["data"]["finding"] == f["id"]
    assert [x for x in audit.entries(ENGAGEMENT) if x["kind"] in findings.VERDICTS and x["data"].get("finding") == probe["id"]] == []
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}
    assert (got[f["id"]]["status"], got[probe["id"]]["status"]) == ("fixed", "candidate")
    # The control: a plain knight verify of the probe judges it, so the retest's silence is the guard's.
    (o,) = cb_verify(verified, run_id="v2", only=[probe["id"]]).outcomes
    assert (o.finding, o.result) == (probe["id"], "reproduced"), o


def _live_retest():
    return _source_module("live_m3b_retest_rehearsed", RETEST_ROOT / "tests" / "live" / "test_m3b_retest.py")


def test_the_live_retest_fixture_starts_the_lab_before_knight_net_and_moves_the_service_on_the_daemon_it_was_handed(monkeypatch):
    import livelab
    from knight import daemons, lab

    live = _live_retest()
    order = []
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(lab, "up", lambda **asked: order.append(("up", asked)))
    monkeypatch.setattr(lab, "retest_fixed", lambda fixed: order.append(("switch", fixed)))
    monkeypatch.setattr(lab, "status", lambda: order.append(("status",)) or {lab.RETEST_SERVICE: "healthy"})
    lanes = daemons.Daemon("lanes", "unix:///run/lanes.sock")

    class Request:
        def getfixturevalue(self, name):
            assert name == "knight_net"
            order.append(("knight_net",))
            # From here knight-net's socket is linked to the lanes daemon's: a lab helper would resolve the lanes daemon
            # afresh and be refused, so each one now fails the test.
            for helper in ("up", "retest_fixed", "status"):
                monkeypatch.setattr(lab, helper, lambda *a, _helper=helper, **k: pytest.fail(f"lab.{_helper} ran after knight_net linked the socket"))
            return object(), ["--allow-rootful"], lanes

    ran = []
    monkeypatch.setattr(livelab, "docker", lambda *args, daemon=None, **options: ran.append((args, daemon, options.get("input")))
                        or subprocess.CompletedProcess(args, 0, "healthy\n", ""))
    steps = live.retest_net.__wrapped__(Request())
    flags, handed, moves = next(steps)
    assert order == [("up", {"verify": True}), ("switch", False), ("status",), ("knight_net",)]
    assert flags == ["--allow-rootful"] and handed is lanes
    moves.switch(True)
    moves.stop()
    moves.start()
    with pytest.raises(StopIteration):
        next(steps)
    # Every move ran on the daemon knight_net handed back, the switch as the compose command lab.retest_fixed runs.
    assert {daemon for _, daemon, _ in ran} == {lanes}
    switch = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.RETEST_SWITCH, "run", "--rm", "--no-deps", "-T", lab.RETEST_SWITCH)
    inspect = ("inspect", "--format", "{{.State.Health.Status}}", live.CONTAINER)
    assert ran == [(switch, lanes, "fixed\n"), (("stop", live.CONTAINER), lanes, None), (("start", live.CONTAINER), lanes, None), (inspect, lanes, None),
                   # The teardown: the service started, then its switch cleared.
                   (("start", live.CONTAINER), lanes, None), (inspect, lanes, None), (switch, lanes, "open\n")]


class _Wire:
    """The capture of a rehearsal on the fake daemons: a pcap file at `path`, written whole again after each packet, which
    the live test's own witness reads and judges. The guard's address stands for Knight's side; Juice Shop is the lab's
    other host. The words test_m3b_exit asks Docker for are answered here: the lab's hosts, its gateway, and the sentinel
    `flushed` sends and waits for."""

    KNIGHT, OTHER, GATEWAY = "172.18.0.20", "172.18.0.2", "172.18.0.1"

    def __init__(self, monkeypatch, path):
        import test_m3b_exit
        import witness

        self.path, self.records, self.judged, self.at = path, [], [], RETEST_ADDRESS
        self.write()
        # The shard's environment as GitHub sets it, whatever machine runs this: with GITHUB_ACTIONS true and no capture
        # the witness refuses to pass, so the rehearsal brings its own.
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("KNIGHT_WITNESS_PCAP", str(path))
        judge = witness.judge

        def judged(*args, **kwargs):
            self.judged.append(judge(*args, **kwargs))
            return self.judged[-1]

        monkeypatch.setattr(witness, "judge", judged)
        # The live module's own names alone, so the run loop's sys and images stay what they are.
        monkeypatch.setattr(test_m3b_exit, "sys", types.SimpleNamespace(platform="linux"))
        monkeypatch.setattr(test_m3b_exit, "images", types.SimpleNamespace(ensure=lambda name, daemon: f"knight-{name}:stand-in"))
        monkeypatch.setattr(test_m3b_exit, "lab_hosts", lambda lanes: {self.at, self.OTHER})
        monkeypatch.setattr(test_m3b_exit, "gateways", lambda lanes: {self.GATEWAY})
        monkeypatch.setattr(test_m3b_exit, "_docker", self.docker)

    def write(self):
        import test_witness

        self.path.write_bytes(test_witness.pcap(self.records))

    def packet(self, src, dst, sport, dport):
        import test_witness

        # Each packet a microsecond after the one before it at least, the capture's own unit, and never before the time it is sent.
        at = max(-(-time.time_ns() // 1000), self.records[-1][0] * 10**6 + self.records[-1][1] + 1 if self.records else 0)
        self.records.append((at // 10**6, at % 10**6, test_witness.eth(test_witness.ipv4(src, dst, sport, dport))))
        self.write()

    def call(self, port):
        """What a tool run puts on the wire: Knight's side to the service, where it is `at`, on `port`, and the reply."""
        self.packet(self.KNIGHT, self.at, 40000, port)
        self.packet(self.at, self.KNIGHT, port, 40000)

    def docker(self, *args, daemon, **options):
        """The one command `flushed` runs: the sentinel, a connection attempt on a port no call uses."""
        assert args[0] == "run" and args[args.index("--entrypoint") + 1] == "nmap", args
        self.packet("172.18.0.30", args[-1], 41000, int(args[args.index("-p") + 1]))
        return ""


def _rehearse_the_live_retest(tmp_path, monkeypatch, capsys, on_the_wire, back=RETEST_ADDRESS):
    """The live retest test's five steps on the fake daemons, `on_the_wire` called with the wire and the live module while
    each tool runs; a started service comes `back` at that address. Returns the live module, knight-net's fake daemon, the wire and the steps to take."""
    import test_run as run_lab

    live = _live_retest()
    lure = _source_module("lure_for_the_retest_rehearsal", RETEST_ROOT / "lab" / "lure" / "server.py")
    wire = _Wire(monkeypatch, tmp_path / "lab.pcap")
    # knight-net's fake daemon as the CI runner stands in for it, with its rows passing and the marker root's.
    lanes, net, _sock = run_lab._two_daemons(monkeypatch, tmp_path)
    run_lab._net_rows(monkeypatch, macos=False)
    run_lab._ci_marker(monkeypatch, tmp_path, "root")
    net.names[live.TARGET] = RETEST_ADDRESS

    def scan(r):
        on_the_wire(wire, live)
        return json.dumps(RETEST_REPORT).encode()

    net.answers["zap.active"] = scan
    switch = {"fixed": False}
    calls = itertools.count(10)

    def replay(r):
        # What the replay tool prints: one line per send of the call's request, then the control send's line when the
        # call carries one, each reply the retest service's own for that request target.
        on_the_wire(wire, live)
        word = {flag: r.argv[r.argv.index(flag) + 1] for flag in ("--method", "--path", "--host-header", "--sends")}
        targets = [(word["--path"], False)] * int(word["--sends"])
        if "--controls" in r.argv:
            targets.append((r.argv[r.argv.index("--control-path") + 1], True))
        lines, (hour, minute) = [], divmod(next(calls), 60)  # a time of its own for each call, as the real tool's lines have
        for n, (target, control) in enumerate(targets, 1):
            status, ctype, body, _extra = lure.retest_reply(target, switch["fixed"])
            lines.append({"send": n, **({"control": True} if control else {}), "status": status, "headers": [["Content-Type", ctype]],
                          "request_sha256": findings.request_bytes(word["--method"], target, word["--host-header"])[1],
                          "body_b64": base64.b64encode(body.encode()).decode(), "body_truncated": False, "started": f"2026-12-10T{10 + hour}:{minute:02d}:0{n}.000000Z"})
        return b"".join(json.dumps(line).encode() + b"\n" for line in lines)

    net.answers["replay.active"] = replay
    # The moves: the switch is the service's own flag; a stopped service's name no longer resolves on the lab network,
    # as Docker's resolver answers only for a running container, and it resolves again once it is started.
    def start():
        net.names[live.TARGET] = wire.at = back

    moves = live.Moves(switch=lambda fixed: switch.update(fixed=fixed), stop=lambda: net.names.pop(live.TARGET), start=start)
    return live, net, wire, lambda: live.five_steps(tmp_path, capsys, ["--allow-rootful"], lanes.daemon, moves)


@needs_opa
def test_the_live_retest_tests_five_steps_pass_on_the_fake_daemons_with_the_retest_services_own_replies(home, tmp_path, monkeypatch, capsys):
    live, net, wire, steps = _rehearse_the_live_retest(tmp_path, monkeypatch, capsys, lambda wire, live: wire.call(live.PORT))
    eng = steps()
    # The witness judged the wire of the scan and of the three retests that settled, and found nothing against any of them.
    # Failed on CI before the wire: with GITHUB_ACTIONS true and no capture, the scan's own witness refused.
    assert wire.judged == [[], [], [], []]
    # Every call ran on knight-net's daemon: the scan, and the replays of the verify and of the three retests that reached
    # the service, three each. The stopped step's first call ended at the name lookup, refused, so no tool ran and the
    # run sent nothing more; its retest entry is cannot confirm with that reason (step 4 above).
    assert [r.profile_id for r in net.tools].count("zap.active") == 1 and [r.profile_id for r in net.tools].count("replay.active") == 12
    assert {e["data"]["daemon"]["host"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("daemon")} == {net.daemon.host}
    down = [e["data"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("run_id") == "retest-down"]
    assert [(d["status"], d["reasons"]) for d in down] == [("refused", [f"cannot resolve '{live.TARGET}' on the knight-lab network"])], down
    (entry,) = [e["data"] for e in audit.entries(eng) if e["kind"] == "finding_retest_cannot_confirm"]
    assert entry["reason"] == f"replay call 1 of 3 was refused, so it gave no replies to judge: cannot resolve '{live.TARGET}' on the knight-lab network", entry
    assert entry["replay_entries"] == [e["seq"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("run_id") == "retest-down"]


@needs_opa
def test_the_live_retest_tests_five_steps_pass_when_the_service_comes_back_at_another_address(home, tmp_path, monkeypatch, capsys):
    # Docker may give a started container another address, and nothing in the lab pins the retest service's. Its open page
    # there still opens the finding again, so step 5 holds wherever the service comes back.
    live, net, wire, steps = _rehearse_the_live_retest(tmp_path, monkeypatch, capsys, lambda wire, live: wire.call(live.PORT), back="172.18.0.11")
    eng = steps()
    assert wire.judged == [[], [], [], []] and [r.profile_id for r in net.tools].count("replay.active") == 12
    assert {e["data"]["resolved_address"] for e in audit.entries(eng) if e["kind"] == "call" and e["data"].get("run_id") == "retest-reopen"} == {"172.18.0.11"}


@needs_opa
def test_the_live_retest_test_fails_when_a_packet_goes_to_another_lab_host(home, tmp_path, monkeypatch, capsys):
    # The rehearsal's witness judges: one packet to Juice Shop beside the scan's own, and the first step fails by its name.
    def astray(wire, live):
        wire.call(live.PORT)
        wire.packet(wire.KNIGHT, wire.OTHER, 40001, live.PORT)

    _live, net, wire, steps = _rehearse_the_live_retest(tmp_path, monkeypatch, capsys, astray)
    with pytest.raises(AssertionError) as caught:
        steps()
    assert caught.traceback[-1].name == "witnessed"
    ((reason,),) = wire.judged
    assert f"{wire.KNIGHT} sent to {wire.OTHER} but the running call was approved for {RETEST_ADDRESS}" in reason
    assert [r.profile_id for r in net.tools] == ["zap.active"]


@needs_opa
def test_the_live_retest_test_fails_on_a_capture_that_shows_none_of_the_calls_packets(home, tmp_path, monkeypatch, capsys):
    # A silent capture agrees with any chain, so the witness refuses one: the scan ran and nothing of it is on the wire.
    import witness

    _live, net, wire, steps = _rehearse_the_live_retest(tmp_path, monkeypatch, capsys, lambda wire, live: None)
    with pytest.raises(witness.CaptureError, match=f"holds no packet to or from {RETEST_ADDRESS}"):
        steps()
    assert wire.judged == [[]] and [r.profile_id for r in net.tools] == ["zap.active"]


# --- five plan_retest refusals no other test reaches ------
# plan_retest refuses a verified finding of another lane, one a callback confirmed, one a replay cannot judge now, one
# whose location lacks a field and one whose reproduce block names another request, each before any call. No test
# reached these five raises, so deleting a raise, or the message it formats, left every test green. Each case hands
# plan_retest the finding knight verify verified, changed in one field, and asserts the refusal's words as written.


@needs_opa
def test_plan_retest_refuses_each_finding_it_cannot_retest_in_its_own_words(verified, home, docker, monkeypatch, tmp_path):
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    fid = f["id"]
    assert verifier.plan_retest(ENGAGEMENT, [fid], {})[1].finding == fid  # the finding as verified is retested
    other_request = dict(f["reproduce"]["request"], param="another")
    cases = [
        (dict(f, lane="net"), f"finding {fid} is of lane 'net', and only web findings are retested"),
        (dict(f, reproduce=dict(f["reproduce"], callback={"token": "t"})),
         f"finding {fid} was confirmed by a callback, and callback rows are not retested yet (decision R6)"),
        (dict(f, found_by={"tool": "nuclei", "profile": "templates"}),
         f"finding {fid} cannot be replayed now: found by nuclei/templates, and "),
        (dict(f, location=dict(f["location"], host=None)),
         f"finding {fid} of lane 'web' is not replayed: the lane's findings lack the location fields knight verify groups "
         "and replays by (scheme, host, port, method, path and param)"),
        (dict(f, reproduce=dict(f["reproduce"], request=other_request)),
         f"finding {fid}'s reproduce block names another request than its location, so the retest would not replay its proof"),
    ]
    real = findings.collect_complete
    for changed, words in cases:
        with monkeypatch.context() as m:
            m.setattr(findings, "collect_complete", lambda engagement, upto=None, changed=changed, **kw: [changed if g["id"] == fid else g for g in real(engagement, upto=upto, **kw)])
            with pytest.raises(verifier.VerifierError) as refused:
                verifier.plan_retest(ENGAGEMENT, [fid], {})
        assert str(refused.value).startswith(words), (words, str(refused.value))


# --- a mutant no test caught --------------------------------------------------
# verifier.py:1379: a retest keeps the reproduce block it replayed, so the schema check before its entry reads the
# finding's own block, never the one a verify verdict would build from the replays. Stage 1 left that line alive: no
# test made the two blocks differ. Here the verdict's block is made one the schema refuses, and the retest still lands.


@needs_opa
def test_a_retest_whose_own_reproduce_block_is_broken_is_refused_in_words_and_writes_no_entry(verified, home, docker, monkeypatch, tmp_path, capsys):
    # Turned. The old rule checked a retest's entry with the block it replayed alone, and recorded this one.
    # A verdict is held to the block of its own replays now, by the writer and the reader both, so a broken one is refused.
    # Failed before: the writer crashed on the block, a KeyError under the chain's lock.
    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    real_shape = verifier._shape

    def broken(row, g, *shape):
        """The lane part, whose verdict would build a reproduce block the schema refuses."""
        part = real_shape(row, g, *shape)

        def blocks(*args, **kwargs):
            return {"not": "a reproduce block"}, part.blocks(*args, **kwargs)[1]
        return dataclasses.replace(part, blocks=blocks)

    monkeypatch.setattr(verifier, "_shape", broken)
    capsys.readouterr()
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 1
    out = capsys.readouterr().out
    assert f"finding {f['id']} would break {web.FINDING_SCHEMA_PATH} with this verdict (finding." in out and "so no verdict is written" in out, out
    assert "retest: 0 reproduced, 0 fixed, 0 cannot confirm, 1 unrecorded" in out, out
    # No entry, and the finding is as it was, in a listing that still reads.
    assert retests() == [] and {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]] == f


# An access finding is judged on its swap call's
# record, and a retest replays a request, so it is never retested. Failed before: the writer refused it only at the
# replay table's source check, "cannot be replayed now", and the reader sent a retest entry on it to the swap judge.
def test_a_two_account_reads_finding_is_never_retested_by_name(verified, home, capsys):
    import test_findings_access as access_tests

    access_tests.judged_scan(run_id="s1")
    (out,) = verifier.verify(ENGAGEMENT, "v1", verified[0], verified[2]).outcomes
    assert out.result == "reproduced", out
    (f,) = [g for g in findings.collect(ENGAGEMENT) if findings.is_access(g)]
    assert f["status"] == "verified"
    before = len(audit.entries(ENGAGEMENT))
    with pytest.raises(verifier.VerifierError) as refused:
        verifier.verify(ENGAGEMENT, "r1", verified[0], verified[2], retest=[f["id"]])
    assert "two-account read" in str(refused.value), str(refused.value)
    assert str(refused.value) == verifier.RETEST_ACCESS.format(fid=f["id"])
    assert len(audit.entries(ENGAGEMENT)) == before
    # The reader refuses a retest entry on such a finding in its own words, whatever else it holds.
    entry = audit.append(ENGAGEMENT, "finding_retest_fixed", {
        "finding": f["id"], "result": "fixed", "by": dict(findings.VERIFIER), "replay_entry": None, "run_id": "r1",
        "reproduce_sha256": findings.reproduce_sha256(f), "scope_sha256": decision.scope_sha256(verified[0])})
    with pytest.raises(findings.FindingError) as stopped:
        findings.collect(ENGAGEMENT)
    assert str(stopped.value) == (f"audit entry {entry['seq']}, a finding_retest_fixed entry for finding {f['id']}, is a retest of a "
                                  "two-account read's finding, which is judged on its swap call's record and never retested")


# verifier.py:387 survived stage 1 and stage 2: no test set a field of a Retest, so frozen=False
# left every test green. A retest's finding, chain head and the two hashes it binds are fixed once it is planned.
def test_a_planned_retest_cannot_be_changed_after_it_is_made():
    retest = verifier.Retest("F-" + "a" * 24, 7, "b" * 64, "c" * 64)
    for name, value in (("finding", "F-" + "d" * 24), ("head", 8), ("reproduce_sha256", "e" * 64), ("scope_sha256", "f" * 64)):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(retest, name, value)


# --- the operator's key reaches every read of knight verify ------ The reader counts
# a finding rejection only when it verifies with the operator's pair, and refuses a
# chain holding one when it is read with no key (findings.collect_complete). knight verify passes the key it was given
# to each read: the plan, the plan --emit-calls writes from, the callback list and the findings each verdict is judged
# against. Dropping it at any of the four left every test passing, since no test ran knight verify over a chain that
# holds a signed rejection; each failed here with the key dropped at its site, one site at a time.


@needs_opa
def test_knight_verify_reads_a_chain_holding_a_signed_rejection_with_the_operators_key(verified, home, docker, monkeypatch, tmp_path, capsys):
    found = scanned(verified, docker, monkeypatch, few=True)
    rejected = found[0]
    assert cli.main(["findings", "reject", ENGAGEMENT, rejected["id"], "--reason", "a false positive", "--scope", str(verified[3]),
                     "--key", str(verified[1]), "--pub", str(verified[2]), "--no-passkey"]) == 0
    # --emit-calls plans from the same read: a baseline scan's findings need no signature, so it writes none.
    capsys.readouterr()
    assert verify(verified, "--emit-calls", str(tmp_path / "calls")) == 0
    assert "no candidate needs a signed approval for its replay calls" in capsys.readouterr().out
    answer(docker, monkeypatch, OPEN)
    assert verify(verified, "--workers", "1") == 0
    judged = {e["data"]["finding"] for e in verdicts()}
    # Every other candidate the plan replays is judged; the one the operator rejected is dropped and never replayed.
    assert rejected["id"] not in judged and judged
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT, public_key=verified[2])}[rejected["id"]] == "dropped"


# --- only a retest takes a verified or fixed finding --------------------- The retest widened findings.request
# to a verified or fixed finding for every caller, not only its retest: a knight run
# call, or a loop's, of replay.request or replay.active was built for such a finding, and replay.send and replay.race
# were refused only later, by the method check. A replay call outside knight verify --retest now takes a candidate
# alone, refused at the status check in its own words. Failed before the fix: request and active were built, and send
# and race were refused in the method check's words.


@needs_opa
def test_a_replay_call_outside_a_retest_never_takes_a_verified_or_fixed_finding(verified, home, docker, monkeypatch, tmp_path):
    from test_replay import RACE_BODY, member, race_call, send_call
    from test_run import REPLAY

    f = sql_verified_by_knight(verified, docker, monkeypatch, tmp_path)
    pin = member(home, RACE_BODY)
    loc = f["location"]
    plain = {"finding": f["id"], "scheme": loc["scheme"], "port": loc["port"]}
    calls = {"request": {**REPLAY, "inputs": plain}, "active": {**REPLAY, "profile": "active", "inputs": plain},
             "send": send_call(f, pin), "race": race_call(f, pin, sends=2, limit=1)}

    def refused(status):
        for name, call in calls.items():
            dry = run.execute(dict(call), verified[0], verified[2], dry_run=True)
            # A read replay's refusal names where a verified or fixed finding is replayed; a send or a race, which no
            # retest makes, keeps the candidate words alone.
            hint = "" if name in ("send", "race") else "; a verified or fixed finding is replayed by knight verify --retest alone"
            assert (dry.status, dry.reasons) == ("refused", [f"finding {f['id']} is {status}, and only a candidate is replayed{hint}"]), name

    refused("verified")
    # Whatever statuses a caller passes, a state-changing replay (send, race) takes a candidate alone, since no retest
    # makes one (run.replay_request): knight approve --call passes REPLAYED, and still signs no such call.
    for name in ("send", "race"):
        dry = run.execute(dict(calls[name]), verified[0], verified[2], dry_run=True, statuses=findings.REPLAYED)
        assert (dry.status, dry.reasons) == ("refused", [f"finding {f['id']} is verified, and only a candidate is replayed"]), name
    # The retest itself still replays the verified finding with its signed calls and shows it fixed; a fixed finding is
    # then refused to every call outside a retest the same way.
    approvals = signed_calls(verified, tmp_path, "r1", "--retest", f["id"])
    sql_replays(verified, monkeypatch, "fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(approvals)) == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"
    refused("fixed")


# knight verify hands the run loop REPLAYED for a retest's own
# calls alone. A plain verify, and the dry runs of its --emit-calls, hand a candidate alone, so a finding verified between
# the plan and its call is never replayed there. Failed with either site handing REPLAYED whatever the run (two
# mutants written by hand): a plain run's list held REPLAYED.
@needs_opa
def test_only_a_retest_hands_the_run_loop_a_verified_or_fixed_finding(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    real = run.execute

    def emitted(name, *flags):
        statuses = []
        with monkeypatch.context() as m:
            m.setattr(run, "execute", lambda c, *a, **k: statuses.append(k.get("statuses")) or real(c, *a, **k))
            assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", name,
                             "--emit-calls", str(tmp_path / f"calls-{name}"), *flags]) == 0
        approve_each(verified, tmp_path / f"calls-{name}", tmp_path / f"approvals-{name}", tmp_path)
        return statuses

    def handed(page):
        statuses = []
        sql_replays(verified, monkeypatch, page)
        fake = dispatch.execute_many
        monkeypatch.setattr(dispatch, "execute_many", lambda calls, *a, **k: statuses.append(k.get("statuses")) or fake(calls, *a, **k))
        return statuses

    assert emitted("v1", "--finding", f["id"]) == [findings.CANDIDATE] * 3
    plain = handed("attacked")
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--finding", f["id"],
                     "--workers", "1", "--approvals", str(tmp_path / "approvals-v1")]) == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "verified"
    assert plain and set(plain) == {findings.CANDIDATE}
    again = emitted("r1", "--retest", f["id"])
    assert again and set(again) == {findings.REPLAYED}
    retested = handed("fixed")
    assert retest_cli(verified, "r1", f["id"], "--workers", "1", "--approvals", str(tmp_path / "approvals-r1")) == 0
    assert {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]["status"] == "fixed"
    assert retested and set(retested) == {findings.REPLAYED}


# --- Off the lab, an exploit class replay is one call of three sends -------------
# Part 13 marks knight-net used up at an exploit class call's first road, so a replay of an active scan's finding as
# three calls of one send was refused at its second call ("is marked for recreate") and the finding stayed a candidate
# for good. Off the lab it is one call of every send: one approval, one road, one mark, judged in the shape the chain
# reader already judges (a verdict that cites one call of three sends). The mark's own rule is unchanged.
OFF_LAB_RELAY = {"pid": 4242, "started": 1766300000.5}


def _active_record(report, run_id, off_lab, origin=None):
    """One ZAP active scan's record of `report`, written as the run loop writes it; `off_lab`, its start naming the net
    relay, as an off-lab call's start does (commit.entry_data's `net_relay`), so the chain says the scan went off the
    lab. The target stays the lab's name, which the stand-in daemons answer; off the lab is the start entry's word alone."""
    raw = json.dumps(report).encode()
    alerts = [{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    origin = origin or {"scheme": "http", "port": 3000}
    call = {**ZAP_SCAN, "run_id": run_id, "profile": "active",
            "inputs": {**ZAP_SCAN["inputs"], **({"scheme": origin["scheme"], "port": origin["port"]} if origin["scheme"] == "https" else {}),
                       "scan_minutes": 1, "policy": "lab-1"}}
    extra = {"origin": origin}
    if off_lab:
        call_id = hashlib.sha256(run_id.encode()).hexdigest()[:32]
        start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {
            "call_id": call_id, "run_id": run_id, "lane": "web", "tool": "zap", "plan": None, "target": call["target"], "address": None,
            "daemon": {"name": "knight-net", "host": "unix:///knight-test/net.sock", "id": "net-1"}, "net_relay": OFF_LAB_RELAY})
        extra |= {"call_id": call_id, "start_entry": start["seq"]}
    run.write_record(run.Result("done", {**call, "resolved_address": "172.18.0.2"}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=alerts), extra)


def active_scanned_off_lab(report=None):
    """The active scan's findings, the scan gone off the lab (_active_record); its one finding when it has one."""
    _active_record(report or ACTIVE_REPORT, "za", True)
    found = sorted((f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active"), key=lambda f: f["id"])
    return found[0] if report is None else found


@needs_opa
def test_the_replay_s_shape_is_never_read_from_a_chain_that_does_not_verify(verified, home, docker, monkeypatch):
    # A line changed on the disk could say that a scan went off the lab, or that it did not.
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    assert verifier._one_call(verifier._by_seq(ENGAGEMENT), f)
    path = audit.chain_path(ENGAGEMENT)
    text = path.read_text(encoding="utf-8")
    assert text.count('"pid": 4242') + text.count('"pid":4242') == 1
    path.write_text(text.replace('"pid": 4242', '"pid": 4243').replace('"pid":4242', '"pid":4243'), encoding="utf-8")
    with pytest.raises(audit.AuditError):
        audit.entries(ENGAGEMENT)
    assert verifier._by_seq(ENGAGEMENT) == {}


# A second SQL injection at another request of the same scan: its own group, its own road.
SECOND_PATH = "/rest/products/search?name=%27%28"
TWO_REQUESTS = {**ACTIVE_REPORT, "site": [{**ACTIVE_REPORT["site"][0], "alerts": [{**ACTIVE_REPORT["site"][0]["alerts"][0], "instances": [
    ACTIVE_REPORT["site"][0]["alerts"][0]["instances"][0],
    {**ACTIVE_REPORT["site"][0]["alerts"][0]["instances"][0], "uri": f"http://juice-shop.lab.test:3000{SECOND_PATH}", "param": "name"}]}]}]}


def _replay_lines(fs, method, path, host, sends, tail, page="attacked", status=None, fixed=False, control_body=None):
    """The replay tool's lines for one call: a lone quote at an attacked path gets the database's error, unless `fixed`;
    the control send gets `control_body` when given, else the page `page` names."""
    attacked = any(path == f["location"]["path"] for f in (fs if isinstance(fs, list) else [fs])) and not fixed
    body = b"SQLITE_ERROR" if attacked else b"[]"
    lines = [{"send": n, "request_sha256": findings.request_bytes(method, path, host)[1],
              "status": (status(n) if status else (500 if attacked else 200)), "headers": OPEN,
              "body_b64": base64.b64encode(body).decode(), "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"}
             for n in range(1, int(sends) + 1)]
    if "--controls" in tail:
        control = tail[tail.index("--control-path") + 1]
        held = control_body if control_body is not None else b"SQLITE_ERROR" if page == "static" else b"[]"
        lines.append({"send": int(sends) + 1, "control": True, "request_sha256": findings.request_bytes(method, control, host)[1], "status": 200,
                      "headers": OPEN, "body_b64": base64.b64encode(held).decode(),
                      "body_truncated": False, "started": "2026-10-29T10:00:00.000000Z"})
    return lines


def _road(verified, monkeypatch, fs, *, halted_at=None, **answer):
    """dispatch.execute_many stood in for, the road off the lab included: each call is built as the run loop builds it (a
    dry run), and an exploit class call goes through the real run.through_route with stand-ins for the relay and
    the turn (daemons.open_route and close_route), its spend mark the real one on daemon net-1. A call the road refuses
    is recorded refused with the road's words; `halted_at` halts the engagement after that many sends of a call, which
    then ends halted; `answer` goes to _replay_lines. Gives the roads opened and every call's argv."""
    opened, tails = [], []

    class Proc:
        pid = 4242

    monkeypatch.setattr(daemons, "open_route", lambda *a, **k: opened.append(1) or daemons.NetRoute(Proc(), 1766300000.5, turned=True))
    monkeypatch.setattr(daemons, "close_route", lambda route, deadline=None: ({"connections": 1, "refused": 0, "to_target": 5, "from_target": 7}, []))
    # knight-net with a generation of its own, its two marks stood in as test_run's _route does. On
    # macOS route_waits refuses every off-lab route on a knight-net with no generation, and conftest hands out None.
    monkeypatch.setattr(run, "net_generation", lambda: "0123456789abcdef0123456789abcdef")
    monkeypatch.setattr(run, "mark_generation_spent", lambda generation, why: None)
    monkeypatch.setattr(run, "mark_generation_touched", lambda why: None)

    def execute_many(calls, *args, **kwargs):
        results = []
        for c in calls:
            # A retest's calls replay a verified finding: the verifier hands the run loop the statuses they may read.
            given = {"statuses": kwargs["statuses"]} if kwargs.get("statuses") is not None else {}
            dry = run.execute({k: v for k, v in c.items() if k != "approval"}, verified[0], verified[2], dry_run=True, **given)
            assert dry.status == "dry_run", dry.reasons
            tail = dry.argv
            tails.append(tail)
            method, path, host, sends = (tail[tail.index(flag) + 1] for flag in ("--method", "--path", "--host-header", "--sends"))
            lines = _replay_lines(fs, method, path, host, sends, tail, **answer)
            if halted_at is not None:
                lines = lines[:halted_at]
            out = b"".join(json.dumps(x).encode() + b"\n" for x in lines)

            def tool(out=out, dry=dry):
                return container.Outcome(proc=subprocess.CompletedProcess(dry.argv, 0, out, b""), guarded=True)

            extra: dict = {}
            try:
                if dry.call.get("approval") or c.get("approval"):
                    run.through_route(True, ENGAGEMENT, "203.0.113.7", 3000, extra, tool, daemon_id="net-1", spend=True,
                                      call_id=f"{len(tails):032x}")
            except daemons.RouteError as exc:
                result = run.Result("refused", dry.call, reasons=[str(exc)])
                result.record = run.write_record(result, extra)
                results.append(result)
                continue
            if halted_at is not None:
                result = run.Result("halted", dry.call, argv=dry.argv, reasons=["engagement halted by kill switch while the tool ran"])
            else:
                result = run.Result("done", {**dry.call, "resolved_address": "172.18.0.2"}, argv=dry.argv, evidence_sha256=run.store_evidence(ENGAGEMENT, out), exit_code=0,
                                    responses=parse.replay_v1(out))
            result.record = run.write_record(result, {"origin": {"scheme": "http", "port": 3000}, **extra})
            results.append(result)
        return dispatch.Results(results)

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    return opened, tails


@needs_opa
def test_an_off_lab_active_finding_is_planned_as_one_call_of_three_sends(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    # One call file, so one approval: every send of the request in it, and the control send with them.
    assert sorted(p.name for p in calls.iterdir()) == [f"{f['id']}-1.json"]
    doc = json.loads((calls / f"{f['id']}-1.json").read_text())
    assert doc["inputs"] == {"finding": f["id"], "scheme": "http", "port": 3000, "sends": 3, "ordinal": 1, "controls": 1}


@needs_opa
def test_an_active_finding_found_on_the_lab_keeps_its_three_calls(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    assert sorted(p.name for p in calls.iterdir()) == [f"{f['id']}-{n}.json" for n in (1, 2, 3)]


@needs_opa
def test_an_off_lab_active_finding_is_verified_on_one_road_and_one_mark(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    opened, tails = _road(verified, monkeypatch, f)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    mine = [e for e in replay_calls() if e["data"]["replay_of"]["finding"] == f["id"]]
    # Before: three calls, the second refused by the first one's mark, and the verdict inconclusive.
    assert [e["data"]["status"] for e in mine] == ["done"], [(e["data"]["status"], e["data"]["reasons"]) for e in mine]
    assert len(opened) == 1 and run.read_net_stamp("net-1")["spent"]
    (v,) = [e for e in verdicts() if e["data"]["finding"] == f["id"]]
    status = {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert (v["kind"], status) == ("finding_replayed", "verified"), v["data"]
    # The verdict cites a list of one call, the shape the chain reader takes, judged as three calls are.
    assert v["data"]["replay_entries"] == [mine[0]["seq"]] and v["data"]["replay_entry"] == mine[0]["seq"]


# A retest off the lab is judged by the writer and the chain reader with the same judge
# (web.judge_retest_replays on a list of one call), so each of its three answers is written, and the engagement's
# findings still list after it. Before the fold the writer judged it by web.judge_retest and the reader by the other.
@needs_opa
@pytest.mark.parametrize(("answer", "result", "status"), [({}, "reproduced", "verified"), ({"fixed": True}, "fixed", "fixed"),
                                                          ({"fixed": True, "control_body": b""}, "cannot_confirm", "verified")])
def test_an_off_lab_retest_is_one_call_and_each_answer_reads_back(verified, home, docker, monkeypatch, tmp_path, answer, result, status):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    opened, _ = _road(verified, monkeypatch, f)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == "verified"
    # The operator makes knight-net new (the spend mark goes with it), then retests: one call too.
    run.net_stamp_path("net-1").unlink()
    _road(verified, monkeypatch, f, **answer)
    calls2, approvals2 = tmp_path / "calls2", tmp_path / "approvals2"
    assert verify(verified, "--retest", f["id"], "--emit-calls", str(calls2)) == 0
    assert sorted(p.name for p in calls2.iterdir()) == [f"{f['id']}-1.json"]
    approve_each(verified, calls2, approvals2, tmp_path)
    verify(verified, "--retest", f["id"], "--workers", "1", "--approvals", str(approvals2), "--run-id", "v2")
    retests = [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.RETESTS and e["data"].get("finding") == f["id"]]
    assert len(retests) == 1 and retests[0]["data"]["result"] == result, retests
    assert len(retests[0]["data"]["replay_entries"]) == 1
    # The reader judges it again as it was written: the findings list, and the finding stands where the retest put it.
    assert {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]] == status


@needs_opa
def test_a_halt_inside_the_one_off_lab_call_ends_as_a_halt_between_calls_does(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    _road(verified, monkeypatch, f, halted_at=1)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    (v,) = [e for e in verdicts() if e["data"]["finding"] == f["id"]]
    status = {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert (v["kind"], status) == ("finding_replay_inconclusive", "candidate") and "halted" in v["data"]["reason"], v["data"]


# The firewall fix's rules, each reply's status and the control page, read one call of three sends as they read three
# calls of one: the one-call judge gives what the three-call judge gives on the same replies.
@pytest.mark.parametrize(("page", "status"), [("attacked", None), ("static", None), ("attacked", lambda n: 403 if n == 2 else 500)])
def test_the_one_call_shape_is_judged_as_three_calls_are(verified, home, docker, monkeypatch, page, status):
    scanned(verified, docker, monkeypatch)
    f = active_scanned()
    host, path = "juice-shop.lab.test:3000", f["location"]["path"]
    tail = ["--controls", "1", "--control-path", CONTROL_PATH]
    one = parse.replay_v1(b"".join(json.dumps(x).encode() + b"\n" for x in _replay_lines(f, "GET", path, host, 3, tail, page=page, status=status)))
    split = [[r for r in one if r.get("control") or r["send"] == 1]] + [[dict(r, send=1)] for r in one if not r.get("control") and r["send"] > 1]
    single = findings.WEB_ONE_CALL_VERIFY.judge(f, [{"responses": one}])
    joined = findings.WEB_VERIFY.judge(f, [{"responses": s} for s in split])
    assert (single.result, single.criteria, single.met) == (joined.result, joined.criteria, joined.met), (single, joined)


# Off the lab a run replays one exploit class request, since its one road uses knight-net
# up. Before the fold, a scan's two findings at two requests made two signed calls, the second refused by the first's
# mark and its finding inconclusive; now the second is skipped before any signing, in fixed words that name what ran.
@needs_opa
def test_off_the_lab_a_run_replays_one_exploit_request_and_skips_the_next_before_signing(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    first, second = active_scanned_off_lab(TWO_REQUESTS)
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    assert sorted(p.name for p in calls.iterdir()) == [f"{first['id']}-1.json"]
    words = verifier.ONE_ROAD.format(fid=second["id"], ran=first["id"])
    assert f"skip {second['id']}: {words}" in capsys.readouterr().out
    # The dry run's JSON names the skip by its fixed code.
    doc = verifier.dry_json(verifier.verify(ENGAGEMENT, "v9", verified[0], verified[2], dry_run=True), ENGAGEMENT, "v9")
    assert {"finding": second["id"], "reason": verifier.SKIP_ONE_ROAD} in doc["skipped"]
    approve_each(verified, calls, approvals, tmp_path)
    opened, _ = _road(verified, monkeypatch, [first, second])
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    assert f"skip {second['id']}: {words}" in capsys.readouterr().out
    assert len(opened) == 1 and [e["data"]["status"] for e in replay_calls()
                                 if e["data"]["replay_of"]["finding"] in (first["id"], second["id"])] == ["done"]
    # No refusal and no verdict for the second: it stays a candidate for the next run, on a knight-net made new.
    assert [e["data"]["finding"] for e in verdicts() if e["data"]["finding"] in (first["id"], second["id"])] == [first["id"]]
    status = {g["id"]: g["status"] for g in findings.collect(ENGAGEMENT)}
    assert (status[first["id"]], status[second["id"]]) == ("verified", "candidate")


# "off the lab" is the finding's newest source call's word, both ways.
@needs_opa
@pytest.mark.parametrize(("older", "newer", "files"), [(False, True, 1), (True, False, 3)])
def test_the_newest_source_call_says_whether_a_finding_went_off_the_lab(verified, home, docker, monkeypatch, tmp_path, older, newer, files):
    scanned(verified, docker, monkeypatch)
    _active_record(ACTIVE_REPORT, "za1", older)
    _active_record(ACTIVE_REPORT, "za2", newer)
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active"]
    assert len(f["sources"]) == 2
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    assert sorted(p.name for p in calls.iterdir()) == [f"{f['id']}-{n}.json" for n in range(1, files + 1)]


# A chain that cannot be read for the off-lab question keeps the three calls, today's shape.
@needs_opa
def test_a_chain_the_off_lab_question_cannot_read_keeps_three_calls(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()

    # The rest of the run reads the same verified chain, so it fails for this one question alone.
    real, asked = audit.entries, []

    def unread(engagement, *a, **k):
        if sys._getframe(1).f_code.co_name != "_by_seq":
            return real(engagement, *a, **k)
        asked.append(engagement)
        raise audit.AuditError("the chain cannot be read")

    monkeypatch.setattr(verifier.audit, "entries", unread)
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    assert sorted(p.name for p in calls.iterdir()) == [f"{f['id']}-{n}.json" for n in (1, 2, 3)]
    assert asked


# An https request takes no place, since replay.active never replays https, so it cannot
# hold the run's one place from a request that can run; and the skip's words name the --finding that replays it next.
HTTPS_PATHS = [f"/rest/user/search?q=%27%28&n={n}" for n in range(6)]


@needs_opa
def test_an_https_finding_takes_no_place_and_the_skip_names_its_finding(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    first, second = active_scanned_off_lab(TWO_REQUESTS)
    instance = ACTIVE_REPORT_HTTPS["site"][0]["alerts"][0]["instances"][0]
    https_report = {**ACTIVE_REPORT_HTTPS, "site": [{**ACTIVE_REPORT_HTTPS["site"][0], "alerts": [{**ACTIVE_REPORT_HTTPS["site"][0]["alerts"][0],
                    "instances": [{**instance, "uri": f"https://juice-shop.lab.test:443{p}"} for p in HTTPS_PATHS]}]}]}
    _active_record(https_report, "zh", True, {"scheme": "https", "port": 443})
    https = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active" and f["location"]["scheme"] == "https"]
    # The case the fold is for: an https finding ahead of both http ones in id order.
    assert len(https) == len(HTTPS_PATHS) and min(f["id"] for f in https) < first["id"]
    calls = tmp_path / "calls"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    # The lower http finding holds the place, and its file is written; no https one held it.
    assert sorted(p.name for p in calls.iterdir()) == [f"{first['id']}-1.json"]
    out = capsys.readouterr().out
    words = verifier.ONE_ROAD.format(fid=second["id"], ran=first["id"])
    assert f"skip {second['id']}: {words}" in out and f"knight verify --finding {second['id']}" in words
    assert "this run's one place is finding" in words
    assert not [f for f in https if f"skip {f['id']}: " in out and "one place" in out.split(f"skip {f['id']}: ")[1].splitlines()[0]]


# The run's one place goes to the request whose finding has waited
# longest for a verdict, a never judged one first, then by id. By id alone, a lower id the target keeps inconclusive
# stays a candidate and took the place in every plain knight verify; by "judged since its newest source", it took the
# place back after one round, and for good when a new scan came before each verify.
def _one_run(verified, monkeypatch, tmp_path, fs, run_id, n):
    """--emit-calls, the approvals, and the run, which the road halts after one send: an inconclusive verdict. Then
    knight-net is made new for the next run. Gives the call files the run wrote."""
    calls, approvals = tmp_path / f"calls{n}", tmp_path / f"approvals{n}"
    assert verify(verified, "--run-id", run_id, "--emit-calls", str(calls)) == 0
    names = sorted(p.name for p in calls.iterdir())
    approve_each(verified, calls, approvals, tmp_path)
    _road(verified, monkeypatch, fs, halted_at=1)
    verify(verified, "--run-id", run_id, "--workers", "1", "--approvals", str(approvals))
    run.net_stamp_path("net-1").unlink()
    return names


@needs_opa
def test_the_one_place_goes_round_the_findings_by_their_oldest_verdict(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanned(verified, docker, monkeypatch)
    first, second = active_scanned_off_lab(TWO_REQUESTS)
    one, two = f"{first['id']}-1.json", f"{second['id']}-1.json"
    # Neither has a verdict: the lower id takes the place.
    assert _one_run(verified, monkeypatch, tmp_path, [first, second], "v1", 1) == [one]
    assert [e["data"]["result"] for e in verdicts() if e["data"]["finding"] == first["id"]] == ["inconclusive"]
    # The other was never judged: it takes the place, and the skip's words name the --finding of the one left out.
    capsys.readouterr()
    assert _one_run(verified, monkeypatch, tmp_path, [first, second], "v2", 2) == [two]
    words = verifier.ONE_ROAD.format(fid=first["id"], ran=second["id"])
    assert f"skip {first['id']}: {words}" in capsys.readouterr().out and f"knight verify --finding {first['id']}" in words
    # Then round and round: the one whose verdict is older each time.
    assert _one_run(verified, monkeypatch, tmp_path, [first, second], "v3", 3) == [one]
    assert _one_run(verified, monkeypatch, tmp_path, [first, second], "v4", 4) == [two]


@needs_opa
def test_a_new_scan_before_each_verify_moves_no_finding_back_in_the_line(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    first, second = active_scanned_off_lab(TWO_REQUESTS)
    picked = []
    for n in range(1, 5):
        if n > 1:
            # The same scan again before each verify: both findings gain a newer source.
            _active_record(TWO_REQUESTS, f"za{n}", True)
        picked += _one_run(verified, monkeypatch, tmp_path, [first, second], f"v{n}", n)
    assert picked == [f"{f['id']}-1.json" for f in (first, second, first, second)], picked


# A request waits since its finding's newest verdict, or, never judged, since its
# first source. With "never judged first, then by id", a target that showed a new request with a lower id at each scan
# took the place every run, and the second finding never got its turn.
@needs_opa
def test_a_new_request_at_each_scan_joins_the_line_at_its_end(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    first, second = active_scanned_off_lab(TWO_REQUESTS)
    instance = ACTIVE_REPORT["site"][0]["alerts"][0]["instances"][0]

    def lower(n):
        """A new request of the same scan whose finding's id sorts before the second's."""
        for k in range(200):
            path = f"/rest/products/search?q=%27%28&w{n}={k}"
            report = {**ACTIVE_REPORT, "site": [{**ACTIVE_REPORT["site"][0], "alerts": [{**ACTIVE_REPORT["site"][0]["alerts"][0],
                      "instances": [{**instance, "uri": f"http://juice-shop.lab.test:3000{path}"}]}]}]}
            (alert,) = parse.zap_json_v1(json.dumps(report).encode())
            if findings.finding_id(ENGAGEMENT, ZAP_SCAN["target"], alert) < second["id"]:
                return report
        pytest.fail("no lower id found")

    picked = []
    for n in range(1, 4):
        if n > 1:
            _active_record(lower(n), f"zn{n}", True)
        found = [f for f in findings.collect(ENGAGEMENT) if f["found_by"]["profile"] == "active" and f["status"] == "candidate"]
        picked += _one_run(verified, monkeypatch, tmp_path, found, f"v{n}", n)
    # Run 2 still gives the place to the second, which has waited since the first scan; run 3 to the first, whose
    # verdict is older than any later scan.
    assert picked[:3] == [f"{first['id']}-1.json", f"{second['id']}-1.json", f"{first['id']}-1.json"], picked


# A request with several findings waits since the smallest of theirs, so one never judged keeps it early.
def test_a_request_waits_since_the_smallest_of_its_findings():
    def f(fid, *seqs):
        return {"id": fid, "sources": [{"chain_seq": s} for s in seqs]}

    by_seq = {10: {"kind": "finding_replay_inconclusive", "data": {"finding": "F-a"}}, 12: {"kind": "finding_replay_inconclusive", "data": {"finding": "F-c"}}}
    judged_and_not = verifier.Group(("http", 3000, "GET", "/x", "h"), [f("F-a", 1), f("F-b", 3, 7)])
    assert verifier._waiting_since(by_seq, judged_and_not) == 3
    assert verifier._waiting_since(by_seq, verifier.Group(("http", 3000, "GET", "/y", "h"), [f("F-c", 2)])) == 12
    assert verifier._waiting_since({}, verifier.Group(("http", 3000, "GET", "/z", "h"), [f("F-d")])) == -1


# A call that does not build names --finding as the way round, but not under --retest, which
# names its one finding already and is refused beside --finding.
@needs_opa
def test_a_replay_call_that_does_not_build_names_finding_except_under_a_retest(verified, home, docker, monkeypatch, tmp_path):
    scanned(verified, docker, monkeypatch)
    f = active_scanned_off_lab()
    calls, approvals = tmp_path / "calls", tmp_path / "approvals"
    assert verify(verified, "--emit-calls", str(calls)) == 0
    approve_each(verified, calls, approvals, tmp_path)
    _road(verified, monkeypatch, f)
    verify(verified, "--workers", "1", "--approvals", str(approvals))
    run.net_stamp_path("net-1").unlink()
    _active_record(TWO_REQUESTS, "zb", True)
    monkeypatch.setattr(verifier.run, "execute", lambda call, *a, **k: run.Result("refused", dict(call), reasons=["the gate said no"]))
    with pytest.raises(verifier.VerifierError) as plain:
        verifier.emit_calls(ENGAGEMENT, "v2", verified[0], verified[2], tmp_path / "c2")
    assert str(plain.value).endswith("; name the findings to replay with knight verify --finding <id> to leave it out"), plain.value
    with pytest.raises(verifier.VerifierError) as again:
        verifier.emit_calls(ENGAGEMENT, "v3", verified[0], verified[2], tmp_path / "c3", retest=[f["id"]])
    assert "the gate said no" in str(again.value) and "--finding" not in str(again.value), again.value
