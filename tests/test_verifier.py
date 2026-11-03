"""`knight verify`: one replay call per distinct request of the replayable candidates, three sends each, and a verdict
entry for every finding the call covers.

The scan runs through the run loop on the Juice Shop baseline report, and each replay call through the same loop on a
fake Docker that prints the replay tool's three lines for the request the call's argv names. Nothing reaches Docker,
the network or a model.
"""

import importlib.util
import json
import subprocess

from opabin import needs_opa

from knight import audit, cli, decision, findings, gate, run, verifier
from knight.verify import web
from test_run import ZAP_JUICE_SHOP, ZAP_SCAN, docker, home, verified  # noqa: F401 - fixtures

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


def scanned(verified, docker, monkeypatch):
    """Juice Shop's baseline, run through the loop; the candidates the chain then vouches for."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_JUICE_SHOP.read_bytes()
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    found = findings.collect(ENGAGEMENT)
    assert len(found) == 15 and {f["status"] for f in found} == {"candidate"}
    return found


def answer(docker, monkeypatch, headers, returncode=0, before=None):
    """Answer every replay run with three replies carrying `headers`, for the request its argv names; the requests sent."""
    sent = []

    def fake(cmd, **kwargs):
        if cmd[0] != "/usr/bin/docker" or IMAGE not in cmd:
            return docker(cmd, **kwargs)
        docker.calls.append(cmd)
        tail = cmd[cmd.index(IMAGE) + 1:]
        method, path, host = (tail[tail.index(flag) + 1] for flag in ("--method", "--path", "--host-header"))
        sent.append((method, path, host))
        if before is not None:
            before()
        _, sha256 = findings.request_bytes(method, path, host)
        out = b"".join(json.dumps({"send": n, "request_sha256": sha256, "status": 200, "headers": headers, "body_b64": "", "body_truncated": False,
                                   "started": "2026-10-29T10:00:00.000000Z"}).encode() + b"\n" for n in (1, 2, 3))
        return subprocess.CompletedProcess(cmd, returncode, out, b"")

    monkeypatch.setattr(run.subprocess, "run", fake)
    return sent


def verify(verified, *extra):
    return cli.main(["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", *extra])


def verdicts():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] in VERDICT_KINDS]


def by_path(found, plugin):
    return {f["location"]["path"]: f for f in found if f["standards"]["zap_plugin_id"] == plugin}


@needs_opa
def test_knight_verify_replays_each_distinct_request_once(verified, home, docker, monkeypatch, capsys):
    found = scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    assert verify(verified, "--workers", "1") == 0
    # One call per distinct request, in the order of the lowest finding id each covers, each to the approved target.
    assert sent == [("GET", path, "juice-shop.lab.test:3000") for path in REQUESTS]
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "replay"]
    assert [e["data"]["status"] for e in calls] == ["done"] * len(REQUESTS)
    at = {}
    for path, e in zip(REQUESTS, calls, strict=True):
        covered = [f for f in found if f["location"]["path"] == path and f["standards"]["zap_plugin_id"] in (10038, 10098)]
        assert e["data"]["replay_of"]["finding"] == min(f["id"] for f in covered)
        at.update({f["id"]: e["seq"] for f in covered})
    # A verdict for each of the ten findings the calls cover, each judged on the call at its own request.
    got = verdicts()
    assert len(got) == 10 and {e["kind"] for e in got} == {"finding_replayed"}
    assert {e["data"]["finding"]: e["data"]["replay_entry"] for e in got} == at
    after = {f["id"]: f for f in findings.collect(ENGAGEMENT)}
    assert sorted(fid for fid, f in after.items() if f["status"] == "verified") == sorted(at)
    assert {f["standards"]["zap_plugin_id"] for f in after.values() if f["status"] == "candidate"} == {10109}
    assert all(findings.problems(f) == [] for f in after.values())
    out = capsys.readouterr().out
    assert "10 reproduced, 0 not reproduced, 0 inconclusive" in out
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
        call = [c for c in audit.entries(ENGAGEMENT) if c["seq"] == d["replay_entry"]][0]
        assert call["kind"] == "call" and call["data"]["status"] == status and call["data"]["tool"] == "replay"
        assert d.get("failure") == failure
        if HAS_FAILURE:
            assert isinstance(d.get("failure_class"), str)
        else:
            assert "failure_class" not in d
        assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"
        return d

    # The tool exits 1.
    answer(docker, monkeypatch, CLOSED, returncode=1)
    assert verify(verified, *one) == 1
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
def test_a_second_verdict_for_a_moved_finding_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, OPEN)
    # Two shells judge the same replay: the first verdict moves the finding, and the check under the lock refuses the second.
    real = verifier._judge_group
    seen = []

    def twice(engagement, group, result, by_record, bodies):
        first = real(engagement, group, result, by_record, bodies)
        entry = by_record[result.record.name]
        replies = bodies[entry["data"]["record"]]["responses"]
        seen.extend(verifier._append(engagement, f, entry, web.judge(f, replies), {}) for f in group.findings)
        return first

    monkeypatch.setattr(verifier, "_judge_group", twice)
    assert verify(verified, "--finding", root["id"]) == 0
    (first,) = verdicts()
    assert first["data"]["finding"] == root["id"] and first["kind"] == "finding_replayed"
    (again,) = seen
    assert again.result == "unrecorded" and again.reason == f"finding {root['id']} was already moved by audit entry {first['seq']}, so no second verdict is written"
    assert len(verdicts()) == 1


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
def test_a_finding_with_a_path_out_of_origin_form_is_skipped_with_its_reason_and_no_call_is_planned(verified, home, docker, monkeypatch, capsys):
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
    assert sorted(p for _, p, _ in sent) == sorted(p for p in REQUESTS if p != path)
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
def test_a_halt_between_two_replay_calls_exits_as_halted(verified, home, docker, idle_daemons, monkeypatch, capsys):
    scanned(verified, docker, monkeypatch)
    sent = answer(docker, monkeypatch, OPEN)
    real = run.execute

    def halt_after_first(*args, **kwargs):
        result = real(*args, **kwargs)
        if not audit.halted(ENGAGEMENT):
            audit.halt(ENGAGEMENT, "drill", "tester")
        return result

    monkeypatch.setattr(run, "execute", halt_after_first)
    # The first call finished before the halt, and every later call is refused by it: no result reads halted, and the
    # exit code still says the kill switch stopped the run.
    assert verify(verified, "--workers", "1") == 3
    assert sent == [("GET", REQUESTS[0], "juice-shop.lab.test:3000")]
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["tool"] == "replay"]
    assert calls[0]["data"]["status"] == "done" and "halted" not in {e["data"]["status"] for e in calls}
    assert "finding_replayed" in {e["kind"] for e in verdicts()}


def held_back(verified, monkeypatch, *extra):
    """Run knight verify with its verdict step held back: what each group's call left for the judge, one tuple per group."""
    held = []
    monkeypatch.setattr(verifier, "_judge_group", lambda *args: held.append(args) or [])
    assert verify(verified, *extra) == 0
    return held


@needs_opa
def test_a_verdict_the_reader_would_refuse_for_its_schema_is_never_written(verified, home, docker, monkeypatch):
    found = scanned(verified, docker, monkeypatch)
    root = by_path(found, 10038)["/"]
    answer(docker, monkeypatch, CLOSED)
    ((engagement, group, result, by_record, bodies),) = held_back(verified, monkeypatch, "--finding", root["id"])
    entry = by_record[result.record.name]
    judged = web.judge(root, bodies[entry["data"]["record"]]["responses"])
    assert judged.result == "not_reproduced"
    before = audit.entries(ENGAGEMENT)
    long = judged._replace(reason="x" * 600)
    got = verifier._append(engagement, root, entry, long, {})
    assert got.result == "unrecorded"
    assert got.reason.startswith(f"finding {root['id']} would break schemas/finding.schema.json with this verdict")
    assert "longer than 512 characters" in got.reason
    assert audit.entries(ENGAGEMENT) == before
    assert {f["id"]: f["status"] for f in findings.collect(ENGAGEMENT)}[root["id"]] == "candidate"


@needs_opa
def test_a_verdict_whose_replay_entry_is_missing_or_replays_another_request_is_never_written(verified, home, docker, monkeypatch):
    # The reader would refuse either verdict for good, so the check under the append lock refuses it first.
    found = scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    held = held_back(verified, monkeypatch, "--workers", "1")
    (_, first, result, by_record, bodies), (_, second, _, _, _) = held[:2]
    assert first.key[3] != second.key[3]
    entry = by_record[result.record.name]
    f = second.findings[0]
    before = audit.entries(ENGAGEMENT)
    judged = web.judge(f, bodies[entry["data"]["record"]]["responses"])
    # The first group's call, cited for a finding of the second group.
    other = verifier._append(ENGAGEMENT, f, entry, judged, {})
    assert (other.result, other.reason) == ("unrecorded", f"replay entry {entry['seq']} is a replay of another request than finding {f['id']}'s, so no verdict is written")
    # A seq and record pair the chain does not hold.
    f = first.findings[0]
    for planted in ({**entry, "data": {**entry["data"], "record": "planted.json"}}, {**entry, "seq": entry["seq"] + 100}):
        missing = verifier._append(ENGAGEMENT, f, planted, web.judge(f, bodies[entry["data"]["record"]]["responses"]), {})
        assert (missing.result, missing.reason) == ("unrecorded", f"replay entry {planted['seq']} for finding {f['id']} is not in the audit chain, so no verdict is written")
    assert audit.entries(ENGAGEMENT) == before
    assert len(findings.collect(ENGAGEMENT)) == len(found)


@needs_opa
def test_a_get_and_a_head_at_one_path_are_two_requests(verified, home, docker, monkeypatch):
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
    assert sorted(s for s in sent if s[1] == "/") == [("GET", "/", "juice-shop.lab.test:3000"), ("HEAD", "/", "juice-shop.lab.test:3000")]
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
