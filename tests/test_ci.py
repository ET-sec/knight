"""`knight ci`: the jobs of a calls file run under the offline-signed scope through the run loop, the candidates go to
`knight verify`, the report model becomes a SARIF file, and the exit code reads the highest verified finding against
`--fail-on`. `knight report sarif` writes the same document from a rendered engagement.

The scan runs on the fake Docker of tests/test_run.py with the Juice Shop baseline report, and each replay on the fake
replay image of tests/test_verifier.py. Nothing reaches Docker, the network or a model.

The runner of a CI job holds the public key only, so `ci` takes the throwaway private key the `verified` fixture made
off the disk before it runs; and no test here reads the GitHub Actions event of the job that runs pytest."""

import copy
import importlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import time

import pytest
import yaml
from opabin import needs_opa

import anchorfix
import test_sarif
from conftest import TEST_PASSPHRASE
from knight import anchor, asked, audit, binding, ci as ci_mode, cli, findings, gate, keystore, parse, paths, records, report, run, scope, tools
from test_report import NOTES
from test_run import ZAP_JUICE_SHOP, assert_verify_would_write, assert_wrote_nothing, docker, home, tightened_passkey_settings, verified, watch_for_writes  # noqa: F401 - fixtures
from test_sarif import active_verified, metadata_only, validator
from test_verifier import CLOSED, OPEN, answer

ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
# A job names what to run and where; `knight ci` fills the engagement and the run id from the scope and its options.
ZAP = {"lane": "web", "tool": "zap", "profile": "baseline", "target": TARGET, "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
NAABU = {"lane": "scout", "tool": "naabu", "target": TARGET, "inputs": {"port_profile": "top100"}}


def write_jobs(tmp_path, *jobs):
    path = tmp_path / "jobs.jsonl"
    path.write_text("".join(json.dumps(j) + "\n" for j in jobs), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def _outside_github_actions(monkeypatch):
    # Knight's own CI runs these tests inside a GitHub Actions job, whose event would otherwise reach knight ci.
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)


@pytest.fixture(autouse=True)
def _gate_waits_for_its_answer(monkeypatch):
    # knight ci runs its calls in this process, each asking the real gate (opa eval), whose bound gate.ASK_SECONDS is the
    # one wall clock of these tests: under a loaded box an eval can outrun it, and the call is refused infra_transient
    # as the gate down, so the run exits 1. With no ASK_SECONDS the
    # gate waits on its eval's answer. The two tests of a gate that does not answer fake it and keep their own.
    monkeypatch.setattr(gate, "ASK_SECONDS", None)


def ci(verified, jobs, out, *extra):
    verified[1].unlink(missing_ok=True)
    return run_ci(verified, jobs, out, *extra)


def run_ci(verified, jobs, out, *extra):
    """knight ci as `ci` runs it, with whatever private key files the test left in place."""
    return cli.main(["ci", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(jobs), "--run-id", "c1", "--sarif", str(out), *extra])


WHOLE_SCAN = {"passive_whole": True, "passive_left": 0, "spider_cut": False}


def scanning(docker, monkeypatch, one=False):
    """The fake Docker answers the ZAP run with the Juice Shop baseline report; images resolve to test names.

    The report holds ten medium findings on eight requests, and knight ci sends three fresh calls for each request, 24 in all,
    each through the whole run loop and the real gate. With `one` it is one_finding's, which takes three: for a test whose claim
    does not rest on how many findings there are or of which kinds, since the other 21 only repeat the same road."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    doc = json.loads(one_finding() if one else ZAP_JUICE_SHOP.read_bytes())
    # The recorded report is older than the words an image writes of its own scan, and a report without them is no whole one.
    docker.stdout = json.dumps({**doc, "knightScan": WHOLE_SCAN}).encode()


def one_finding():
    """The recorded report cut to one instance of its one medium alert that a reply's header shows, so knight verify has one
    finding to reproduce (OPEN) or not (CLOSED)."""
    doc = json.loads(ZAP_JUICE_SHOP.read_bytes())
    (site,) = doc["site"]
    (alert,) = [a for a in site["alerts"] if a["pluginid"] == "10098"]
    site["alerts"] = [{**alert, "instances": alert["instances"][:1], "count": "1"}]
    return json.dumps(doc).encode()


def calls():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]


@needs_opa
@pytest.mark.parametrize("pinned", [False, True], ids=["no-anchor", "anchor-pins-the-key"])
def test_knight_ci_exits_2_when_a_finding_reaches_fail_on(verified, home, docker, monkeypatch, tmp_path, pinned):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    if pinned:
        # As a runner holds it: a root-owned anchor with admin mode off that pins the --pub key, through the scan, the
        # replays and the SARIF file.
        install_anchor(tmp_path, monkeypatch, verified[2], admin=False)
    out = tmp_path / "out" / "knight.sarif"
    out.parent.mkdir(mode=0o700)
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "medium") == 2
    # The ten medium findings the replay reproduced are verified, and the SARIF file holds them as fail results.
    verified_now = [f for f in held["value"] if f["status"] == "verified"]
    assert len(verified_now) == 10 and {f["severity"]["risk"] for f in verified_now} == {"medium"}
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert sum(r["kind"] == "fail" for r in doc["runs"][0]["results"]) == 10


@needs_opa
@pytest.mark.parametrize(("headers", "fail_on"), [(OPEN, "high"), (OPEN, "critical"), (CLOSED, "informational")])
def test_knight_ci_exits_0_when_no_finding_reaches_fail_on(verified, home, docker, monkeypatch, tmp_path, headers, fail_on):
    # Medium findings stay under high and critical; with the replies closed nothing is verified, and the five
    # informational candidates the replay never covers do not count at any level.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, headers)
    out = tmp_path / "knight.sarif"
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", fail_on) == 0
    assert out.exists()
    statuses = {f["status"] for f in held["value"]}
    assert "candidate" in statuses
    if headers is CLOSED:
        assert "verified" not in statuses


@needs_opa
def test_knight_ci_writes_a_sarif_file_that_validates(verified, home, docker, monkeypatch, tmp_path):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    sarif = importlib.import_module("knight.sarif")

    def read():
        # At job end the SARIF file is written; the findings and the model are read before the key is shredded.
        head = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["properties"]["head"]
        model = report.build(ENGAGEMENT, verified[0], head["seq"], report.load_notes(NOTES), public_key=verified[2])
        return findings.collect(ENGAGEMENT), sarif.document(model, verified[0])

    held = at_job_end(monkeypatch, read)
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--notes", str(NOTES)) == 0
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    doc = json.loads(out.read_text(encoding="utf-8"))
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, errors[0].message
    found, again = held["value"]
    metadata_only(doc, found, scope.verify(verified[3], verified[2])["targets"])
    # The file is the document `knight report sarif` makes of the same model, pinned at the chain's head: CI appends
    # nothing after it writes.
    head = doc["runs"][0]["properties"]["head"]
    assert head["seq"] == audit.entries(ENGAGEMENT)[-1]["seq"]
    assert doc == again


@needs_opa
@pytest.mark.parametrize("bad", [
    {**ZAP, "profile": "active"},
    {**ZAP, "approval": {"call": "anything"}},
    {**ZAP, "rank": 1, "plan_sha256": "0" * 64},
    {**ZAP, "engagement": ENGAGEMENT, "run_id": "other"},
    {"lane": "osint", "tool": "crtsh", "target": TARGET, "inputs": {}},
    {"lane": "web", "tool": "replay", "profile": "request", "target": TARGET, "inputs": {}},
    {"lane": "web", "tool": "burp", "target": TARGET, "inputs": {}},
    {"lane": "web", "tool": "no-such-tool", "target": TARGET, "inputs": {}},
], ids=["exploit", "approval", "plan", "own-run", "osint", "replay", "verify-class", "unknown"])
def test_knight_ci_runs_only_recon_scan_and_verify_classes(verified, home, docker, monkeypatch, tmp_path, bad):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    # One job outside recon and scan refuses the whole run before any call: no container, no call entry, no file.
    assert ci(verified, write_jobs(tmp_path, ZAP, bad), out) == 1
    assert docker.calls == [] and calls() == [] and not out.exists()
    # A run of recon and scan jobs makes only recon, scan and verify calls, and none under an approval.
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--fail-on", "critical") == 0
    made = calls()
    catalog = tools.catalog()
    classes = {binding.projection(e["data"]["tool"], catalog[e["data"]["tool"]], e["data"]["profile"])["class"] for e in made}
    assert {"recon", "scan", "verify"} == classes
    assert {e["data"]["status"] for e in made} == {"done"}
    assert {e["data"]["approval_basis"] for e in made} == {"none"}


@needs_opa
@pytest.mark.parametrize("bad", [
    {**ZAP, "lane": "scout"},
    {**ZAP, "lane": None},
    {**ZAP, "inputs": {**ZAP["inputs"], "port": "3000"}},
    {**ZAP, "inputs": {**ZAP["inputs"], "ajax": True}},
    {**ZAP, "inputs": ["scheme", "http"]},
    {**ZAP, "lane": "scout", "focus": ["infra/*"]},
], ids=["wrong-lane", "no-lane", "bad-input-type", "unknown-input", "inputs-not-a-mapping", "focus-misses-the-diff"])
def test_a_job_the_run_loop_would_refuse_refuses_the_whole_run(verified, home, docker, monkeypatch, tmp_path, bad):
    # `check` passed a job whose profile does not load or whose inputs the profile refuses, the
    # run loop then refused it as coverage, and knight ci exited 0. The job is now checked with the run loop's own
    # profile code before any call, and before the diff leaves any job out.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    diff = write_diff(tmp_path, "frontend/src/app.ts")
    assert ci(verified, write_jobs(tmp_path, ZAP, bad), out, "--diff", str(diff), "--fail-on", "critical") == 1
    assert docker.calls == [] and calls() == [] and not out.exists()


@needs_opa
@pytest.mark.parametrize("target", ["offscope.lab.test", "JUICE-SHOP.LAB.TEST", "juice-shop.lab.test.", "172.18.0.2", None, ["juice-shop.lab.test"]],
                         ids=["off-scope", "case", "trailing-dot", "address", "missing", "list"])
def test_knight_ci_takes_targets_only_from_the_signed_scope(verified, home, docker, monkeypatch, tmp_path, target):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    job = copy.deepcopy(ZAP)
    if target is None:
        del job["target"]
    else:
        job["target"] = target
    assert ci(verified, write_jobs(tmp_path, ZAP, job), out) == 1
    assert docker.calls == [] and calls() == [] and not out.exists()
    # Every call a good run makes, the replays among them, names a target the signed scope lists.
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--fail-on", "critical") == 0
    targets = scope.verify(verified[3], verified[2])["targets"]
    assert calls() and {e["data"]["target"] for e in calls()} <= set(targets)


@needs_opa
def test_knight_report_sarif_writes_the_document_owner_only(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    # knight report sarif reads the chain's sealed records after the job, so this test keeps the job's evidence key;
    # test_the_ephemeral_evidence_key_is_shredded_at_job_end checks that knight ci shreds it.
    monkeypatch.setattr(ci_mode, "shred", lambda engagement, custody: None)
    assert ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "ci.sarif", "--fail-on", "critical") == 0
    seq = audit.entries(ENGAGEMENT)[-1]["seq"]
    out = tmp_path / "report.sarif"
    args = ["report", "sarif", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--notes", str(NOTES)]
    assert cli.main([*args, "--out", str(out)]) == 0
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert json.loads(out.read_text(encoding="utf-8")) == json.loads((tmp_path / "ci.sarif").read_text(encoding="utf-8"))
    # Writing the file appends nothing to the chain.
    assert audit.entries(ENGAGEMENT)[-1]["seq"] == seq
    # A folder other users can write is refused, and nothing is written there.
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    capsys.readouterr()
    assert cli.main([*args, "--out", str(shared / "x.sarif")]) == 2
    assert "other users can write" in capsys.readouterr().err and not (shared / "x.sarif").exists()


@needs_opa
def test_knight_report_sarif_never_writes_into_the_knight_home(verified, home, docker, monkeypatch, tmp_path, capsys):
    # The home check sat in knight ci alone, so knight report sarif --out could replace the key
    # encryption key, or any file in the home, with a SARIF document. ci.write now refuses it for both commands.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    monkeypatch.setattr(ci_mode, "shred", lambda engagement, custody: None)
    assert ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "ci.sarif", "--fail-on", "critical") == 0
    kek = home / "kek.file"
    before = kek.read_bytes()
    capsys.readouterr()
    args = ["report", "sarif", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--notes", str(NOTES)]
    assert cli.main([*args, "--out", str(kek)]) == 2
    assert "inside the Knight home" in capsys.readouterr().err
    assert kek.read_bytes() == before


@needs_opa
@pytest.mark.parametrize("where", ["a-folder-in-the-home", "the-home-in-another-case"])
def test_ci_refuses_a_sarif_path_anywhere_in_the_knight_home(verified, home, docker, monkeypatch, tmp_path, capsys, where):
    # The home was compared by its resolved path, so on a volume that ignores case the same home
    # spelled in another case passed. Each folder from the SARIF file's up is now compared with the home as a file.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    home.mkdir(parents=True, exist_ok=True)
    if where == "a-folder-in-the-home":
        out = home / "sub" / "knight.sarif"
    else:
        other = home.with_name(home.name.upper())
        if not other.exists():
            pytest.skip("this volume tells names apart by case, so the home in another case is another folder")
        out = other / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "inside the Knight home")


@needs_opa
@pytest.mark.parametrize("arm", ["resolved", "given"])
def test_ci_refuses_a_sarif_path_a_link_or_a_dot_dot_puts_in_the_knight_home(verified, home, docker, monkeypatch, tmp_path, capsys, arm):
    # Each folder is checked as written and with links followed. A link outside the home to a folder in it, then `..`,
    # lands in the home only once the link is followed; a link in the home to a folder outside lies in the home only as
    # written.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    (home / "sub").mkdir(parents=True, exist_ok=True)
    if arm == "resolved":
        (tmp_path / "tmp").mkdir()
        (tmp_path / "tmp" / "link").symlink_to(home / "sub")
        out = tmp_path / "tmp" / "link" / ".." / "x.sarif"
    else:
        (tmp_path / "outside").mkdir()
        (home / "link").symlink_to(tmp_path / "outside")
        out = home / "link" / "x.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "inside the Knight home")
    assert not (home / "x.sarif").exists() and not (tmp_path / "outside" / "x.sarif").exists()


def test_ci_write_refuses_a_folder_another_user_owns(home, monkeypatch, tmp_path):
    # Write refused a folder others can write, but not one another user owns, who can swap the
    # file under it whatever the mode says.
    folder = tmp_path / "theirs"
    folder.mkdir(mode=0o700)
    real = os.getuid()
    monkeypatch.setattr(ci_mode.os, "getuid", lambda: real + 1)
    with pytest.raises(ci_mode.CiError, match="another user owns"):
        ci_mode.write(folder / "knight.sarif", {"runs": []})
    assert not (folder / "knight.sarif").exists()


@needs_opa
@pytest.mark.parametrize("cause", ["tool", "target_caused"])
def test_a_tool_that_fails_is_coverage_and_exits_1(verified, home, docker, monkeypatch, tmp_path, capsys, cause):
    # The tool's own failure, or output its parser refuses, is reported in the SARIF file as a coverage result. It once
    # exited 0: a target that breaks the scanner made the job read as a clean scan.
    scanning(docker, monkeypatch)
    if cause == "tool":
        docker.returncode = 1
    else:
        docker.stdout = b"not a report"
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    assert "problem: 1 call was not finished: the tool failed or its output was refused, so the scan is not whole" in capsys.readouterr().err
    (made,) = calls()
    assert made["data"]["status"] == "failed" and made["data"]["failure_class"] == cause
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert any(r["ruleId"].startswith("knight/coverage/") for r in doc["runs"][0]["results"])


@needs_opa
def test_an_infrastructure_refusal_exits_1_and_skips_the_replays(verified, home, docker, monkeypatch, tmp_path):
    # An image Knight cannot build is Knight's own failure: the run exits 1 whatever --fail-on reads, and replays nothing.
    def unbuildable(folder, root=None, **_):
        raise run.images.ImageError(f"cannot build {folder}")

    monkeypatch.setattr(run.images, "ensure", unbuildable)
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    (made,) = calls()
    assert made["data"]["status"] == "refused" and made["data"]["failure_class"] == "infra_fatal"
    assert out.exists()


def test_a_run_that_is_not_whole_is_a_problem_and_a_run_with_no_job_left_is_none():
    # What a run's results say of a scan that did not happen, each line a count and never a reason.
    def made(status, cls=None):
        return run.Result(status, {}, reasons=["quillword"], failure_class=cls)

    done, refused = made("done"), made("refused", "policy")
    assert ci_mode.unfinished([], []) == [] and ci_mode.unfinished([done, refused], [done]) == []
    lost = "not finished: the tool failed or its output was refused, so the scan is not whole"
    assert ci_mode.unfinished([done, made("failed", "tool")], []) == [f"1 call was {lost}"]
    assert ci_mode.unfinished([made("failed", "tool"), made("failed", "target_caused")], []) == [f"2 calls were {lost}"]
    assert ci_mode.unfinished([done], [made("failed", "tool")]) == [f"1 call was {lost.replace('finished', 'finished as a replay')}"]
    assert ci_mode.unfinished([refused], []) == ["no call of the run ended done, so nothing was scanned"]
    # A refusal a target can steer counts beside a call that ended done, and never a decoy's twice.
    turned = "refused for something the target did, so the scan is not whole"
    assert ci_mode.unfinished([done, made("refused", "target_caused")], []) == [f"1 call was {turned}"]
    assert ci_mode.unfinished([done, made("refused", "decoy"), made("refused", "target_caused")], []) == [f"2 calls were {turned}"]
    assert ci_mode.unfinished([done], [made("refused", "decoy")]) == [f"1 call was {turned.replace('refused', 'refused as a replay')}"]
    assert ci_mode.unfinished([done, run.Result("refused", {}, failure_class="decoy", gate_no_answer="x" + ci_mode.gate.DOWN)], []) == []
    # An infrastructure failure is problems()'s own line, once.
    assert ci_mode.unfinished([done, made("failed", "infra_fatal")], []) == []


@needs_opa
def test_a_target_that_turns_one_call_away_makes_the_job_exit_1(verified, home, docker, monkeypatch, tmp_path, capsys):
    # ZAP ran, and the sweep's own lookup answered another address, so half the scan never happened.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, CLOSED)
    inner = run.subprocess.run

    def fake(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and "-sL" in cmd and docker.resolve_guards and docker.resolve_guards[-1][3] == "scout":
            docker.calls.append(cmd)
            docker.exits[cmd[cmd.index("--name") + 1]] = 0
            return run.subprocess.CompletedProcess(cmd, 0, b'<address addr="169.254.169.254" addrtype="ipv4"/>', b"")
        return inner(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", fake)
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--fail-on", "critical") == 1
    assert {e["data"]["tool"]: e["data"]["status"] for e in calls() if e["data"]["tool"] in ("zap", "naabu")} == {"zap": "done", "naabu": "refused"}
    err = capsys.readouterr().err
    assert "problem: 1 call was refused for something the target did, so the scan is not whole" in err and "169.254" not in err, err
    assert out.exists()


@needs_opa
def test_a_run_whose_every_call_the_gate_refuses_exits_1(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch)
    docker.address = b'<address addr="169.254.169.254" addrtype="ipv4"/>'
    assert ci(verified, write_jobs(tmp_path, NAABU), tmp_path / "knight.sarif", "--fail-on", "critical") == 1
    (made,) = calls()
    assert made["data"]["status"] == "refused"
    assert "problem: 1 call was refused for something the target did, so the scan is not whole" in capsys.readouterr().err


def test_a_decoy_call_refused_while_the_gate_was_down_makes_the_job_exit_1():
    # A decoy call the gate gave no answer about takes class decoy, so a job whose lanes each opened
    # with one on a down gate counted no infrastructure failure and exited clean. It is a problem of its own now, in
    # fixed words with a count; a decoy refused by a working gate, answered or not, is none. Failed before the fix.
    # The words cover a call Knight could not match against the decoys, which the count takes in too.
    from knight import gate

    def decoy(no_answer):
        return run.Result("refused", {}, reasons=["a decoy"], stop_lane=True, failure_class="decoy", gate_no_answer=no_answer)

    assert ci_mode.problems([decoy(None), decoy("x")], None) == []
    assert ci_mode.problems([decoy("x" + gate.DOWN), decoy(None)], None) == ["1 call was stopped as a decoy, or as a call Knight could not match against the decoys, while Knight's own gate was down"]
    assert ci_mode.problems([decoy("x" + gate.DOWN)] * 2, None) == ["2 calls were stopped as a decoy, or as a call Knight could not match against the decoys, while Knight's own gate was down"]


def test_a_usage_error_exits_1(tmp_path, capsys):
    # knight ci keeps 2 for a finding at or above --fail-on, so a bad option is an error, 1.
    assert cli.main(["ci", "--scope", "s", "--pub", "p", "--calls", "c", "--sarif", str(tmp_path / "x"), "--fail-on", "severe"]) == 1
    assert "invalid choice" in capsys.readouterr().err


@needs_opa
def test_ci_refuses_a_letter_mode_scope_before_anything_is_made(verified, home, docker, monkeypatch, tmp_path, capsys):
    # A letter mode scope passed every check and then always failed, since file custody is refused
    # for it once the job's key is to be made. It is now refused up front, before any key, call or file.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    doc = yaml.safe_load(verified[3].read_text(encoding="utf-8"))
    doc["scope"]["authorization"] = {"mode": "letter", "letter_sha256": "a" * 64, "token": "engagementlabel0123"}
    doc["scope"]["techniques"] = ["web/scan", "scout/recon"]
    letter = tmp_path / "letter.yaml"
    letter.write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.sign(letter, verified[1])
    out = tmp_path / "knight.sarif"
    assert ci((verified[0], verified[1], verified[2], letter), write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "knight ci runs only a scope that is not in letter mode")
    assert not (home / "kek.file").exists() and not records.keys_dir(ENGAGEMENT).exists()
    assert audit.entries(ENGAGEMENT) == []


# --- refusals to start: admin mode, a readable private key, a pull_request_target or fork event --------------------


def refused(capsys, docker, out, cause):
    """knight ci refused before any call: the cause on stderr, no container, no call entry and no SARIF file."""
    err = capsys.readouterr().err
    assert cause in err, err
    assert docker.calls == [] and calls() == [] and not out.exists()


def install_anchor(tmp_path, monkeypatch, pub, *, admin):
    """A stand-in for the root-owned anchor that pins this test's home and the operator key in `pub`."""
    found = anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(pub),), admin=admin)
    return anchorfix.install(tmp_path, monkeypatch, anchor.render(found))


@needs_opa
def test_ci_refuses_when_the_anchor_admin_mode_is_on(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    install_anchor(tmp_path, monkeypatch, verified[2], admin=True)
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "admin mode on")
    # Admin mode comes from the anchor alone (decision B10): with it off there, no environment variable and no line in
    # the operator's own knight.toml turns it on, and the same run goes ahead.
    install_anchor(tmp_path, monkeypatch, verified[2], admin=False)
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text("admin = true\n\n[anchor]\nadmin = true\n", encoding="utf-8")
    for name in ("KNIGHT_ADMIN", "KNIGHT_ANCHOR_ADMIN", "KNIGHT_ADMIN_MODE"):
        monkeypatch.setenv(name, "1")
    assert ci(verified, jobs, out, "--fail-on", "critical") == 0
    assert calls() and out.exists()


def _operator_key(path):
    """A throwaway private key at `path`, its public half beside it, as `knight scope keygen` writes them."""
    scope.generate_key(path, path.with_name(path.name + ".pub"))
    return path


def _elsewhere(verified, tmp_path):
    """The verified scope copied with its signature to a folder of its own, the public key left where it was."""
    folder = tmp_path / "repo"
    folder.mkdir()
    for path in (verified[3], scope.signature_path(verified[3])):
        shutil.copy(path, folder / path.name)
    return (verified[0], verified[1], verified[2], folder / verified[3].name)


# Every place a key Knight signs with or opens evidence with could sit on the runner, and how the test puts one there.
KEY_PLACES = {
    "beside-the-public-key": lambda v, home, tmp: v[1],
    "beside-the-scope": lambda v, home, tmp: _operator_key(v[3].parent / "deploy.pem"),
    "in-the-home": lambda v, home, tmp: _operator_key(home / "operator.key"),
    "the-file-custody-key": lambda v, home, tmp: _secret(home / "kek.file"),
    "a-plaintext-raw-reply-key": lambda v, home, tmp: _secret(home / "osint" / "lab-000" / "raw.key"),
}


def _secret(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(secrets.token_bytes(32))
    path.chmod(0o600)
    return path


@needs_opa
@pytest.mark.parametrize("place", sorted(KEY_PLACES))
def test_ci_refuses_a_readable_private_key_on_the_runner(verified, home, docker, monkeypatch, tmp_path, capsys, place):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    home.mkdir(parents=True, exist_ok=True)
    if place == "beside-the-scope":
        verified[1].unlink()
        verified = _elsewhere(verified, tmp_path)
    elif place != "beside-the-public-key":
        verified[1].unlink()
    key = KEY_PLACES[place](verified, home, tmp_path)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    assert run_ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, f"a private key this user can read: {key}")
    # The same run goes ahead once the key is gone from the runner.
    key.unlink()
    assert run_ci(verified, jobs, out, "--fail-on", "critical") == 0
    assert calls() and out.exists()


@needs_opa
def test_ci_refuses_the_raw_bytes_of_a_second_key_the_anchor_pins(verified, home, docker, monkeypatch, tmp_path, capsys):
    # The raw form is refused when it derives a key the anchor pins, as well as a half of the pair in --pub: a second
    # operator's Ed25519 key, pinned by its sha256 fingerprint in an anchor written before the pair and kept as its 32
    # raw bytes in the home. A pair-sha256 pin names no single half, so the raw seed of a half of another pair is found
    # only as a half of the pair in --pub; a half alone signs no pair document.
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    second = Ed25519PrivateKey.generate()
    found = anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), admin=False,
                          operator_keys=(anchor.fingerprint_file(verified[2]), anchor.fingerprint(second.public_key())))
    anchorfix.install(tmp_path, monkeypatch, anchor.render(found))
    home.mkdir(parents=True, exist_ok=True)
    raw = home / "second.bin"
    raw.write_bytes(second.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()))
    raw.chmod(0o600)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, f"a private key this user can read: {raw}")


@needs_opa
def test_ci_and_its_dry_run_refuse_a_pub_file_that_is_not_a_signer_pair(verified, home, docker, monkeypatch, tmp_path, capsys):
    # Failing before the fix: readable_keys passed over a --pub file it could not parse as a pair, so the raw
    # seed of a half of the operator's pair was never looked for and knight ci went on to the scope. Here --pub holds
    # the pair's Ed25519 public key alone and the home holds that half's 32 raw bytes. Both refuse before the key
    # check, naming the --pub file.
    from cryptography.hazmat.primitives import serialization as ser

    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    pair = scope.private_pair(verified[1])
    verified[2].write_bytes(pair.ed25519.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    home.mkdir(parents=True, exist_ok=True)
    raw = home / "half.bin"
    raw.write_bytes(pair.ed25519.private_bytes_raw())
    raw.chmod(0o600)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    for extra in (("--fail-on", "critical"), ("--dry-run",)):
        assert ci(verified, jobs, out, *extra) == 1
        refused(capsys, docker, out, f"--pub {verified[2]} cannot be read as a signer pair")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file of mode 000")
def test_a_public_key_and_a_private_key_this_user_cannot_read_are_no_refusal(verified, home, tmp_path):
    # The public key is what the runner holds; a private key file this user cannot open is no key it holds.
    home.mkdir(parents=True, exist_ok=True)
    verified[1].chmod(0)
    (home / "operator.pub").write_bytes(verified[2].read_bytes())
    try:
        assert ci_mode.readable_keys(verified[3], verified[2]) == []
    finally:
        verified[1].chmod(0o600)
    assert ci_mode.readable_keys(verified[3], verified[2]) == [verified[1]]


def _encodings(private):
    """The operator's Ed25519 private key, the Ed25519 half of the pair at `private`, in every encoding a file on the
    runner could hold it, the 32-byte seed of the pair's module lattice digital signature algorithm (ML-DSA) half,
    and an elliptic curve (EC) key in the traditional OpenSSL form, each as the bytes a file would hold."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec

    pair = scope.private_pair(private)
    key = pair.ed25519
    enc = ser.BestAvailableEncryption(b"a passphrase for the test")
    return {
        "pkcs8-pem": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()),
        "pkcs8-pem-encrypted": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, enc),
        "pkcs8-der": key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()),
        "pkcs8-der-encrypted": key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, enc),
        "openssh": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()),
        "raw": key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()),
        "mldsa-raw-seed": pair.mldsa65.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()),
        "ec-traditional-pem": ec.generate_private_key(ec.SECP256R1()).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()),
    }


@needs_opa
@pytest.mark.parametrize("encoding", ["pkcs8-pem", "pkcs8-pem-encrypted", "pkcs8-der", "pkcs8-der-encrypted", "openssh", "raw", "mldsa-raw-seed",
                                      "ec-traditional-pem"])
def test_ci_refuses_a_private_key_in_any_encoding(verified, home, docker, monkeypatch, tmp_path, capsys, encoding):
    # Only the unencrypted PKCS #8 PEM header was looked for, so the same key kept encrypted, as
    # OpenSSH writes it, as DER or as its 32 raw bytes, under any name beside the public key, passed. Failed before for
    # mldsa-raw-seed: a raw 32-byte file was tried as an Ed25519 key alone, so the seed of the
    # pair's ML-DSA-65 half passed.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    held = _encodings(verified[1])[encoding]
    verified[1].unlink()
    key = verified[2].with_name("deploy.bin")
    key.write_bytes(held)
    key.chmod(0o600)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    assert run_ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, f"a private key this user can read: {key}")


def test_a_wrapped_root_a_writer_card_and_other_32_byte_files_are_no_refusal(verified, home, tmp_path):
    # The raw form is refused only when it derives the public key the scope is checked with: a wrapped root, a writer
    # card and 32 random bytes beside the public key and in the home sign nothing and open nothing alone.
    from knight import keystore

    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=verified[0])
    keystore.FileCustody.path().unlink()
    verified[1].unlink()
    keys = records.keys_dir(ENGAGEMENT)
    for folder in (home, verified[2].parent):
        for name in (keystore.WRAPPED, keystore.CARD):
            shutil.copy(keys / name, folder / f"copy-{name}")
        _secret(folder / "random.bin")
    assert ci_mode.readable_keys(verified[3], verified[2]) == []


def github(monkeypatch, tmp_path, name, payload):
    """The event a GitHub Actions job names: GITHUB_EVENT_NAME, and the payload file at GITHUB_EVENT_PATH."""
    monkeypatch.setenv("GITHUB_EVENT_NAME", name)
    path = tmp_path / "event.json"
    if payload is not None:
        path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    return path


def pull_request(head, base="example/app", *, head_fork=False, base_fork=False):
    repo = {"full_name": head, "fork": head_fork} if head is not None else None
    return {"pull_request": {"number": 7, "head": {"repo": repo}, "base": {"repo": {"full_name": base, "fork": base_fork}}}}


@needs_opa
def test_ci_refuses_a_pull_request_target_event(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    # Refused whatever the payload says: the pull request here comes from the base repository itself.
    github(monkeypatch, tmp_path, "pull_request_target", pull_request("example/app"))
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "pull_request_target")


FORKS = {
    "another-repository": (pull_request("someone/app"), "a fork"),
    "fork-flag": (pull_request("example/app", head_fork=True), "a fork"),
    "head-repository-gone": (pull_request(None), "a fork"),
    "review-comment": (pull_request("someone/app"), "a fork"),
    "workflow-run": ({"workflow_run": {"head_repository": {"full_name": "someone/app", "fork": True}}, "repository": {"full_name": "example/app", "fork": False}}, "a fork"),
    # A workflow_run whose payload holds no workflow run cannot show it is no fork's.
    "workflow-run-without-a-run": ({"repository": {"full_name": "example/app", "fork": False}}, "a workflow run for a fork"),
    # Another allowed event whose payload carries a fork's workflow run is checked as a workflow_run is.
    "push-carrying-a-fork-run": ({"workflow_run": {"head_repository": {"full_name": "someone/app", "fork": True}}, "repository": {"full_name": "example/app", "fork": False}}, "a workflow run for a fork"),
}
EVENT_NAMES = {"review-comment": "pull_request_review_comment", "workflow-run": "workflow_run", "workflow-run-without-a-run": "workflow_run",
               "push-carrying-a-fork-run": "push"}


SAME_REPOSITORY = {"repository": {"full_name": "example/app", "fork": False}}
# Every event name outside the allowlist, each with a payload from the base repository itself, so the name alone refuses.
REFUSED_EVENTS = {
    "issue_comment": {**SAME_REPOSITORY, "issue": {"number": 7, "pull_request": {"url": "https://api.github.com/repos/example/app/pulls/7"}}},
    "pull_request_target": {**SAME_REPOSITORY, **pull_request("example/app")},
    "repository_dispatch": {**SAME_REPOSITORY, "action": "scan", "client_payload": {}},
    "check_run": {**SAME_REPOSITORY, "check_run": {"head_sha": "0" * 40}},
    "check_suite": {**SAME_REPOSITORY, "check_suite": {"head_sha": "0" * 40}},
    "discussion_comment": {**SAME_REPOSITORY, "discussion": {"number": 3}},
    "deployment_status": {**SAME_REPOSITORY, "deployment_status": {"state": "success"}},
    "an_event_github_may_add": SAME_REPOSITORY,
}


@needs_opa
@pytest.mark.parametrize("name", sorted(REFUSED_EVENTS))
def test_ci_runs_only_under_an_allowlisted_event(verified, home, docker, monkeypatch, tmp_path, capsys, name):
    # issue_comment and the other events that run in the base repository's context were let
    # through, and a comment on a fork's pull request reached knight ci. Every name outside the allowlist refuses.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    github(monkeypatch, tmp_path, name, REFUSED_EVENTS[name])
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, f"the GitHub Actions event is {name}")


@needs_opa
@pytest.mark.parametrize("case", sorted(FORKS))
def test_ci_refuses_a_fork_event(verified, home, docker, monkeypatch, tmp_path, capsys, case):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    payload, cause = FORKS[case]
    github(monkeypatch, tmp_path, EVENT_NAMES.get(case, "pull_request"), payload)
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, cause)


@needs_opa
@pytest.mark.parametrize("case", ["missing", "not-json", "not-an-object", "no-path", "empty-name", "no-pull-request", "no-base"])
def test_ci_refuses_an_event_payload_it_cannot_read(verified, home, docker, monkeypatch, tmp_path, capsys, case):
    # With GITHUB_EVENT_NAME set, a payload knight ci cannot read, or one that does not show where a pull request
    # came from, refuses: it cannot tell a fork from the base repository.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    payload = {"missing": None, "not-json": "{", "not-an-object": "[]", "no-path": {}, "empty-name": {},
               "no-pull-request": {"action": "opened"}, "no-base": {"pull_request": {"head": {"repo": {"full_name": "example/app"}}}}}[case]
    github(monkeypatch, tmp_path, "" if case == "empty-name" else "pull_request", payload)
    if case == "no-path":
        monkeypatch.delenv("GITHUB_EVENT_PATH")
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    # An empty name is refused as empty, ahead of the allowlist.
    refused(capsys, docker, out, "GITHUB_EVENT_NAME is empty" if case == "empty-name" else "GitHub Actions event")


ALLOWED_EVENTS = {
    "push": ("push", {"ref": "refs/heads/main", **SAME_REPOSITORY}),
    "schedule": ("schedule", {"schedule": "0 3 * * *", **SAME_REPOSITORY}),
    "workflow-dispatch": ("workflow_dispatch", {"inputs": {}, **SAME_REPOSITORY}),
    "merge-group": ("merge_group", {"merge_group": {"head_sha": "0" * 40}, **SAME_REPOSITORY}),
    "same-repository-pull-request": ("pull_request", pull_request("example/app")),
    "same-repository-review": ("pull_request_review", pull_request("example/app")),
    "same-repository-review-comment": ("pull_request_review_comment", pull_request("example/app")),
    "same-repository-workflow-run": ("workflow_run", {"workflow_run": {"head_repository": {"full_name": "example/app", "fork": False}}, **SAME_REPOSITORY}),
}


@needs_opa
@pytest.mark.parametrize("case", ["outside-github-actions", "pull-request-in-a-forked-repository", *sorted(ALLOWED_EVENTS)])
def test_the_event_checks_do_not_apply_outside_github_actions_and_pass_a_same_repository_event(verified, home, docker, monkeypatch, tmp_path, case):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    if case == "outside-github-actions":
        # No GITHUB_EVENT_NAME: not a GitHub Actions job, so no event is read, even a fork payload a path names.
        github(monkeypatch, tmp_path, "pull_request_target", pull_request("someone/app"))
        monkeypatch.delenv("GITHUB_EVENT_NAME")
    elif case in ALLOWED_EVENTS:
        github(monkeypatch, tmp_path, *ALLOWED_EVENTS[case])
    else:
        # A branch of a repository that is itself a fork: head and base are the same repository, both marked a fork.
        github(monkeypatch, tmp_path, "pull_request", pull_request("someone/app", "someone/app", head_fork=True, base_fork=True))
    assert ci(verified, jobs, out, "--fail-on", "critical") == 0
    assert calls() and out.exists()


# --- the pull request diff narrows focus only; evidence rides an ephemeral key shredded at job end -----------------


@pytest.mark.parametrize("lines", [False, True], ids=["an-array", "json-lines"])
def test_a_file_of_jobs_that_names_a_field_twice_is_refused(tmp_path, lines):
    # A job runs unattended and with no approval, and the last of two targets was taken in
    # silence, so a reviewer of the pull request could read the other. Failed before: the jobs loaded.
    good = '{"lane": "scout", "tool": "nmap", "target": "a.lab.test"}'
    twice = good[:-1] + ', "target": "b.lab.test"}'
    path = tmp_path / "jobs"
    path.write_text(f"{good}\n{twice}\n" if lines else f"[{good}, {twice}]", encoding="utf-8")
    with pytest.raises(ci_mode.CiError) as refused:
        ci_mode.load(path)
    assert str(refused.value) == (f"the calls file {path} names one field twice in one object, so what a reviewer reads need not be what runs: "
                                  "write it once")
    path.write_text(f"{good}\n{good}\n" if lines else f"[{good}, {good}]", encoding="utf-8")
    assert ci_mode.load(path) == [json.loads(good)] * 2


@pytest.mark.parametrize("text", ["[" * 100_000 + "]" * 100_000, '{"note": ' * 100_000 + "1" + "}" * 100_000, '[{"note": ' + "9" * 5000 + "}]"],
                         ids=["deep-lists", "deep-objects", "a-number-too-long"])
def test_a_file_of_jobs_no_reader_takes_is_refused_in_words(tmp_path, text):
    # Failed before: Python's own error left ci.load, and the job log named its type alone.
    path = tmp_path / "jobs"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ci_mode.CiError) as refused:
        ci_mode.load(path)
    assert str(refused.value) == f"the calls file {path} holds a value nested too deep or a number too long to be read"


def write_diff(tmp_path, *changed):
    """The changed paths of a pull request, one per line, as `git diff --name-only` writes them."""
    path = tmp_path / "changed.txt"
    path.write_text("".join(f"{c}\n" for c in changed), encoding="utf-8")
    return path


def scan_tools():
    """The tools of the calls the jobs made, the replays of the verify run left out."""
    return {e["data"]["tool"] for e in calls() if e["data"]["run_id"] == "c1"}


def job_key(home):
    """Every file that holds the job's evidence key: the key encryption key, and the engagement's wrapped root and card."""
    keys = records.keys_dir(ENGAGEMENT)
    assert home in keys.parents
    return {"kek": home / "kek.file", "root": keys / "root.wrapped", "card": keys / "writer.json"}


def at_job_end(monkeypatch, read):
    """Call `read` at job end, just before knight ci shreds the job's evidence key, since the engagement's sealed
    evidence opens nowhere after it; the dict returned holds what `read` gave under "value"."""
    held = {}
    shred = getattr(ci_mode, "shred", None)

    def spy(*args, **kwargs):
        held["value"] = read()
        return shred(*args, **kwargs)

    monkeypatch.setattr(ci_mode, "shred", spy, raising=False)
    return held


@needs_opa
def test_a_diff_target_not_in_the_signed_scope_is_never_scanned(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    off = ["offscope.lab.test", "http://offscope.lab.test:3000/login", "203.0.113.9", "../../etc/passwd"]
    diff = write_diff(tmp_path, *off, "frontend/src/app.ts")
    jobs = write_jobs(tmp_path, {**ZAP, "focus": ["frontend/*"]}, NAABU)
    assert ci(verified, jobs, out, "--diff", str(diff), "--fail-on", "critical") == 0
    # The diff is read as changed paths only: no target, host or address in it reaches a call or a container.
    assert {e["data"]["target"] for e in calls()} == {TARGET}
    for cmd in docker.calls:
        assert not any(word in arg for word in ("offscope", "203.0.113.9", "passwd") for arg in cmd), cmd
    # The run names each diff entry it ignored, and the SARIF file holds none of them.
    shown = capsys.readouterr()
    for entry in off:
        assert f"ignored diff entry {entry!r}" in shown.out, shown.out
    text = out.read_text(encoding="utf-8")
    assert not any(word in text for word in ("offscope", "203.0.113.9", "passwd"))


@needs_opa
@pytest.mark.parametrize(("changed", "focus", "ran"), [
    (["frontend/src/app.ts"], {"zap": ["frontend/*"], "naabu": ["infra/*"]}, {"zap"}),
    (["infra/main.tf"], {"zap": ["frontend/*"], "naabu": ["infra/*"]}, {"naabu"}),
    (["infra/main.tf", "frontend/x.ts"], {"zap": ["frontend/*"], "naabu": ["infra/*"]}, {"zap", "naabu"}),
    (["docs/readme.md"], {"zap": ["frontend/*"], "naabu": ["infra/*"]}, set()),
    (["infra/main.tf"], {"zap": ["frontend/*"]}, {"naabu"}),
    ([], {"zap": ["frontend/*"], "naabu": ["infra/*"]}, {"zap", "naabu"}),
    (None, {"zap": ["frontend/*"], "naabu": ["infra/*"]}, {"zap", "naabu"}),
], ids=["one-route", "the-other-route", "both-routes", "no-route", "a-job-without-focus-runs", "empty-diff", "no-diff"])
def test_the_diff_can_narrow_focus_to_a_scope_route(verified, home, docker, monkeypatch, tmp_path, capsys, changed, focus, ran):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    jobs = [{**job, "focus": focus[job["tool"]]} if job["tool"] in focus else job for job in (ZAP, NAABU)]
    extra = [] if changed is None else ["--diff", str(write_diff(tmp_path, *changed))]
    assert ci(verified, write_jobs(tmp_path, *jobs), out, *extra, "--fail-on", "critical") == 0
    # The diff only leaves jobs out of the run; an empty diff or none leaves the run whole.
    assert scan_tools() == ran
    assert out.exists()
    left = 2 - len(ran)
    shown = capsys.readouterr().out
    assert (f"the diff left {left} of 2 jobs out" in shown) == bool(left), shown


@needs_opa
@pytest.mark.parametrize("form", ["quoted", "nul-separated"])
def test_the_diff_reads_the_paths_git_quotes_and_a_nul_separated_file(verified, home, docker, monkeypatch, tmp_path, capsys, form):
    # git diff --name-only writes a path with a byte outside printable ASCII in C quotes, with octal
    # escapes, and the diff file was read line by line as written, so such a path matched no focus and the job was
    # left out. A file from git diff --name-only -z is read as NUL-separated paths.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    diff = tmp_path / "changed.txt"
    if form == "quoted":
        diff.write_bytes(b'"frontend/caf\\303\\251 \\"menu\\".ts"\n')
    else:
        diff.write_bytes("docs/readme.md\0frontend/caf\u00e9\nmenu.ts\0".encode("utf-8"))
    jobs = write_jobs(tmp_path, {**ZAP, "focus": ["frontend/*"]}, {**NAABU, "focus": ["infra/*"]})
    assert ci(verified, jobs, out, "--diff", str(diff), "--fail-on", "critical") == 0
    assert scan_tools() == {"zap"}
    shown = capsys.readouterr().out
    assert "ignored diff entry 'frontend/" not in shown, shown
    assert ci_mode.read_diff(diff)[-1] == ('frontend/caf\u00e9 "menu".ts' if form == "quoted" else "frontend/caf\u00e9\nmenu.ts")


@pytest.mark.parametrize("line", ['"a\\12"', '"a\\+12b"', '"a\\1_2b"', '"a\\ 12b"', '"a\\"', '"a\\q"', '"a\\303"'])
def test_a_quoted_diff_line_outside_git_s_c_quoting_is_refused(tmp_path, line):
    # Three octal digits after a backslash, or one of git's one-letter escapes, and the bytes UTF-8; anything else in a
    # quoted line refuses the diff file, so no path is read in a form git never writes.
    diff = tmp_path / "changed.txt"
    diff.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(ci_mode.CiError, match="not in git's C quoting"):
        ci_mode.read_diff(diff)


def _sigterm(*args, **kwargs):
    # knight ci's command takes SIGTERM as Ctrl+C (cli._unwind_on_signals); never send it to a process without that.
    assert signal.getsignal(signal.SIGTERM) is cli._interrupt
    os.kill(os.getpid(), signal.SIGTERM)
    for _ in range(200):
        time.sleep(0.01)
    raise AssertionError("SIGTERM did not unwind knight ci")


def _raise(exc):
    def raiser(*args, **kwargs):
        raise exc

    return raiser


# How each job ends, and what knight ci gives back: an exit code, or the interrupt that unwinds it.
ENDINGS = {
    "clean": ("critical", None, 0),
    "finding-reached": ("medium", None, 2),
    "infrastructure-error": ("critical", "unbuildable", 1),
    "exception": ("critical", ("sarif", "document", RuntimeError("the document could not be made")), 1),
    "ctrl-c": ("critical", ("verifier", "verify", KeyboardInterrupt()), KeyboardInterrupt),
    "sigterm": ("critical", ("verifier", "verify", "sigterm"), KeyboardInterrupt),
}


@needs_opa
@pytest.mark.parametrize("ending", sorted(ENDINGS))
def test_the_ephemeral_evidence_key_is_shredded_at_job_end(verified, home, docker, monkeypatch, tmp_path, ending):
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    fail_on, fault, expected = ENDINGS[ending]
    if fault == "unbuildable":
        monkeypatch.setattr(run.images, "ensure", _raise(run.images.ImageError("cannot build zap")))
    elif fault is not None:
        module, name, exc = fault
        monkeypatch.setattr(getattr(ci_mode, module), name, _sigterm if exc == "sigterm" else _raise(exc))
    held = at_job_end(monkeypatch, lambda: {name: path.exists() for name, path in job_key(home).items()})
    out = tmp_path / "knight.sarif"
    if isinstance(expected, int):
        assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", fail_on) == expected
    else:
        with pytest.raises(expected):
            ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", fail_on)
    # Gone from the disk and from the process: nothing left opens the engagement's sealed evidence.
    assert not any(path.exists() for path in job_key(home).values()), [str(p) for p in job_key(home).values() if p.exists()]
    with pytest.raises(records.RecordError, match="evidence key for lab-001 is unavailable"):
        records.open(ENGAGEMENT).unlock()
    # knight ci made the key for the job: every file of it was there until the job ended.
    assert held["value"] == {"kek": True, "root": True, "card": True}
    # The next job makes a key of its own: nothing this one left is refused as a readable key.
    assert ci_mode.readable_keys(verified[3], verified[2]) == []


@needs_opa
def test_no_evidence_body_reaches_sarif_or_the_log(verified, home, docker, monkeypatch, tmp_path, capsys):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs = write_jobs(tmp_path, ZAP, NAABU)
    # The SARIF file is what a job uploads, so it never sits in the Knight home, where the sealed store is.
    home.mkdir(parents=True, exist_ok=True)
    assert ci(verified, jobs, home / "knight.sarif", "--fail-on", "critical") == 1
    refused(capsys, docker, home / "knight.sarif", "inside the Knight home")
    before = {p for p in tmp_path.rglob("*") if home not in p.parents and p != home}
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    out = tmp_path / "out" / "knight.sarif"
    assert ci(verified, jobs, out, "--fail-on", "critical") == 0
    found = held["value"]
    assert found and any(f.get("evidence_excerpt") for f in found)
    doc = json.loads(out.read_text(encoding="utf-8"))
    metadata_only(doc, found, scope.verify(verified[3], verified[2])["targets"])
    # The job log holds no scanner text either: no title, evidence excerpt or attack of any finding.
    shown = capsys.readouterr()
    log = shown.out + shown.err
    for f in found:
        for name in ("title", "evidence_excerpt", "attack"):
            value = f.get(name)
            if isinstance(value, str) and len(value) >= 4:
                assert value not in log, (f["id"], name)
    # Outside the Knight home the job wrote the SARIF file and its folder, and nothing else.
    after = {p for p in tmp_path.rglob("*") if home not in p.parents and p != home}
    assert after - before == {out, out.parent}


# --- the job log: no reason text from a call result and no exception text -----------------------------------------

# An Internet Protocol address literal of either family, as a reason or an exception could carry one into the log.
IP_LITERAL = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}\b")


@needs_opa
@pytest.mark.parametrize("case", ["lookup", "exception"])
def test_the_job_log_carries_no_reason_or_exception_text(verified, home, docker, monkeypatch, tmp_path, capsys, case):
    # Each result line printed the call's reasons and a refusal printed the exception's text, so
    # a lookup that answered a cloud metadata address put that address in a job log anyone with read access sees.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    if case == "lookup":
        docker.address = b'<address addr="169.254.169.254" addrtype="ipv4"/>'
        code = ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--fail-on", "critical")
        reasons = [r for e in calls() for r in e["data"].get("reasons") or []]
        assert reasons and any("169.254.169.254" in r for r in reasons), reasons
    else:
        monkeypatch.setattr(ci_mode.sarif, "document", _raise(RuntimeError("the document could not reach 192.0.2.7 or 2001:db8::7")))
        code = ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical")
        reasons = ["the document could not reach"]
        assert code == 1
    shown = capsys.readouterr()
    log = shown.out + shown.err
    assert not IP_LITERAL.findall(log), log
    for reason in reasons:
        assert reason not in log, (reason, log)
    if case == "exception":
        # Raised once the calls had started, so the line points to the records that hold what happened.
        assert f"refuse: RuntimeError; {HELD_BY_THE_CHAIN}" in shown.err, shown.err


HELD_BY_THE_CHAIN = "the audit chain and the run records hold what happened"


@needs_opa
@pytest.mark.parametrize("case", ["unreadable-notes", "notes-off-schema", "error-before-a-call"])
def test_a_refusal_before_any_call_never_points_to_the_audit_chain(verified, home, docker, monkeypatch, tmp_path, capsys, case):
    # A notes file knight ci could not read printed "refuse: ReportError" and pointed to the audit
    # chain and the run records, which held nothing of it. A notes file it cannot use is refused in fixed text naming
    # the file, and an error raised before any call names its type alone.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    bad = tmp_path / "notes.yaml"
    extra = ["--notes", str(bad)]
    if case == "unreadable-notes":
        bad.write_text("{", encoding="utf-8")
    elif case == "notes-off-schema":
        bad.write_text("tester: 169.254.169.254\nsurprise: 192.0.2.7\n", encoding="utf-8")
    else:
        extra = []
        monkeypatch.setattr(ci_mode, "narrow", _raise(RuntimeError("the diff could not reach 192.0.2.7")))
    assert ci(verified, jobs, out, *extra, "--fail-on", "critical") == 1
    shown = capsys.readouterr()
    assert HELD_BY_THE_CHAIN not in shown.err and not IP_LITERAL.findall(shown.out + shown.err), shown.err
    if case == "error-before-a-call":
        assert "refuse: RuntimeError" in shown.err, shown.err
    else:
        assert f"refuse: the notes file {bad} " in shown.err, shown.err
    assert docker.calls == [] and calls() == [] and not out.exists()


@needs_opa
def test_each_call_line_carries_its_number_among_the_jobs_run_from_1(verified, home, docker, monkeypatch, tmp_path, capsys):
    # The call lines counted from 0, while the diff names the jobs it left out counting from 1.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), tmp_path / "knight.sarif", "--fail-on", "critical") == 0
    shown = capsys.readouterr().out
    numbers = [int(m[1]) for m in re.finditer(r"(?m)^ *(\d+)  \S+ +(?:web|scout)/", shown)]
    assert numbers == [1, 2], shown


# --- exit precedence, a shred that fails, a home that holds a key, and the exit criteria end to end -------------------


def _paused(real):
    def execute_many(*args, **kwargs):
        results = real(*args, **kwargs)
        results.paused = ci_mode.dispatch.PAUSED
        return results

    return execute_many


def _after_verify(real, then):
    def verify(engagement, *args, **kwargs):
        checked = real(engagement, *args, **kwargs)
        then(engagement, checked)
        return checked

    return verify


def _halt_file(engagement, checked):
    path = audit.halt_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"engagement": engagement, "reason": "test"}), encoding="utf-8")


def _halted(real):
    def execute_many(*args, **kwargs):
        results = real(*args, **kwargs)
        results[0].status = "halted"
        return results

    return execute_many


def _unrecorded(engagement, checked):
    checked.outcomes[0].result = "unrecorded"


def _no_replay_image(folder, root=None, **_):
    if folder == "replay":
        raise run.images.ImageError("cannot build replay")
    return f"knight-{folder}:test"


# Each fault, how the test brings it about, and the problem line it gives on stderr.
FAULTS = {
    "halt": (lambda m: m.setattr(ci_mode.verifier, "verify", _after_verify(ci_mode.verifier.verify, _halt_file)), "is halted"),
    "halted-call": (lambda m: m.setattr(ci_mode.dispatch, "execute_many", _halted(ci_mode.dispatch.execute_many)), "1 call was halted"),
    "pause": (lambda m: m.setattr(ci_mode.dispatch, "execute_many", _paused(ci_mode.dispatch.execute_many)), "the run paused"),
    "replay-infrastructure": (lambda m: m.setattr(run.images, "ensure", _no_replay_image), "refused for infra_fatal"),
    "unrecorded-verdict": (lambda m: m.setattr(ci_mode.verifier, "verify", _after_verify(ci_mode.verifier.verify, _unrecorded)), "could not be recorded"),
}


@needs_opa
@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_an_error_exits_1_over_a_finding_that_reaches_fail_on(verified, home, docker, monkeypatch, tmp_path, capsys, fault):
    # With verified medium findings and --fail-on medium the run exits 2, unless it met a halt, a
    # pause, an infrastructure failure in the replays or a verdict it could not record: 1 wins over 2.
    # One verdict of ten is left unrecorded in its case, so the run must exit 1 on any and not on all alone.
    scanning(docker, monkeypatch, one=fault != "unrecorded-verdict")
    answer(docker, monkeypatch, OPEN)
    inject, problem = FAULTS[fault]
    inject(monkeypatch)
    assert ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif", "--fail-on", "medium") == 1
    err = capsys.readouterr().err
    assert "problem: " in err and problem in err, err
    # Trouble in the run's own calls skips the replays: no call of the verify run is made.
    replayed = [e for e in calls() if e["data"]["run_id"] == "c1" + ci_mode.VERIFY_SUFFIX]
    assert (replayed == []) == (fault in ("pause", "halted-call")), [e["data"]["run_id"] for e in calls()]


@needs_opa
def test_three_gate_refusals_pause_a_ci_run_and_exit_1(verified, home, docker, monkeypatch, tmp_path, capsys):
    # A gate refusal is coverage, but the third target_caused gate refusal in one run pauses it
    # (dispatch.PAUSE_AFTER_REFUSALS), the dispatcher writes injection_suspected, and knight ci exits 1 whatever
    # --fail-on reads.
    scanning(docker, monkeypatch)
    # Each scout lookup answers a cloud metadata address, which the gate refuses as a target's doing.
    docker.address = b'<address addr="169.254.169.254" addrtype="ipv4"/>'
    out = tmp_path / "knight.sarif"
    jobs = write_jobs(tmp_path, *[NAABU] * (ci_mode.dispatch.PAUSE_AFTER_REFUSALS + 1))
    assert ci(verified, jobs, out, "--fail-on", "critical") == 1
    made = calls()
    counted = [e for e in made if e["data"]["status"] == "refused" and e["data"]["failure_class"] == "target_caused"]
    assert len(counted) >= ci_mode.dispatch.PAUSE_AFTER_REFUSALS, [e["data"] for e in made]
    (suspected,) = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "injection_suspected"]
    assert suspected["threshold"] == ci_mode.dispatch.PAUSE_AFTER_REFUSALS
    err = capsys.readouterr().err
    assert "problem: the run paused" in err and "169.254.169.254" not in err, err
    assert out.exists()


@needs_opa
@pytest.mark.parametrize("step", ["wrapped-root", "files"])
def test_a_shred_that_fails_exits_1_and_still_drops_the_keys_in_memory(verified, home, docker, monkeypatch, tmp_path, capsys, step):
    # A key file that cannot be deleted at job end is named on stderr and exits 1; the run never
    # says the key was shredded, and every key the process holds is dropped all the same.
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, OPEN)
    if step == "wrapped-root":
        monkeypatch.setattr(ci_mode.keystore.FileCustody, "destroy", _raise(OSError("read-only file system")))
    else:
        monkeypatch.setattr(ci_mode, "_remove", _raise(OSError("read-only file system")))
    forgot = []
    real_forget = records.forget
    monkeypatch.setattr(ci_mode.records, "forget", lambda: (forgot.append(True), real_forget())[1])
    assert ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif", "--fail-on", "critical") == 1
    shown = capsys.readouterr()
    assert "was not shredded" in shown.err, shown.err
    assert "shredded" not in shown.out, shown.out
    assert forgot


@needs_opa
def test_ci_refuses_a_home_where_the_engagement_already_has_a_key(verified, home, docker, monkeypatch, tmp_path, capsys):
    # An engagement key already kept under passphrase custody in the home belongs to someone
    # else; knight ci refuses before any call and leaves it as it was.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: TEST_PASSPHRASE), scope=verified[0])
    root = records.keys_dir(ENGAGEMENT) / keystore.WRAPPED
    before = root.read_bytes()
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "already has an evidence key")
    assert root.read_bytes() == before


@needs_opa
def test_ci_refuses_a_new_key_over_a_passphrase_sealed_store_with_no_key_files(verified, home, docker, monkeypatch, tmp_path, capsys):
    # ci.run reaches keystore.create for a cardless engagement. A store sealed under passphrase custody
    # leaves no key-encryption-key at FileCustody.path(), so ci.key_refusal passes and create is reached; it must refuse
    # rather than make a new key over the sealed store. Failing first on main 2182fd35, where ci made the key.
    scanning(docker, monkeypatch)
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: TEST_PASSPHRASE), scope=verified[0])
    records.store_evidence(ENGAGEMENT, b"KNIGHTCANARY21CI000000")
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    sealed = sorted(p.name for p in records.engagement_dir(ENGAGEMENT).rglob("*") if p.is_file())  # the evidence, key files now gone
    removed, forgot = [], []
    real_remove, real_forget = ci_mode._remove, records.forget
    monkeypatch.setattr(ci_mode, "_remove", lambda p: (removed.append(p), real_remove(p))[1])
    monkeypatch.setattr(ci_mode.records, "forget", lambda: (forgot.append(True), real_forget())[1])
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "cannot make the job's evidence key")
    assert not audit.chain_path(ENGAGEMENT).exists()  # no evidence_key entry appended
    assert sorted(p.name for p in records.engagement_dir(ENGAGEMENT).rglob("*") if p.is_file()) == sealed  # sealed evidence untouched
    # create refused over the sealed store before it wrote any key encryption key of its own (custody.made stays False),
    # so the except removes none, but it still drops every key the process holds (here: a key encryption key this job
    # did not make is kept; and forget still runs).
    assert removed == [] and forgot


@needs_opa
@pytest.mark.parametrize("damage", ["chain gone", "chain zero bytes"])
def test_ci_leaves_the_engagements_key_files_when_a_refusal_would_shred_them(verified, home, docker, monkeypatch, tmp_path, capsys, damage):
    # With the engagement's key files present and the chain missing or zero
    # bytes, key_refusal once returned None (it read only the kek.file and the chain's KEY/CLOSED entries), create
    # refused through _leftovers_refusal, and the finally shredded the key files create had just refused to touch, so a
    # passphrase store could never be opened again. key_refusal now refuses on the key files, before the shredding try,
    # so they survive. Failing first: the files were deleted.
    scanning(docker, monkeypatch)
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: TEST_PASSPHRASE), scope=verified[0])
    records.store_evidence(ENGAGEMENT, b"KNIGHTCANARY21CI000000")
    keystore.forget()
    keys = records.keys_dir(ENGAGEMENT)
    before = {p.name: p.read_bytes() for p in keys.iterdir()}
    assert {keystore.WRAPPED, keystore.CARD} <= set(before)
    chain = audit.chain_path(ENGAGEMENT)
    chain.unlink() if damage == "chain gone" else chain.write_bytes(b"")
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "already has key files")
    assert {p.name: p.read_bytes() for p in keys.iterdir()} == before  # the key files create refused to touch survive


@needs_opa
@pytest.mark.parametrize("keep", [keystore.WRAPPED, keystore.CARD])
def test_ci_refuses_a_lone_key_file_with_the_chain_gone(verified, home, docker, monkeypatch, tmp_path, capsys, keep):
    # key_refusal reads either key file on its own, not only the two together: a lone WRAPPED or CARD still belongs to the
    # engagement and the job's shred would destroy it, so ci refuses on it before the shredding try.
    scanning(docker, monkeypatch)
    keystore.create(ENGAGEMENT, keystore.PassphraseCustody(lambda new: TEST_PASSPHRASE), scope=verified[0])
    records.store_evidence(ENGAGEMENT, b"KNIGHTCANARY21CI000000")
    keystore.forget()
    keys = records.keys_dir(ENGAGEMENT)
    (keys / (keystore.CARD if keep == keystore.WRAPPED else keystore.WRAPPED)).unlink()
    before = {p.name: p.read_bytes() for p in keys.iterdir()}
    assert set(before) == {keep}
    audit.chain_path(ENGAGEMENT).unlink()
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "already has key files")
    assert {p.name: p.read_bytes() for p in keys.iterdir()} == before  # the lone key file survives


@needs_opa
@pytest.mark.parametrize("boom", [KeyboardInterrupt, OSError])
def test_ci_shreds_the_job_key_when_create_exits_other_than_a_keystore_error(verified, home, docker, monkeypatch, tmp_path, boom):
    # Create exiting by anything other than KeystoreError (a signal unwound to KeyboardInterrupt, an OSError on a
    # full disk) after it wrote the job's own key files must still shred them and drop the keys. Before the fix only
    # KeystoreError was caught and the shredding try began after create returned, so these left a usable key on disk.
    scanning(docker, monkeypatch)
    keys = records.keys_dir(ENGAGEMENT)
    forgot = []
    real_forget = records.forget
    monkeypatch.setattr(ci_mode.records, "forget", lambda: (forgot.append(True), real_forget())[1])

    def fake_create(engagement, custody, *, scope, **extra):
        paths.private_dir(records.keys_dir(engagement))
        (records.keys_dir(engagement) / keystore.WRAPPED).write_bytes(b"wrapped root")
        (records.keys_dir(engagement) / keystore.CARD).write_bytes(b"writer card")
        paths.private_dir(keystore.FileCustody.path().parent)
        keystore.FileCustody.path().write_bytes(b"k" * 32)
        custody.made = True
        raise boom("interrupted mid create")

    monkeypatch.setattr(ci_mode.keystore, "create", fake_create)
    verified[1].unlink(missing_ok=True)
    out = tmp_path / "knight.sarif"
    with pytest.raises(boom):
        ci_mode.run(verified[3], verified[2], write_jobs(tmp_path, ZAP), out, run_id="c1", fail_on="critical")
    assert not (keys / keystore.WRAPPED).exists() and not (keys / keystore.CARD).exists()  # the job's key files shredded
    assert not keystore.FileCustody.path().exists()  # the key encryption key this job made shredded
    assert forgot  # every key the process holds dropped


@needs_opa
@pytest.mark.parametrize("made", [True, False])
def test_ci_removes_a_key_encryption_key_only_when_its_own_create_made_it(verified, home, docker, monkeypatch, tmp_path, capsys, made):
    # key_refusal saw no kek, then create refuses while a kek is on disk. The one this job's own create made
    # (custody.made True) ci removes; one another process sharing the home made (custody.made False) ci leaves, so that
    # process's wrapped roots still open. Before the fix ci unlinked kek.file unconditionally.
    scanning(docker, monkeypatch)

    def fake_create(engagement, custody, *, scope, **extra):
        paths.private_dir(keystore.FileCustody.path().parent)
        keystore.FileCustody.path().write_bytes(b"k" * 32)
        custody.made = made
        raise keystore.KeystoreError("refused after a kek appeared")

    monkeypatch.setattr(ci_mode.keystore, "create", fake_create)
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "cannot make the job's evidence key")
    assert keystore.FileCustody.path().exists() == (not made)  # removed iff this job's own create made it


@needs_opa
def test_ci_names_a_cause_neutral_word_and_still_drops_keys_when_removing_the_kek_fails(verified, home, docker, monkeypatch, tmp_path, capsys):
    # A KeystoreError from create can be an operator's mishome or an infrastructure fault (a full disk, a chain lock
    # that ran out), so the job log word is cause-neutral, not "operator"; and an OSError removing the job's own kek must
    # not skip records.forget. Before the fix the word was "(operator)" and an unlink OSError propagated past forget.
    scanning(docker, monkeypatch)

    def fake_create(engagement, custody, *, scope, **extra):
        paths.private_dir(keystore.FileCustody.path().parent)
        keystore.FileCustody.path().write_bytes(b"k" * 32)
        custody.made = True
        raise keystore.KeystoreError("a chain lock that ran out")

    def boom(_path):
        raise OSError("read-only file system")

    forgot = []
    real_forget = records.forget
    monkeypatch.setattr(ci_mode.keystore, "create", fake_create)
    monkeypatch.setattr(ci_mode, "_remove", boom)
    monkeypatch.setattr(ci_mode.records, "forget", lambda: (forgot.append(True), real_forget())[1])
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    err = capsys.readouterr().err
    assert "key refused" in err and "(operator)" not in err  # cause-neutral word, not operator
    assert forgot  # forget ran even though the kek removal raised
    assert docker.calls == [] and not out.exists()


@pytest.mark.parametrize("made", [True, False])
def test_shred_removes_the_key_encryption_key_only_when_this_job_made_it(home, made):
    # The shred half of keeping a key this job did not make. At job end shred removes the kek only when this job's
    # own link made it (custody.made True); one another process sharing the home made and this job adopted (False) stays,
    # so that process's wrapped roots still open. The test of ci's own handler exercises only the KeystoreError cleanup
    # path in ci.run, never shred itself, so a regression of shred's guard (if custody.made -> if True) passed every
    # named test.
    keys = records.keys_dir(ENGAGEMENT)
    paths.private_dir(keys)
    (keys / keystore.WRAPPED).write_bytes(b"wrapped root")
    (keys / keystore.CARD).write_bytes(b"writer card")
    paths.private_dir(keystore.FileCustody.path().parent)
    keystore.FileCustody.path().write_bytes(b"k" * 32)
    custody = keystore.FileCustody()
    custody.made = made
    ci_mode.shred(ENGAGEMENT, custody)
    assert keystore.FileCustody.path().exists() == (not made)  # removed iff this job's own link made it
    assert not (keys / keystore.WRAPPED).exists() and not (keys / keystore.CARD).exists()  # the engagement's own files always go


@needs_opa
def test_an_interrupt_during_create_is_not_masked_by_a_shred_that_leaves_a_key(verified, home, docker, monkeypatch, tmp_path):
    # Create is interrupted after writing the job's key files; shred then cannot delete one of them
    # and raises its leftover CiError inside the except BaseException arm. The interrupt must still be what escapes (the
    # CiError riding as its __context__), not a CiError that masks the signal. Before the fix shred's raise ran before
    # the arm's raise, so Ctrl+C left the process as a CiError exit instead of dying by the signal.
    scanning(docker, monkeypatch)

    def fake_create(engagement, custody, *, scope, **extra):
        paths.private_dir(records.keys_dir(engagement))
        (records.keys_dir(engagement) / keystore.WRAPPED).write_bytes(b"wrapped root")
        (records.keys_dir(engagement) / keystore.CARD).write_bytes(b"writer card")
        paths.private_dir(keystore.FileCustody.path().parent)
        keystore.FileCustody.path().write_bytes(b"k" * 32)
        custody.made = True
        raise KeyboardInterrupt("interrupted mid create")

    def boom(_path):
        raise OSError("read-only file system")  # the kek and card removals fail, so shred raises its leftover CiError

    monkeypatch.setattr(ci_mode.keystore, "create", fake_create)
    monkeypatch.setattr(ci_mode, "_remove", boom)
    verified[1].unlink(missing_ok=True)
    out = tmp_path / "knight.sarif"
    with pytest.raises(KeyboardInterrupt) as caught:
        ci_mode.run(verified[3], verified[2], write_jobs(tmp_path, ZAP), out, run_id="l2b", fail_on="critical")
    assert isinstance(caught.value.__context__, ci_mode.CiError)  # the leftover-key error rides as context, not as the exit


@needs_opa
def test_an_error_during_create_surfaces_the_shred_leftover_not_the_raw_error(verified, home, docker, monkeypatch, tmp_path):
    # The ordinary-error half: when create fails with a plain error (not an interrupt) and shred
    # then cannot delete a key file, the leftover CiError surfaces as it does from the _job finally, so the command
    # ends with the "delete by hand" text rather than letting the raw error escape. Pins the inner re-raise: deleting it
    # would let the original OSError out instead, with the CiError only as its context.
    scanning(docker, monkeypatch)

    def fake_create(engagement, custody, *, scope, **extra):
        paths.private_dir(records.keys_dir(engagement))
        (records.keys_dir(engagement) / keystore.WRAPPED).write_bytes(b"wrapped root")
        (records.keys_dir(engagement) / keystore.CARD).write_bytes(b"writer card")
        paths.private_dir(keystore.FileCustody.path().parent)
        keystore.FileCustody.path().write_bytes(b"k" * 32)
        custody.made = True
        raise OSError("disk full mid create")

    def boom(_path):
        raise OSError("read-only file system")  # the kek and card removals fail, so shred raises its leftover CiError

    monkeypatch.setattr(ci_mode.keystore, "create", fake_create)
    monkeypatch.setattr(ci_mode, "_remove", boom)
    verified[1].unlink(missing_ok=True)
    out = tmp_path / "knight.sarif"
    with pytest.raises(ci_mode.CiError):  # the leftover CiError surfaces, not the raw OSError from create
        ci_mode.run(verified[3], verified[2], write_jobs(tmp_path, ZAP), out, run_id="l2bo", fail_on="critical")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file of mode 000")
@needs_opa
def test_ci_refuses_a_home_that_holds_a_key_encryption_key_it_cannot_read(verified, home, docker, monkeypatch, tmp_path, capsys):
    # The private key check passes a file this user cannot read, but a key encryption key in the home is someone
    # else's however it is kept, and the job's shred would delete it: refused before any call, and left in place.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    kek = _secret(home / "kek.file")
    kek.chmod(0)
    out = tmp_path / "knight.sarif"
    try:
        assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
        refused(capsys, docker, out, f"a key encryption key is already at {kek}")
        assert kek.exists()
    finally:
        kek.chmod(0o600)


def _zap_high():
    """The Juice Shop baseline report with the cross-domain alert raised to ZAP's high risk."""
    doc = json.loads(ZAP_JUICE_SHOP.read_text(encoding="utf-8"))
    for site in doc["site"]:
        for alert in site["alerts"]:
            if alert["pluginid"] == "10098":
                alert["riskcode"], alert["riskdesc"] = "3", "High (Medium)"
    # The recorded report is older than the words an image writes of its own scan (scanning).
    return json.dumps({**doc, "knightScan": WHOLE_SCAN}).encode("utf-8")


@needs_opa
@pytest.mark.parametrize(("fail_on", "code"), [("high", 2), ("critical", 0)])
def test_a_verified_high_finding_exits_2_at_high_and_0_at_critical(verified, home, docker, monkeypatch, tmp_path, fail_on, code):
    # ZAP's highest risk is high, so a verified high finding reaches --fail-on high and never
    # --fail-on critical.
    scanning(docker, monkeypatch)
    docker.stdout = _zap_high()
    answer(docker, monkeypatch, OPEN)
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    assert ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif", "--fail-on", fail_on) == code
    assert "high" in {f["severity"]["risk"] for f in held["value"] if f["status"] == "verified"}


@needs_opa
def test_one_run_writes_a_fail_an_inconclusive_and_a_refused_result_that_validate(verified, home, docker, monkeypatch, tmp_path):
    # One knight ci run whose SARIF file holds a verified finding (fail), a finding the replay
    # could not decide (open, inconclusive) and a call the run loop refused (refused coverage), checked against the
    # SARIF 2.1.0 schema.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    inner = run.subprocess.run
    replays = []

    def fake(cmd, **kwargs):
        if cmd[0] == "/usr/bin/docker" and "-sL" in cmd and docker.resolve_guards and docker.resolve_guards[-1][3] == "scout":
            # The scout lane's lookup answers a cloud metadata address, which the run loop refuses. Its container's State,
            # read before its removal, records that clean exit 0, so the refusal is the address's.
            docker.calls.append(cmd)
            docker.exits[cmd[cmd.index("--name") + 1]] = 0
            return run.subprocess.CompletedProcess(cmd, 0, b'<address addr="169.254.169.254" addrtype="ipv4"/>', b"")
        done = inner(cmd, **kwargs)
        if cmd[0] == "/usr/bin/docker" and "knight-replay:test" in cmd:
            replays.append(cmd)
            if len(replays) == 1:
                # The first replay's third reply misses what the criteria look for, so its finding stays undecided.
                lines = done.stdout.splitlines()
                last = json.loads(lines[-1])
                last["headers"] = CLOSED
                done = run.subprocess.CompletedProcess(cmd, done.returncode, b"\n".join([*lines[:-1], json.dumps(last).encode()]) + b"\n", b"")
            # The proxy frames the reply the exchange carried, so the verdict (read from the proxy's bytes) sees the
            # same third reply the tool did; update the fake proxy's source to this run's final output.
            docker.last_replay_output = done.stdout
        return done

    monkeypatch.setattr(run.subprocess, "run", fake)
    out = tmp_path / "knight.sarif"
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    # The target's own answer had the call refused, so the run exits 1 and still writes the whole file (A072).
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--fail-on", "critical") == 1
    text = out.read_text(encoding="utf-8")
    doc = json.loads(text)
    # The refused call's reasons name the metadata address; the file holds no address and nothing the scope did not name.
    reasons = [r for e in calls() for r in e["data"].get("reasons") or []]
    assert any("169.254.169.254" in r for r in reasons), reasons
    metadata_only(doc, held["value"], verified[0]["targets"])
    assert not IP_LITERAL.findall(text), IP_LITERAL.findall(text)
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, errors[0].message
    results = doc["runs"][0]["results"]
    assert any(r["kind"] == "fail" for r in results)
    assert any(r["kind"] == "open" and r.get("properties", {}).get("verdict_result") == "inconclusive" for r in results)
    assert any(r["ruleId"] == "knight/coverage/refused" and r["kind"] == "open" for r in results)


@needs_opa
def test_ci_refuses_with_no_anchor_installed_and_makes_no_key(verified, home, docker, monkeypatch, tmp_path, capsys):
    # With the anchor enforced and none installed, preflight's anchor.require("scan") refuses
    # before the scope is read: exit 1, no call, and no key file made.
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    monkeypatch.setattr(anchor, "ENFORCE", True)
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    refused(capsys, docker, out, "no root-owned anchor is installed")
    assert not (home / "kek.file").exists() and not records.keys_dir(ENGAGEMENT).exists()


# --- knight ci --dry-run checks the calls file and prints the calls the diff leaves in, and writes nothing -----------


@needs_opa
def test_ci_dry_run_checks_the_file_and_writes_no_sarif(verified, home, docker, monkeypatch, tmp_path, capsys):
    # knight ci could not check a calls file without making a key, running every job and writing its Static
    # Analysis Results Interchange Format (SARIF) file.
    marker = "planted-" + secrets.token_hex(8)
    jobs = write_jobs(tmp_path, ZAP, {**NAABU, "focus": ["infra/*"]}, {**NAABU, "focus": ["frontend/*"]})
    diff = write_diff(tmp_path, "frontend/src/app.ts", f"docs/{marker}.md")
    out = tmp_path / "out" / "knight.sarif"
    before = sorted(home.rglob("*"))
    assert ci(verified, jobs, out, "--dry-run", "--diff", str(diff)) == 0
    shown = capsys.readouterr().out
    assert "the diff left 1 of 3 jobs out (job 2): no changed path matches their focus\n" in shown
    assert "1 diff entry matches no job's focus and is ignored; a diff entry is a changed path, never a target\n" in shown
    blocks = re.split(r"^(?:call \d+: |dry run: )", shown, flags=re.M)
    assert len(blocks) == 4
    for block, job in zip(blocks[1:3], (ZAP, NAABU), strict=True):
        dry = run.execute({**job, "engagement": ENGAGEMENT, "run_id": "c1"}, verified[0], verified[2], dry_run=True)
        assert dry.status == "dry_run"
        named = f"{job['lane']}/{job['tool']}" + (f"/{job['profile']}" if "profile" in job else "")
        assert block.startswith(f"{named} on {TARGET}\n")
        assert f"  argv: {' '.join(dry.argv)}\n" in block
        assert f"  args_sha256: {dry.call['args_sha256']}\n" in block
        assert f"  exec_sha256: {dry.call['exec_sha256']}\n" in block
        assert "  gate, before the name lookup: allow\n" in block
    # The calls the diff leaves in are numbered from 1, as the job log numbers the calls a real run makes.
    assert "\ncall 1: web/zap/baseline" in shown and "\ncall 2: scout/naabu" in shown
    assert shown.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert marker not in shown
    # No SARIF file, no folder for it, no key, no record, no chain entry, no container and no guard.
    assert not out.exists() and not out.parent.exists()
    assert sorted(home.rglob("*")) == before
    assert calls() == [] and audit.entries(ENGAGEMENT) == []
    assert docker.calls == [] and docker.guards == [] and docker.resolve_guards == []
    # A dry run needs no --sarif; a run does, and refuses before anything without one.
    base = ["ci", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(jobs)]
    assert cli.main([*base, "--dry-run"]) == 0
    capsys.readouterr()
    assert cli.main(base) == 1
    assert "refuse: give --sarif, the SARIF file to write; only --dry-run runs without one" in capsys.readouterr().err
    # A call the gate refuses exits 1, never 2, which knight ci keeps for a finding at or above --fail-on.
    monkeypatch.setattr(audit, "halted", lambda engagement: True)
    assert cli.main([*base, "--dry-run"]) == 1
    shown = capsys.readouterr().out
    assert shown.count("  gate, before the name lookup: refuse\n") == 3
    assert shown.endswith("dry run: 3 calls, 0 allowed, 3 refused; nothing ran and nothing was written\n")
    assert sorted(home.rglob("*")) == before and docker.calls == []


@needs_opa
def test_ci_dry_run_names_a_malformed_job(verified, home, docker, tmp_path, capsys):
    # A bad job refuses the dry run as it refuses the run, and each line names the job in Knight's own words: nothing
    # from the calls file is echoed.
    marker = "planted-" + secrets.token_hex(8)
    bad = [
        {**ZAP, marker: True},
        {**ZAP, "focus": marker},
        {**ZAP, "target": f"{marker}.lab.test"},
        {**ZAP, "tool": marker},
        {**ZAP, "profile": [marker]},
        {**ZAP, "profile": marker},
        {**ZAP, "profile": "active"},
        {**ZAP, "inputs": {**ZAP["inputs"], "port": marker}},
    ]
    out = tmp_path / "knight.sarif"
    jobs = write_jobs(tmp_path, ZAP, *bad)
    before = sorted(home.rglob("*"))
    assert ci(verified, jobs, out, "--dry-run") == 1
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err == "refuse: " + "; ".join([
        f"job 2 carries a key a job does not name; a job names only {', '.join(sorted(ci_mode.JOB_KEYS))}",
        "job 3 names a focus that is not a list of repository path patterns, none empty",
        "job 4 names a target the signed scope does not list, as written there",
        "job 5 names a tool the catalog does not list",
        "job 6 names a profile that is not a catalog profile name",
        "job 7 names a profile its tool does not have in the catalog, or none where the tool has catalog profiles",
        "job 8 has class exploit; knight ci runs recon and scan calls, and verify calls only through knight verify",
        "job 9 names a lane, profile or inputs the run loop refuses",
    ]) + "\n"
    assert marker not in shown.err
    assert not out.exists() and sorted(home.rglob("*")) == before
    assert audit.entries(ENGAGEMENT) == [] and docker.calls == []


def test_a_job_whose_profile_reads_sealed_evidence_is_refused_in_ci_s_own_words(verified):
    # An API map job's class is recon and its inputs are sound, so no other check stops it. Without this one the run loop
    # would refuse it for want of a reader, as Knight's own fault (infra_fatal).
    mapped = {"lane": "web", "tool": "api-map", "profile": "static", "target": TARGET, "inputs": {"scheme": "http", "port": 3000}}
    wrong = ci_mode._refusals([mapped], verified[0])
    assert [line for line, _ in wrong] == ["job 1 names a lane, profile or inputs the run loop refuses"], wrong
    assert "which knight ci opens no reader for; run it with knight run" in wrong[0][1], wrong
    assert ci_mode._refusals([ZAP], verified[0]) == []


@needs_opa
def test_ci_dry_run_writes_no_chain_entry_record_guard_or_container(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Decision D2: a CI dry run asks the gate about every call the diff leaves in and starts and writes nothing, the
    # SARIF file included. The operator's private key goes first, as ci() takes it, so the folder is read once it is gone.
    verified[1].unlink()
    jobs = write_jobs(tmp_path, ZAP, NAABU)
    out = tmp_path / "out" / "knight.sarif"
    real_verify, read_only = scope.verify, []
    monkeypatch.setattr(scope, "verify", lambda *a, **k: read_only.append(k.get("read_only")) or real_verify(*a, **k))
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert ci(verified, jobs, out, "--dry-run") == 0
    shown = capsys.readouterr().out
    assert shown.count("  gate, before the name lookup: allow\n") == 2
    assert shown.endswith("dry run: 2 calls, 2 allowed, 0 refused; nothing ran and nothing was written\n")
    assert not out.parent.exists()
    assert_wrote_nothing(tmp_path, before, docker, fake, ENGAGEMENT, ["c1"])
    # The scope was verified once, read only, so no passkey state could be written.
    assert read_only == [True]


@needs_opa
def test_ci_dry_run_refuses_where_its_scope_verify_would_write(verified, home, docker, tmp_path, monkeypatch, capsys):
    # With passkey settings other than the defaults a verify that writes appends to the chain, so the
    # CI dry run's read only verify refuses instead, with scope.Unrecorded's text as its CiError.
    tightened_passkey_settings()
    jobs = write_jobs(tmp_path, ZAP)
    out = tmp_path / "out" / "knight.sarif"
    verified[1].unlink()
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert ci(verified, jobs, out, "--dry-run") == 1
    shown = capsys.readouterr()
    assert shown.out == ""
    assert shown.err.startswith("refuse: ") and "has not recorded the passkey settings in force, and a read only verify writes nothing" in shown.err
    assert f"run knight scope verify {verified[3]} --pub {verified[2]} once to record it" in shown.err
    assert_wrote_nothing(tmp_path, before, docker, fake, ENGAGEMENT, ["c1"])
    assert_verify_would_write(verified[3], verified[2], ENGAGEMENT)


def test_ci_dry_run_of_an_internal_mode_scope_exits_0_with_each_call_not_asked(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Failed before its fix: knight ci runs an internal mode scope, and its dry run asks the gate about
    # no call there, since checking an owner's proof writes it to the audit chain. Each call was counted as not checked
    # and the dry run exited 1 though the gate refused nothing, so a job that ran it before the real run always failed.
    from knight import authorize

    monkeypatch.setattr(authorize.Prover, "wanted", staticmethod(lambda scope: True))
    monkeypatch.setattr(authorize.Prover, "attach", lambda *a, **k: pytest.fail("a dry run checked an owner's proof"))
    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: pytest.fail("a dry run asked the gate"))
    jobs = write_jobs(tmp_path, ZAP, NAABU)
    assert ci(verified, jobs, tmp_path / "knight.sarif", "--dry-run") == 0
    shown = capsys.readouterr().out
    assert shown.count(cli.DRY_NOT_ASKED + "\n") == 2
    assert shown.endswith("dry run: 2 calls, 0 allowed, 0 refused, 2 not checked; nothing ran and nothing was written\n")
    assert audit.entries(ENGAGEMENT) == [] and docker.calls == []
    # A call the gate would refuse is still a refusal: a call that does not build exits 1.
    monkeypatch.setattr(run, "execute", lambda *a, **k: run.Result("refused", {}, reasons=["drill"]))
    assert ci(verified, jobs, tmp_path / "knight.sarif", "--dry-run") == 1
    assert capsys.readouterr().out.endswith("dry run: 2 calls, 0 allowed, 2 refused; nothing ran and nothing was written\n")


# Each refusal knight ci gives before the scope is read that writes nothing, and the words it gives it in.
START_REFUSALS = {
    "admin-mode": "admin mode on",
    "pull-request-target": "the GitHub Actions event is pull_request_target",
    "fork": "is a pull request from a fork",
    "no-anchor": "no root-owned anchor is installed",
}


@needs_opa
@pytest.mark.parametrize("case", sorted(START_REFUSALS))
def test_ci_dry_run_refuses_to_start_where_knight_ci_refuses(verified, home, docker, monkeypatch, tmp_path, capsys, case):
    # Failed before its fix: the dry run asked none of preflight's refusals, so under an admin mode
    # anchor, a pull_request_target event or a fork's pull request it printed allow and exited 0 where knight ci in
    # the same job exits 1 before it starts. It now gives the same refusal, in the same words, and writes nothing.
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    if case == "admin-mode":
        install_anchor(tmp_path, monkeypatch, verified[2], admin=True)
    elif case == "pull-request-target":
        github(monkeypatch, tmp_path, "pull_request_target", pull_request("example/app"))
    elif case == "fork":
        github(monkeypatch, tmp_path, "pull_request", pull_request("someone/app"))
    else:
        monkeypatch.setattr(anchor, "ENFORCE", True)
    verified[1].unlink()
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert run_ci(verified, jobs, out, "--dry-run") == 1
    dry = capsys.readouterr()
    assert dry.out == "" and dry.err.startswith("refuse: ") and START_REFUSALS[case] in dry.err
    assert_wrote_nothing(tmp_path, before, docker, fake, ENGAGEMENT, ["c1"])
    # knight ci refuses the same job with the same exit code and the same words.
    assert run_ci(verified, jobs, out) == 1
    assert capsys.readouterr().err == dry.err
    assert not out.exists() and calls() == []


@needs_opa
def test_ci_dry_run_names_a_readable_private_key_knight_ci_would_refuse(verified, home, docker, tmp_path, monkeypatch, capsys):
    # Failed before its fix: the dry run does not refuse a private key this user can read, so
    # it serves on the operator's own machine, and a pipeline that ran it as its preflight got exit 0 on a runner where
    # knight ci then refuses. It now names the key in one notice line, in knight ci's words, and exits as without it.
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    assert run_ci(verified, jobs, out) == 1
    refusal = capsys.readouterr().err
    assert refusal.startswith(f"refuse: a private key this user can read: {verified[1]}; ")
    fake, before = watch_for_writes(monkeypatch, tmp_path)
    assert run_ci(verified, jobs, out, "--dry-run") == 0
    shown = capsys.readouterr()
    assert shown.err == ""
    assert shown.out.splitlines()[1] == "knight ci would refuse here: " + refusal.removeprefix("refuse: ").removesuffix("\n")
    assert shown.out.count("knight ci would refuse here") == 1
    assert "  gate, before the name lookup: allow\n" in shown.out
    assert shown.out.endswith("dry run: 1 calls, 1 allowed, 0 refused; nothing ran and nothing was written\n")
    assert_wrote_nothing(tmp_path, before, docker, fake, ENGAGEMENT, ["c1"])
    # With the key gone from the runner there is no notice.
    verified[1].unlink()
    assert run_ci(verified, jobs, out, "--dry-run") == 0
    assert "would refuse" not in capsys.readouterr().out


def test_ci_dry_run_names_a_gate_that_could_not_answer_and_exits_1(verified, home, docker, tmp_path, monkeypatch, capsys):
    # The CI dry run shows a gate that could not answer as such, never as its refusal, and exits 1.
    from knight import failure, gate

    monkeypatch.setattr(cli.gate, "ask", lambda *a, **k: gate.Decision(allow=False, reasons=["drill: no answer"], failure_class=failure.INFRA_TRANSIENT))
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--dry-run") == 1
    shown = capsys.readouterr().out
    assert "\ncall 1: web/zap/baseline on juice-shop.lab.test\n" in shown
    assert "  gate, before the name lookup: the gate could not answer\n    - drill: no answer\n" in shown
    assert "refuse\n" not in shown
    assert shown.endswith("dry run: 1 calls, 0 allowed, 1 refused; nothing ran and nothing was written\n")
    assert not out.exists() and audit.entries(ENGAGEMENT) == [] and docker.calls == []


# --- An engagement that holds a verified ZAP active finding -----------------------
# SARIF names rules for ZAP's baseline alone, so the document leaves the active finding out with a coverage
# note, and knight ci's document and its highest risk still read. This test failed against the first round's fix, which
# gave the active scan rule ids of its own.


def test_ci_reads_an_engagement_that_holds_a_verified_active_finding(verified, home):
    sarif = importlib.import_module("knight.sarif")
    f, _rep, _v = active_verified()
    seq = audit.entries(ENGAGEMENT)[-1]["seq"]
    model = report.build(ENGAGEMENT, verified[0], seq, report.load_notes(NOTES), public_key=verified[2])
    doc = sarif.document(model, verified[0])
    assert [r["ruleId"] for r in doc["runs"][0]["results"] if r["ruleId"].startswith("knight/web/")] == []
    assert [r["properties"] for r in doc["runs"][0]["results"] if r["ruleId"] == "knight/coverage/other_source"] == [{"findings_left_out": 1}]
    # The SARIF note stays a note, and the exit code reads the active finding at its risk all
    # the same. Before the fix highest read the document's fail results alone, and gave None here.
    assert f["severity"]["risk"] == "high" and ci_mode.highest(model) == "high"


def _active_report(risk):
    """The active scan's SQL injection report with its one alert at ZAP's risk `risk`."""
    doc = copy.deepcopy(test_sarif.ACTIVE_REPORT)
    (alert,) = doc["site"][0]["alerts"]
    alert["riskcode"] = str(parse.ZAP_RISK.index(risk))
    return doc


@needs_opa
@pytest.mark.parametrize("risk", ["high", "medium", "low", "informational"])
def test_a_verified_active_scan_finding_sets_the_exit_code_at_its_risk(verified, home, docker, monkeypatch, tmp_path, capsys, risk):
    # A finding ZAP's active scan reported and a replay verified has no SARIF rule, so the file
    # leaves it out and counts it in one coverage note; the exit code still reads it at the risk ZAP gave it. The
    # baseline's replies are closed, so the active finding is the run's only verified finding. Before the fix each
    # tier exited 0 with "highest verified finding: none".
    scanning(docker, monkeypatch, one=True)
    answer(docker, monkeypatch, CLOSED)
    monkeypatch.setattr(test_sarif, "ACTIVE_REPORT", _active_report(risk))
    real_build = ci_mode.report.build
    added = []

    def build(*args, **kwargs):
        # The verified active finding lands in the job's own engagement after the replays, before the model is built
        # at the chain's head.
        if not added:
            added.append(active_verified())
        return real_build(*args, **kwargs)

    monkeypatch.setattr(ci_mode.report, "build", build)
    out = tmp_path / "knight.sarif"
    held = at_job_end(monkeypatch, lambda: findings.collect(ENGAGEMENT))
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", risk) == 2
    assert f"highest verified finding: {risk}; fail on {risk}; exit 2\n" in capsys.readouterr().out
    ((f, _rep, _v),) = added
    assert [(g["id"], g["severity"]["risk"]) for g in held["value"] if g["status"] == "verified"] == [(f["id"], risk)]
    assert f["found_by"]["profile"] == "active"
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [r for r in doc["runs"][0]["results"] if r["kind"] == "fail"] == []
    assert [r["properties"] for r in doc["runs"][0]["results"] if r["ruleId"] == "knight/coverage/other_source"] == [{"findings_left_out": 1}]
# SARIF now counts a verified finding of another lane in a fail result at error,
# and knight ci still exits 1 on one, since it reads a ZAP risk from web findings only. It decides that before it writes
# the file, so a failed run leaves no SARIF file that looks like a result. The test below failed before its fix: the
# document refused the other lane, so knight ci said only the type of that error.
@needs_opa
def test_knight_ci_exits_1_on_a_verified_finding_of_another_lane_and_leaves_no_sarif_file(verified, home, docker, monkeypatch, tmp_path, capsys):
    from knight import sarif

    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "out" / "knight.sarif"
    out.parent.mkdir(mode=0o700)
    document, collect, made = sarif.document, findings.collect, {}

    def relaned(*args, **kwargs):
        return [dict(f, lane="mcp") if f["status"] == "verified" else f for f in collect(*args, **kwargs)]

    def at_the_document(model, scope_):
        # The run and the replays read the findings as they are; from the document on, the verified ones are of lane mcp.
        monkeypatch.setattr(findings, "collect", relaned)
        made["doc"] = document(model, scope_)
        return made["doc"]

    monkeypatch.setattr(sarif, "document", at_the_document)
    capsys.readouterr()
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "critical") == 1
    assert capsys.readouterr().err == "refuse: knight ci reads a ZAP risk only from findings of lane 'web', and a verified finding is of lane 'mcp'\n"
    assert not out.exists() and list(out.parent.iterdir()) == []
    # The document it did not write held the lane as one fail result at error.
    (counted,) = [r for r in made["doc"]["runs"][0]["results"] if r["ruleId"] == "knight/other_lane_findings"]
    assert (counted["kind"], counted["level"], counted["properties"]["lane"], counted["properties"]["verified"]) == ("fail", "error", "mcp", 10)


def test_a_call_that_stopped_halfway_makes_the_job_not_whole_and_its_line_says_partial():
    # It counted as done before, so a job of one half browse ended at exit 0 as a clean scan.
    from knight import ci as job

    call = {"lane": "web", "tool": "playwright", "target": "app.example.test"}
    half, whole = run.Result("done", dict(call), partial={"step": 3, "of": 5}), run.Result("done", dict(call))
    assert job.unfinished([half, whole], []) == ["1 call was partial: it stopped halfway or did not say how far it got, so the scan is not whole"]
    assert job.unfinished([whole], [half]) == ["1 call was partial as a replay: it stopped halfway or did not say how far it got, so the scan is not whole"]
    assert job.unfinished([whole], []) == []
    assert " partial  web/playwright app.example.test " in job.result_line(1, half, ("app.example.test",))
    assert " done     web/playwright app.example.test " in job.result_line(1, whole, ("app.example.test",))


@needs_opa
@pytest.mark.parametrize("said, why", [
    (WHOLE_SCAN, None), ({**WHOLE_SCAN, "spider_cut": True}, "ZAP's spider ran out of time"),
    ({"passive_whole": False, "passive_left": 7, "spider_cut": False}, "ZAP's passive scanner left fetched pages unexamined"),
    (None, "ZAP did not say whether it examined every page it fetched"),
], ids=["whole", "spider", "passive", "says-nothing"])
def test_a_zap_scan_that_was_cut_short_exits_1_and_says_why(verified, home, docker, monkeypatch, tmp_path, capsys, said, why):
    """The call ends done with every alert it read, and the report names it not scanned whole; the job's exit code said clean. The
    replays still run, since what was found is worth its verdict."""
    scanning(docker, monkeypatch, one=True)
    docker.stdout = json.dumps({**{k: v for k, v in json.loads(docker.stdout).items() if k != "knightScan"}, **({} if said is None else {"knightScan": said})}).encode()
    answer(docker, monkeypatch, OPEN)
    code = ci(verified, write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif", "--fail-on", "critical")
    told = [line for line in capsys.readouterr().err.splitlines() if line.startswith("problem: ")]
    assert (code, told) == ((0, []) if why is None else (1, [f"problem: 1 call was cut short: {why}, so the scan is not whole"]))
    assert [c["data"]["status"] for c in calls()][0] == "done" and len(calls()) > 1


def test_what_a_runs_records_say_of_a_cut_crawl_or_scan_is_a_problem_of_the_job(home):
    import sealed

    def finished(run_id, **held):
        sealed.key(ENGAGEMENT)
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "crawler", "target": TARGET, "inputs": {}}
        result = run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"out"), pages=[])
        run.write_record(result, {"parser": "scrapling_crawl_v1", **held})

    finished("whole")
    finished("whole", crawl_stopped=[{"reason": "page_budget"}])
    assert ci_mode.cut_short(ENGAGEMENT, "whole") == []
    for reason in ("deadline", "deadline", "timeouts", "output_cap"):
        finished("cut", crawl_stopped=[{"reason": reason}])
    finished("cut", zap_scan={"passive_whole": False, "spider_cut": False, "attack_cut": True, "alerts_left": 3})
    assert ci_mode.cut_short(ENGAGEMENT, "cut") == [
        f"1 call was cut short: ZAP raised more alerts than the {parse.MAX_ALERTS} Knight reads of one report, so the scan is not whole",
        "1 call was cut short: ZAP's attack scan ran out of time, so the scan is not whole",
        "2 calls were cut short: the crawl ran out of time, so the scan is not whole",
        "1 call was cut short: the crawl's output reached its limit, so the scan is not whole",
        "1 call was cut short: too many pages in a row gave the crawl no answer, so the scan is not whole"]
    assert {*ci_mode.CRAWL_CUT, "page_budget"} == set(parse.CRAWL_STOPPED)


def _record_of(run_id, tool, **body):
    import sealed

    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": tool, "target": TARGET, "inputs": {}}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"out")), body)


def test_another_tool_that_left_something_out_by_its_own_word_is_a_problem_of_the_job_and_one_lost_request_is_not(home):
    cut = {
        "the disguised crawl stopped early or had requests refused": {"stealth": {"stopped": True, "reason": "request_cap", "requests": {"asked": 5, "unanswered": 1}}},
        "the smuggling or cache scanner did not run its checks to the end": {asked.SCAN_NOTE: {"stopped": "te.cl"}},
        "the API map was handed only the first scripts, or left part of one unread": {"api_map": {"cut": True}},
        "the port sweep ran out of time": {"requests": {"asked": 9, "unanswered": 3, "stopped": True}},
        "nuclei did not run every check it picked": {"nuclei_requests": {"asked": 9, "unanswered": 0, "stopped": "time", "reached": 4, "picked": 9}},
        "the path guess left words untested": {"path_guess": {"cut": 7, "why": "changed"}},
        "nothing it asked got an answer": {"requests": {"asked": 9, "unanswered": 9}},
    }
    for n, (why, body) in enumerate(cut.items()):
        _record_of(f"cut{n}", "made-up", **body)
        assert ci_mode.cut_short(ENGAGEMENT, f"cut{n}") == [f"1 call was cut short: {why}, so the scan is not whole"], why
    _record_of("open", "made-up", requests={"asked": 9, "unanswered": 1}, path_guess={"cut": 0})
    assert ci_mode.cut_short(ENGAGEMENT, "open") == []
    assert {why for _cut, why in ci_mode.OTHERS_CUT} - set(cut) == {"the token check met answers that say nothing of a token"}
