"""`knight ci`: the jobs of a calls file run under the offline-signed scope through the run loop, the candidates go to
`knight verify`, the report model becomes a SARIF file, and the exit code reads the highest verified finding against
`--fail-on`. `knight report sarif` writes the same document from a rendered engagement.

The scan runs on the fake Docker of tests/test_run.py with the Juice Shop baseline report, and each replay on the fake
replay image of tests/test_verifier.py. Nothing reaches Docker, the network or a model."""

import copy
import importlib
import json
import os
import stat

import pytest
from opabin import needs_opa

from knight import audit, binding, cli, findings, report, run, scope, tools
from test_report import NOTES
from test_run import ZAP_JUICE_SHOP, docker, home, verified  # noqa: F401 - fixtures
from test_sarif import metadata_only, validator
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


def ci(verified, jobs, out, *extra):
    return cli.main(["ci", "--scope", str(verified[3]), "--pub", str(verified[2]), "--calls", str(jobs), "--run-id", "c1", "--sarif", str(out), *extra])


def scanning(docker, monkeypatch):
    """The fake Docker answers the ZAP run with the Juice Shop baseline report; images resolve to test names."""
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    docker.stdout = ZAP_JUICE_SHOP.read_bytes()


def calls():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]


@needs_opa
def test_knight_ci_exits_2_when_a_finding_reaches_fail_on(verified, home, docker, monkeypatch, tmp_path):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "out" / "knight.sarif"
    out.parent.mkdir(mode=0o700)
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "medium") == 2
    # The ten medium findings the replay reproduced are verified, and the SARIF file holds them as fail results.
    verified_now = [f for f in findings.collect(ENGAGEMENT) if f["status"] == "verified"]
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
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", fail_on) == 0
    assert out.exists()
    statuses = {f["status"] for f in findings.collect(ENGAGEMENT)}
    assert "candidate" in statuses
    if headers is CLOSED:
        assert "verified" not in statuses


@needs_opa
def test_knight_ci_writes_a_sarif_file_that_validates(verified, home, docker, monkeypatch, tmp_path):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP, NAABU), out, "--notes", str(NOTES)) == 0
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    doc = json.loads(out.read_text(encoding="utf-8"))
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, errors[0].message
    found = findings.collect(ENGAGEMENT)
    metadata_only(doc, found, scope.verify(verified[3], verified[2])["targets"])
    # The file is the document `knight report sarif` makes of the same model, pinned at the chain's head: CI appends
    # nothing after it writes.
    head = doc["runs"][0]["properties"]["head"]
    assert head["seq"] == audit.entries(ENGAGEMENT)[-1]["seq"]
    sarif = importlib.import_module("knight.sarif")
    again = sarif.document(report.build(ENGAGEMENT, verified[0], head["seq"], report.load_notes(NOTES)), verified[0])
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
    scanning(docker, monkeypatch)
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
@pytest.mark.parametrize("target", ["offscope.lab.test", "JUICE-SHOP.LAB.TEST", "juice-shop.lab.test.", "172.18.0.2", None, ["juice-shop.lab.test"]],
                         ids=["off-scope", "case", "trailing-dot", "address", "missing", "list"])
def test_knight_ci_takes_targets_only_from_the_signed_scope(verified, home, docker, monkeypatch, tmp_path, target):
    scanning(docker, monkeypatch)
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
def test_a_tool_that_fails_is_coverage_and_exits_0(verified, home, docker, monkeypatch, tmp_path):
    # The tool's own failure is reported in the SARIF file as a coverage result, and is no error of the run.
    scanning(docker, monkeypatch)
    docker.returncode = 1
    out = tmp_path / "knight.sarif"
    assert ci(verified, write_jobs(tmp_path, ZAP), out, "--fail-on", "informational") == 0
    (made,) = calls()
    assert made["data"]["status"] == "failed" and made["data"]["failure_class"] == "tool"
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


def test_a_usage_error_exits_1(tmp_path, capsys):
    # knight ci keeps 2 for a finding at or above --fail-on, so a bad option is an error, 1.
    assert cli.main(["ci", "--scope", "s", "--pub", "p", "--calls", "c", "--sarif", str(tmp_path / "x"), "--fail-on", "severe"]) == 1
    assert "invalid choice" in capsys.readouterr().err
