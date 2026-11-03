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
import secrets
import shutil
import stat

import pytest
from opabin import needs_opa

import anchorfix
from knight import anchor, audit, binding, ci as ci_mode, cli, findings, paths, report, run, scope, tools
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


@pytest.fixture(autouse=True)
def _outside_github_actions(monkeypatch):
    # Knight's own CI runs these tests inside a GitHub Actions job, whose event would otherwise reach knight ci.
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)


def ci(verified, jobs, out, *extra):
    verified[1].unlink(missing_ok=True)
    return run_ci(verified, jobs, out, *extra)


def run_ci(verified, jobs, out, *extra):
    """knight ci as `ci` runs it, with whatever private key files the test left in place."""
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
}
EVENT_NAMES = {"review-comment": "pull_request_review_comment", "workflow-run": "workflow_run"}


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
    refused(capsys, docker, out, "GitHub Actions event")


@needs_opa
@pytest.mark.parametrize("case", ["outside-github-actions", "push", "same-repository-pull-request", "pull-request-in-a-forked-repository"])
def test_the_event_checks_do_not_apply_outside_github_actions_and_pass_a_same_repository_event(verified, home, docker, monkeypatch, tmp_path, case):
    scanning(docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    jobs, out = write_jobs(tmp_path, ZAP), tmp_path / "knight.sarif"
    if case == "outside-github-actions":
        # No GITHUB_EVENT_NAME: not a GitHub Actions job, so no event is read, even a fork payload a path names.
        github(monkeypatch, tmp_path, "pull_request_target", pull_request("someone/app"))
        monkeypatch.delenv("GITHUB_EVENT_NAME")
    elif case == "push":
        github(monkeypatch, tmp_path, "push", {"ref": "refs/heads/main", "repository": {"full_name": "example/app", "fork": False}})
    elif case == "same-repository-pull-request":
        github(monkeypatch, tmp_path, "pull_request", pull_request("example/app"))
    else:
        # A branch of a repository that is itself a fork: head and base are the same repository, both marked a fork.
        github(monkeypatch, tmp_path, "pull_request", pull_request("someone/app", "someone/app", head_fork=True, base_fork=True))
    assert ci(verified, jobs, out, "--fail-on", "critical") == 0
    assert calls() and out.exists()
