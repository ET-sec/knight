import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

import dockerargv
from knight import audit, cli, container, guard, run, scope

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    from knight import guard

    monkeypatch.setattr(guard, "drop_all", lambda engagement: [])
    return tmp_path / "home"


@pytest.fixture
def chain(home):
    for i in range(4):
        audit.append("lab-001", "call", {"n": i})
    return audit.chain_path("lab-001")


def test_a_fresh_chain_verifies(chain):
    assert audit.verify(chain) == 4
    entries = audit.read("lab-001")
    assert entries[0]["prev"] == audit.GENESIS
    assert all(entries[i]["prev"] == entries[i - 1]["hash"] for i in range(1, 4))
    assert chain.stat().st_mode & 0o077 == 0


def _lines(path):
    return path.read_text().splitlines()


def test_an_edited_entry_breaks_the_chain(chain):
    lines = _lines(chain)
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    chain.write_text("\n".join(lines) + "\n")
    with pytest.raises(audit.AuditError, match="entry 1 was changed"):
        audit.verify(chain)


def test_a_deleted_entry_breaks_the_chain(chain):
    lines = _lines(chain)
    del lines[1]
    chain.write_text("\n".join(lines) + "\n")
    with pytest.raises(audit.AuditError, match="seq"):
        audit.verify(chain)


def test_reordered_entries_break_the_chain(chain):
    lines = _lines(chain)
    lines[1], lines[2] = lines[2], lines[1]
    chain.write_text("\n".join(lines) + "\n")
    with pytest.raises(audit.AuditError):
        audit.verify(chain)


def test_a_rehashed_forgery_still_breaks_the_link(chain):
    # Recomputing the edited entry's own hash does not help: the next entry points at the old one.
    lines = _lines(chain)
    entry = json.loads(lines[1])
    entry["data"]["n"] = 9
    entry["hash"] = audit._digest(entry)
    lines[1] = json.dumps(entry, sort_keys=True)
    chain.write_text("\n".join(lines) + "\n")
    with pytest.raises(audit.AuditError, match="does not follow"):
        audit.verify(chain)


@pytest.mark.parametrize("bad", ["", "not json"])
def test_junk_lines_break_the_chain(chain, bad):
    chain.write_text(chain.read_text() + bad + "\n" + "x\n")
    with pytest.raises(audit.AuditError):
        audit.verify(chain)


def test_concurrent_writers_never_fork_the_chain(home):
    threads = [threading.Thread(target=lambda: [audit.append("lab-001", "call", {}) for _ in range(20)]) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert audit.verify(audit.chain_path("lab-001")) == 100


@pytest.mark.parametrize("name", ["../x", "a/b", "", ".."])
def test_engagement_ids_cannot_escape_the_directory(home, name):
    with pytest.raises(audit.AuditError):
        audit.chain_path(name)


# --- halt ----------------------------------------------------------------------


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def test_halt_overrides_the_signed_scope(home, monkeypatch):
    monkeypatch.setattr(audit, "stop_containers", lambda e: [])
    s = {"engagement": "lab-001", "halted": False}
    assert audit.apply_halt(s)["halted"] is False
    audit.halt("lab-001", "drill", "tester")
    assert audit.apply_halt(s)["halted"] is True
    assert s["halted"] is False  # the signed copy is untouched
    assert audit.halt_path("lab-001").stat().st_mode & 0o077 == 0
    assert audit.read("lab-001")[-1]["kind"] == "halt"


def test_halt_kills_labelled_containers(home, real_stop_containers, monkeypatch):
    calls = []

    def fake(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "abc\ndef\n" if "ps" in cmd else "", "")

    monkeypatch.setattr(container.shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", fake)
    doc = audit.halt("lab-001", "drill", "tester")
    assert doc["containers_killed"][:2] == ["abc", "def"]
    assert "label=knight.engagement=lab-001" in calls[0]
    assert dockerargv.args(calls[1]) == ["kill", "abc", "def"]
    assert len([c for c in calls if "ps" in c]) == 2  # the second sweep


def test_halt_without_docker_still_blocks_new_calls(home, real_stop_containers, monkeypatch):
    monkeypatch.setattr(container.shutil, "which", lambda n: None)
    assert audit.halt("lab-001", "drill", "tester")["containers_killed"] == []
    assert audit.halted("lab-001")


@pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") == "1" or os.environ.get("KNIGHT_RE_TESTS") == "1", reason="a live session reaches its daemon on purpose")
def test_a_unit_test_halt_that_stubs_nothing_fails_before_any_docker_command(tmp_path, monkeypatch):
    # Failed before its fix (tests/conftest.py): two halts in test_plan.py stubbed nothing, so every run of the suite
    # listed and killed lab-001's containers on whatever daemon the developer's shell or CI named.
    seen = []
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    monkeypatch.setattr(container.shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", lambda cmd, **k: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    with pytest.raises(pytest.fail.Exception, match=r"through guard\.drop_all\('lab-001',\)"):
        audit.halt("lab-001", "drill", "tester")
    monkeypatch.setattr(guard, "drop_all", lambda engagement: [])
    with pytest.raises(pytest.fail.Exception, match=r"through audit\.stop_containers\('lab-001',\)"):
        audit.halt("lab-001", "drill", "tester")
    assert seen == [] and audit.halted("lab-001")


def test_resume_needs_the_operators_key(home, keys, tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "stop_containers", lambda e: [])
    audit.halt("lab-001", "drill", "tester")
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(audit.AuditError, match="does not match"):
        audit.resume("lab-001", "operator-1", other_private, keys[1])
    assert audit.halted("lab-001")
    audit.resume("lab-001", "operator-1", keys[0], keys[1])
    assert not audit.halted("lab-001")
    assert audit.read("lab-001")[-1]["kind"] == "resume"
    with pytest.raises(audit.AuditError, match="not halted"):
        audit.resume("lab-001", "operator-1", keys[0], keys[1])


# --- command line ---------------------------------------------------------------


def test_cli_halt_resume_and_audit(home, keys, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit, "stop_containers", lambda e: [])
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert "1 entries" in capsys.readouterr().out
    assert cli.main(["resume", "lab-002", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1])]) == 2
    assert cli.main(["resume", "lab-001", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1])]) == 0
    assert cli.main(["audit", "show", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "halt" in out and "resume" in out


def test_cli_verify_missing_chain(home, capsys):
    assert cli.main(["audit", "verify", "nothing"]) == 2
    assert "no audit chain" in capsys.readouterr().err


# --- the real thing -------------------------------------------------------------


@live
def test_real_halt_stops_a_running_scan_within_five_seconds(home, keys, tmp_path):
    import livelab

    from knight import lab

    lab.up()
    eng = livelab.engagement("halt")
    _, public, verified = livelab.signed(tmp_path, eng, limits={"requests_per_second_per_target": 1})
    call = {"engagement": eng, "run_id": "slow", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top1000"}}
    out = {}
    worker = threading.Thread(target=lambda: out.update(result=run.execute(call, verified, public)))
    worker.start()
    for _ in range(100):
        if subprocess.run(["docker", "ps", "-q", "--filter", f"label=knight.engagement={eng}"], capture_output=True, text=True).stdout.strip():
            break
        time.sleep(0.2)
    time.sleep(2)  # let the scan itself start
    started = time.monotonic()
    audit.halt(eng, "drill", "test")
    while subprocess.run(["docker", "ps", "-q", "--filter", f"label=knight.engagement={eng}"], capture_output=True, text=True).stdout.strip():
        time.sleep(0.1)
    assert time.monotonic() - started < 5
    worker.join(30)
    assert out["result"].status == "halted"
    assert audit.verify(audit.chain_path(eng)) >= 2


@pytest.mark.parametrize(("line", "expected"), [("[]", "is not an entry"), ("5", "is not an entry"), ('{"seq": false}', "has seq False"), ('{"seq": 0.0}', "has seq 0.0")])
def test_a_chain_line_that_is_not_an_entry_is_refused(line, expected):
    with pytest.raises(audit.AuditError, match=expected):
        audit.verified_entries(line + "\n")


def test_read_text_takes_a_shared_lock(tmp_path, monkeypatch):
    import fcntl

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    audit.append("lab-001", "note", {})
    ops = []
    real = fcntl.flock
    monkeypatch.setattr(audit.fcntl, "flock", lambda fh, op: ops.append(op) or real(fh, op))
    assert audit.read_text("lab-001")
    assert fcntl.LOCK_SH in ops
    assert audit.read_text("other") is None
