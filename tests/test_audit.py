import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

import dockerargv
import dockercli
import fakebackend
from knight import audit, cli, container, daemons, guard, run, scope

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

    monkeypatch.setattr(guard, "drop_all", lambda engagement, **_: [])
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


def test_halt_overrides_the_signed_scope(home, idle_daemons):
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
        return subprocess.CompletedProcess(cmd, 0, "0123456789ab\n0123456789cd\n" if "ps" in cmd else "", "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", fake)
    doc = audit.halt("lab-001", "drill", "tester")
    assert doc["containers_killed"][:2] == ["0123456789ab", "0123456789cd"] and doc["incomplete"] == []
    assert "label=knight.engagement=lab-001" in calls[0]
    assert dockerargv.args(calls[1]) == ["kill", "--", "0123456789ab", "0123456789cd"]
    assert len([c for c in calls if "ps" in c]) == 2  # the second sweep


def test_halt_without_docker_still_blocks_new_calls(home, real_stop_containers, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda n: None)
    doc = audit.halt("lab-001", "drill", "tester")
    assert doc["containers_killed"] == [] and audit.halted("lab-001")
    # Nothing was reached, so the halt says it cannot vouch that anything stopped.
    assert doc["incomplete"] and audit.read("lab-001")[-1]["kind"] == "halt_incomplete"


@pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") == "1" or os.environ.get("KNIGHT_RE_TESTS") == "1", reason="a live session reaches its daemon on purpose")
def test_a_unit_test_halt_that_stubs_nothing_fails_before_any_docker_command(tmp_path, monkeypatch):
    # Failed before its fix (tests/conftest.py): two halts in test_plan.py stubbed nothing, so every run of the suite
    # listed and killed lab-001's containers on whatever daemon the developer's shell or CI named. A halt sweeps
    # through audit.sweep, a lane stop through audit.stop_containers, and a guard drop through guard.drop_all.
    seen = []
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", lambda cmd, **k: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    with pytest.raises(pytest.fail.Exception, match=r"through audit\.sweep\('lab-001',\)"):
        audit.halt("lab-001", "drill", "tester")
    with pytest.raises(pytest.fail.Exception, match=r"through audit\.stop_containers\('lab-001', 'scout'\)"):
        audit.stop_containers("lab-001", "scout")
    with pytest.raises(pytest.fail.Exception, match=r"through guard\.drop_all\('lab-001',\)"):
        guard.drop_all("lab-001", daemon=daemons.lanes())
    assert seen == [] and audit.halted("lab-001")


def test_resume_needs_the_operators_key(home, keys, tmp_path, idle_daemons):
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


def test_cli_halt_resume_and_audit(home, keys, tmp_path, idle_daemons, capsys):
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


# --- Halt sweeps every recorded and known daemon -------------------------------
# Each test below failed before its fix.

DESKTOP = "unix:///knight-test/desktop.sock"
RE = "unix:///knight-test/vms/knight-re/sock/docker.sock"


def down(host):
    return f"Cannot connect to the Docker daemon at {host}. Is the docker daemon running?"


def started(name, host, daemon_id, run_id="r1"):
    """A call start as the run loop writes one, through plain append, so the setup runs on code from before the fix too."""
    return audit.append("lab-001", "call_started", {"run_id": run_id, "lane": "re", "tool": "ghidra", "plan": None, "daemon": {"name": name, "host": host, "id": daemon_id}})


def kinds():
    return [e["kind"] for e in audit.read("lab-001")]


def two_daemons(monkeypatch, desktop_down=False, re_down=False, re_id="re-1", re_configured=True):
    """Docker Desktop as the lanes daemon and knight-re as Knight finds it, each a fake daemon a halt can sweep."""
    desktop = fakebackend.FakeBackend(daemon=daemons.Daemon("desktop-linux", DESKTOP), daemon_id="desktop-1", down=down(DESKTOP) if desktop_down else None)
    re = fakebackend.FakeBackend(daemon=daemons.Daemon("knight-re", RE), daemon_id=re_id, down=down(RE) if re_down else None)
    fakebackend.install(monkeypatch, desktop, re)
    monkeypatch.setattr(daemons, "lanes", lambda path=None: desktop.daemon)
    monkeypatch.setattr(daemons, "knight_re", lambda: re.daemon if re_configured else None)
    return desktop, re


def test_halt_with_docker_absent_exits_non_zero_and_records_why(home, real_stop_containers, real_drop_all, real_lanes, real_identity, monkeypatch, capsys):
    # With no docker command line a halt killed nothing, said it killed 0 containers, exited 0 and wrote one entry,
    # so the operator read a finished stop where no daemon had been reached at all.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert audit.halted("lab-001")
    assert kinds() == ["halt", "halt_incomplete"]
    gap = audit.read("lab-001")[1]["data"]
    assert gap["halt_entry"] == 0 and gap["none_reached"] is True and gap["chain_verified"] is True and gap["daemons"] == []
    assert "`docker` is not on PATH" in gap["reason"]
    err = capsys.readouterr().err
    assert "INCOMPLETE: " in err and "`docker` is not on PATH" in err and "knight halt again" in err


def test_halt_from_a_shell_whose_context_is_docker_desktop_still_kills_on_knight_re(home, tmp_path, monkeypatch, real_stop_containers, real_drop_all, real_lanes, real_knight_re, real_identity):
    # The exit criterion, at the docker command line. Docker Desktop's VM and knight-re never run
    # together (docs/runtime.md), so while knight-re runs a call the shell's context names a daemon that is down.
    # Every halt command went there with no daemon flag, failed in silence, and the container on knight-re ran on.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-re" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    re_host = f"unix://{sock}"
    desktop, re = dockercli.Engine(DESKTOP, "desktop-1", up=False), dockercli.Engine(re_host, "re-1")
    docker = dockercli.DockerCLI(desktop, re, contexts={"desktop-linux": DESKTOP}).install(monkeypatch)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setenv("DOCKER_CONTEXT", "desktop-linux")
    cid = re.start(engagement="lab-001", lane="re", run="r1")
    started("knight-re", re_host, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert re.running == {} and re.killed == [cid]
    halt = audit.read("lab-001")[-1]
    assert halt["kind"] == "halt" and halt["data"]["containers_killed"] == [cid]
    rows = {r["host"]: r for r in halt["data"]["daemons"]}
    assert rows[DESKTOP]["reached"] is False and rows[re_host]["reached"] is True and rows[re_host]["id"] == "re-1"
    # Only the lookup of the shell's context goes without a daemon flag; it reads files and reaches no daemon.
    for cmd in docker.argvs:
        assert dockerargv.args(cmd)[:2] == ["context", "inspect"] or cmd[1] == "--host", cmd


def test_halt_sweeps_a_daemon_only_the_chain_names(home, real_stop_containers, monkeypatch):
    # Halt reached only the daemon the shell or the settings named, so a call whose containers ran on another one
    # (knight-re, while no socket for it was found) ran on through the halt.
    desktop, re = two_daemons(monkeypatch, re_configured=False)
    box = re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert box.state == "killed"
    halt = audit.read("lab-001")[-1]
    assert halt["kind"] == "halt" and [(r["host"], r["reached"]) for r in halt["data"].get("daemons", [])] == [(DESKTOP, True), (RE, True)]


def test_an_unreachable_daemon_with_recorded_work_makes_the_halt_incomplete(home, real_stop_containers, monkeypatch, capsys):
    # A daemon that did not answer read as one with nothing running, so a halt that never reached a call's
    # containers said it was done and exited 0.
    two_daemons(monkeypatch, re_down=True)
    start = started("knight-re", RE, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    entries = audit.read("lab-001")
    assert [e["kind"] for e in entries[-2:]] == ["halt", "halt_incomplete"]
    gap = entries[-1]["data"]
    assert gap["halt_entry"] == entries[-2]["seq"] and gap["none_reached"] is False and gap["chain_verified"] is True
    why = f"the Docker daemon knight-re at {RE} did not answer: {down(RE)}"
    assert gap["daemons"] == [{"name": "knight-re", "host": RE, "recorded_id": "re-1", "reported_id": None, "why": why, "entries": [start["seq"]]}]
    assert why in gap["reason"]
    assert f"INCOMPLETE: {why}" in capsys.readouterr().err
    # The work stays open, so the next halt sweeps that daemon again.
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [start["seq"]]


def test_an_unreachable_daemon_holding_no_recorded_work_leaves_the_halt_complete(home, real_stop_containers, monkeypatch):
    # Docker Desktop and knight-re never run together, so one of them is down at every halt on a Mac: listed as not
    # reached, it makes a halt incomplete only when the chain holds work on it (decision D5 of the slice plan).
    desktop, re = two_daemons(monkeypatch, desktop_down=True)
    box = re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    halt = audit.read("lab-001")[-1]
    rows = {r["host"]: r for r in halt["data"].get("daemons", [])}
    assert halt["kind"] == "halt" and box.state == "killed"
    assert rows.get(DESKTOP, {}).get("reached") is False and rows[DESKTOP]["error"] == f"the Docker daemon desktop-linux at {DESKTOP} did not answer: {down(DESKTOP)}"
    assert rows[RE] == {"name": "knight-re", "host": RE, "reached": True, "id": "re-1", "guards_dropped": [], "killed": [box.id], "error": None}


def test_a_daemon_whose_id_changed_makes_the_halt_incomplete(home, real_stop_containers, monkeypatch):
    # knight-re is recreated per engagement behind the same socket (decision 0020). A halt that found a new daemon
    # there could not have reached the old one's containers, yet it counted the socket as the work's daemon.
    desktop, re = two_daemons(monkeypatch, re_id="re-2")
    box = re.place("lab-001", "re")
    start = started("knight-re", RE, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    # Whatever runs there now with the engagement's label still dies.
    assert box.state == "killed"
    (row,) = audit.read("lab-001")[-1]["data"]["daemons"]
    assert (row["recorded_id"], row["reported_id"], row["entries"]) == ("re-1", "re-2", [start["seq"]])
    assert "re-2" in row["why"] and "re-1" in row["why"]
    # The old daemon is gone, so no later halt can reach it: the work closes after this one report (decision D6).
    assert audit.open_starts(audit.read("lab-001")) == []


def test_a_recorded_id_answering_at_another_endpoint_counts_as_reached(home, real_stop_containers, monkeypatch):
    # Work is matched to a daemon by the id it reported, never by the socket alone: a daemon whose socket moved
    # still holds the work, and the halt that reached it there reached the work.
    desktop, re = two_daemons(monkeypatch)
    moved = "unix:///knight-test/old/docker.sock"
    started("knight-re", moved, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert kinds()[-1] == "halt"
    rows = {r["host"]: r for r in audit.read("lab-001")[-1]["data"].get("daemons", [])}
    assert rows.get(moved, {}).get("reached") is False and rows[RE]["reached"] is True and rows[RE]["id"] == "re-1"


def test_halt_reads_the_chain_only_after_the_halt_file_exists(home, real_stop_containers, monkeypatch):
    # The halt file stops new calls; a start written before it is in the chain the halt reads, and one written
    # after it cannot exist, so no call slips between the read and the stop.
    two_daemons(monkeypatch)
    seen = []
    real = audit.read_text
    monkeypatch.setattr(audit, "read_text", lambda engagement: seen.append(audit.halt_path(engagement).exists()) or real(engagement))
    audit.halt("lab-001", "drill", "tester")
    assert seen and all(seen)


def test_a_broken_chain_still_halts_on_the_configured_daemons(home, real_stop_containers, monkeypatch):
    # A chain that does not verify cannot say which daemons hold the engagement's work. The halt still kills on
    # every daemon it knows of and on every daemon the unverified lines name, then says it is incomplete.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    audit.append("lab-001", "note", {"n": 1})
    path = audit.chain_path("lab-001")
    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace('"n": 1', '"n": 2')
    path.write_text("\n".join(lines) + "\n")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert here.state == there.state == "killed"
    gap = audit.read("lab-001")[-1]["data"]
    assert gap["chain_verified"] is False and "entry 1 was changed after it was written" in gap["reason"]


def test_a_hostile_daemons_ps_output_never_becomes_a_flag(home, real_stop_containers, real_drop_all, monkeypatch):
    # A daemon VM root controls answers docker ps with anything. Its words went straight into docker kill and
    # docker exec, so a reply of `--signal=0` made the halt's kill a signal that kills nothing.
    calls = []

    def fake(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "--signal=0\nabc123def456\n" if dockerargv.sub(cmd) == "ps" else "", "")

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", fake)
    audit.halt("lab-001", "drill", "tester")
    kills = [dockerargv.args(c) for c in calls if dockerargv.sub(c) == "kill"]
    assert kills and all(k == ["kill", "--", "abc123def456"] for k in kills)
    assert [dockerargv.args(c)[1] for c in calls if dockerargv.sub(c) == "exec"] == ["abc123def456"]
    assert not any("--signal=0" in c for c in calls)


def test_a_socket_the_chain_names_that_is_not_local_is_never_dialled(home, real_stop_containers, monkeypatch):
    # A recorded daemon is dialled only at an absolute unix:// socket, so a line in the chain cannot make a halt
    # reach a daemon on another machine; the work it names is reported as not reached instead of dropped.
    desktop, re = two_daemons(monkeypatch)
    asked = []
    route = container.backend
    monkeypatch.setattr(container, "backend", lambda daemon=None: asked.append(daemon and daemon.host) or route(daemon))
    start = started("far", "tcp://198.51.100.7:2375", "far-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert set(asked) == {DESKTOP, RE}
    (row,) = audit.read("lab-001")[-1]["data"]["daemons"]
    assert row["host"] == "tcp://198.51.100.7:2375" and row["entries"] == [start["seq"]] and "not swept" in row["why"]


def test_a_lane_stop_kills_that_lane_on_every_daemon_a_call_started_on(home, real_stop_containers, monkeypatch):
    # A lane stop at a decoy killed the lane's containers on the lanes daemon alone; a call of that lane running on
    # another daemon kept going. It sweeps the same daemons a halt does, its lane's containers only.
    desktop, re = two_daemons(monkeypatch, re_configured=False)
    here, there, other = desktop.place("lab-001", "scout"), re.place("lab-001", "scout"), re.place("lab-001", "web")
    started("knight-re", RE, "re-1")
    assert sorted(audit.stop_containers("lab-001", "scout")) == sorted([here.id, there.id])
    assert here.state == there.state == "killed" and other.state == "running"


def test_audit_verify_and_show_read_the_new_kinds(home, real_stop_containers, monkeypatch, capsys):
    # Verification checks only seq, prev and hash, so the two new kinds verify; `audit show` printed nothing for a
    # call start, and now names the daemon it started on beside an incomplete halt's reason.
    two_daemons(monkeypatch, re_down=True)
    started("knight-re", RE, "re-1")
    cli.main(["halt", "lab-001", "--reason", "drill"])
    capsys.readouterr()
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert cli.main(["audit", "show", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "re/ghidra run r1 on knight-re" in out
    assert f"knight-re at {RE} did not answer" in out


def test_open_work_closes_at_its_call_its_query_or_a_halt_that_reached_its_daemon():
    # What a halt must still reach: a start stays open until a call or an osint query names it, or a halt reached
    # the daemon id it was recorded on; a halt or a start from an older Knight says nothing of daemons and closes.
    re = {"name": "knight-re", "host": RE, "id": "re-1"}

    def e(seq, kind, **data):
        return {"seq": seq, "kind": kind, "data": data}

    entries = [
        e(0, "call_started", daemon=re), e(1, "call_started", daemon=re), e(2, "call_started", daemon=re), e(3, "call_started", daemon=re),
        e(4, "call", start_entry=0), e(5, "osint_query", start_entry=1),
        e(6, "halt", daemons=[{"name": "knight-re", "host": RE, "reached": False, "id": None}]),
    ]
    assert [w["seq"] for w in audit.open_starts(entries)] == [2, 3]
    reached = e(7, "halt", daemons=[{"name": "elsewhere", "host": DESKTOP, "reached": True, "id": "re-1"}])
    assert audit.open_starts([*entries, reached]) == []
    assert audit.open_starts([*entries, e(7, "halt")]) == []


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
