import errno
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

import childenv
import conftest
import dockerargv
import dockercli
import fakebackend
from flushes import Flushes
from knight import audit, cli, container, daemons, decision, guard, run, scope
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from softauth import SoftAuthenticator

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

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


def test_a_line_nested_past_the_recursion_limit_breaks_the_chain_as_an_audit_error(chain):
    # verified_entries and read caught no RecursionError, so a line of 100000 nested arrays
    # escaped as RecursionError where every other break of the chain raises AuditError.
    with chain.open("a") as fh:
        fh.write("[" * 100_000 + "]" * 100_000 + "\n")
    with pytest.raises(audit.AuditError, match="line 5 is not JSON"):
        audit.verify(chain)
    with pytest.raises(audit.AuditError, match="line 5 is not JSON"):
        audit.entries("lab-001")
    with pytest.raises(audit.AuditError, match="a line of the chain is not JSON"):
        audit.read("lab-001")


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


# --- An append verifies the chain's tail, and only a halt writes on one that does not ----------
# Each test below failed before its fix. The two torn-line tests stay as pins: append still refuses a torn tail, and
# only the signed knight audit repair, a command outside append, cuts one.


def test_append_refuses_a_chain_whose_last_entry_was_edited(chain):
    # An append read the last line's hash and seq without checking them, so it chained a new entry onto an edit.
    lines = _lines(chain)
    lines[3] = lines[3].replace('"n": 3', '"n": 9')
    chain.write_text("\n".join(lines) + "\n")
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="entry 3 was changed after it was written"):
        audit.append("lab-001", "call", {"n": 4})
    assert chain.read_bytes() == before


def test_append_refuses_a_torn_last_line(chain):
    # A write cut short left half a line; the next append raised JSONDecodeError, which the command line does not catch.
    with chain.open("a") as fh:
        fh.write('{"seq": 4, "kind": "ca')
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="the chain's last line, line 5, is cut short: it has no newline"):
        audit.append("lab-001", "call", {"n": 4})
    assert chain.read_bytes() == before


def test_append_refuses_a_chain_with_a_line_missing(chain):
    # With a whole line gone the append still wrote, numbering on from the last line it found.
    lines = _lines(chain)
    del lines[1]
    chain.write_text("\n".join(lines) + "\n")
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="line 3 has seq 3, expected 2"):
        audit.append("lab-001", "call", {"n": 4})
    assert chain.read_bytes() == before


def test_append_refuses_a_last_line_with_no_newline(chain):
    # A whole entry whose newline never reached the disk took the next entry onto the same line, breaking both.
    chain.write_text(chain.read_text().removesuffix("\n"))
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="the chain's last line, line 4, is cut short: it has no newline"):
        audit.append("lab-001", "call", {"n": 4}, check=lambda entries: None)
    with pytest.raises(audit.AuditError, match="is cut short"):
        audit.append("lab-001", "call", {"n": 4})
    assert chain.read_bytes() == before


def test_entries_reads_only_a_chain_that_verifies(chain):
    # The verified read security code uses; audit.read stays the unverified one for display and tests.
    assert [e["data"]["n"] for e in audit.entries("lab-001")] == [0, 1, 2, 3]
    assert audit.entries("nothing-here") == []
    lines = _lines(chain)
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    chain.write_text("\n".join(lines) + "\n")
    with pytest.raises(audit.AuditError, match="entry 1 was changed"):
        audit.entries("lab-001")



def in_thread(fn, wait: float = 5.0) -> tuple[bool, object, float]:
    """Run fn on a daemon thread for at most `wait` seconds: whether it ended, what it returned or raised, and how long it took."""
    out: dict[str, object] = {}

    def body():
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back to the test
            out["value"] = exc

    started = time.monotonic()
    worker = threading.Thread(target=body, daemon=True)
    worker.start()
    worker.join(wait)
    return not worker.is_alive(), out.get("value"), time.monotonic() - started


def hold_chain_lock(engagement: str = "lab-001") -> int:
    """Another writer holding the chain's lock: a second open of the file, locked exclusive, as another process would."""
    path = audit.chain_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def let_go(fd: int) -> None:
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)


def test_an_append_waits_a_bounded_time_for_the_chain_lock(chain, monkeypatch):
    # Slice 1.6: append and read_text took the chain lock with a blocking flock, so a writer that hung while holding
    # it held every later call, renewal and read of the engagement for good. They now give up after LOCK_SECONDS.
    real = getattr(audit, "LOCK_SECONDS", None)
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2, raising=False)
    before = chain.read_bytes()
    holder = hold_chain_lock()
    try:
        wrote = in_thread(lambda: audit.append("lab-001", "call", {"n": 4}))
        read = in_thread(lambda: audit.read_text("lab-001"))
    finally:
        let_go(holder)
    for ended, value, took in (wrote, read):
        assert ended, "still waiting for the chain lock after 5 seconds"
        assert isinstance(value, getattr(audit, "LockTimeout", ())) and isinstance(value, audit.AuditError)
        assert value.failure_class == "infra_transient" and "lock" in str(value) and 0.2 <= took < 2
    assert chain.read_bytes() == before
    assert audit.append("lab-001", "call", {"n": 4})["seq"] == 4
    assert real == 60


def test_a_halt_still_kills_when_the_chain_lock_is_held(home, real_stop_containers, monkeypatch, capsys):
    # Slice 1.6: a halt read the chain under a blocking flock before its first sweep, so a writer hung on the lock
    # left every container running. The halt file stops new calls, the sweep kills on every daemon Knight knows,
    # and the halt exits 1 saying the chain's lock kept it from reading and recording.
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2, raising=False)
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    before = audit.chain_path("lab-001").read_bytes()
    holder = hold_chain_lock()
    try:
        ended, value, _ = in_thread(lambda: cli.main(["halt", "lab-001", "--reason", "drill"]))
    finally:
        let_go(holder)
    assert ended, "the halt was still waiting for the chain lock after 5 seconds"
    assert value == 1
    assert here.state == there.state == "killed" and audit.halted("lab-001")
    err = capsys.readouterr().err
    assert "INCOMPLETE: " in err and "the halt could not be recorded in the audit chain" in err and "lock" in err
    assert audit.chain_path("lab-001").read_bytes() == before


# --- durability of a chain write -------------------------------------------------


@pytest.mark.parametrize(("platform", "refuse", "expected"), [
    ("darwin", False, ["full"]),
    ("darwin", True, ["full", "fsync"]),
    ("linux", False, ["fsync"]),
], ids=["darwin", "darwin-volume-refuses", "linux"])
def test_an_append_asks_for_a_full_flush_and_marks_its_entry(home, monkeypatch, platform, refuse, expected):
    # Slice 1.6: append flushed with os.fsync alone, which on macOS can leave the entry in the drive's cache, never
    # flushed the folder of a chain it created, and wrote nothing in an entry to say how it was flushed. On macOS it
    # now asks for F_FULLFSYNC, falling back to fsync on a volume that refuses it, and every entry says "sync": "full".
    monkeypatch.setattr(sys, "platform", platform)
    flushes = Flushes(monkeypatch, refuse=refuse)
    first = audit.append("lab-001", "call", {"n": 0})
    path = audit.chain_path("lab-001")
    assert [how for _, how in flushes.of(path)] == expected
    folder = flushes.of(path.parent)
    assert [how for _, how in folder] == expected, "the folder of a new chain is not flushed"
    assert folder[0][0] > flushes.of(path)[-1][0]
    flushes.calls.clear()
    second = audit.append("lab-001", "call", {"n": 1})
    assert [how for _, how in flushes.of(path)] == expected and not flushes.of(path.parent)
    assert first.get("sync") == second.get("sync") == "full"
    lines = path.read_text().splitlines()
    assert [json.loads(line).get("sync") for line in lines] == ["full", "full"]
    # The marker is inside the hashed body: an entry whose marker is taken out no longer verifies.
    edited = json.loads(lines[1])
    del edited["sync"]
    path.write_text(lines[0] + "\n" + json.dumps(edited, sort_keys=True) + "\n")
    with pytest.raises(audit.AuditError, match="entry 1 was changed"):
        audit.verify(path)
    # An entry written before the marker existed verifies as it did, and the chain takes marked entries after it.
    old = {"seq": 0, "time": "2026-10-01T00:00:00.000000Z", "engagement": "old-001", "kind": "call", "prev": audit.GENESIS, "data": {}}
    old["hash"] = audit._digest(old)
    older = audit.chain_path("old-001")
    older.write_text(json.dumps(old, sort_keys=True) + "\n")
    assert audit.verify(older) == 1
    assert audit.append("old-001", "call", {})["sync"] == "full" and audit.verify(older) == 2


FILE_SIZE_LIMIT = """
import resource, signal
from knight import audit
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
size = audit.chain_path("lab-001").stat().st_size
resource.setrlimit(resource.RLIMIT_FSIZE, (size + 100, resource.getrlimit(resource.RLIMIT_FSIZE)[1]))
try:
    audit.append("lab-001", "call", {"blob": "x" * 5000})
except OSError as exc:
    print("refused", exc.errno)
"""


@pytest.mark.parametrize("cause", ["file size limit", "disk full"])
def test_a_failed_write_leaves_the_chain_as_it_was(chain, home, monkeypatch, cause):
    # Slice 1.6: a write cut short by a file size limit or a full disk left the bytes it had written, a torn last
    # line that refused every later append as "cut short". A failed append now cuts the file back to where it was.
    before = chain.read_bytes()
    if cause == "file size limit":
        env = {**os.environ, **childenv.child_env(home)}
        child = subprocess.run([sys.executable, "-c", FILE_SIZE_LIMIT], check=False, env=env, capture_output=True, text=True, timeout=60)
        assert child.stdout.strip() == f"refused {errno.EFBIG}", child.stderr
    else:
        inode, real_write, writes = chain.stat().st_ino, os.write, []

        def write(fd, data):
            if os.fstat(fd).st_ino != inode:
                return real_write(fd, data)
            writes.append(len(data))
            if len(writes) == 1:
                return real_write(fd, data[:40])
            raise OSError(errno.ENOSPC, "No space left on device")

        monkeypatch.setattr(os, "write", write)
        with pytest.raises(OSError) as refused:
            audit.append("lab-001", "call", {"blob": "x" * 5000})
        monkeypatch.setattr(os, "write", real_write)
        assert refused.value.errno == errno.ENOSPC and len(writes) == 2
    assert chain.read_bytes() == before, f"{len(chain.read_bytes()) - len(before)} stray bytes after the failed append"
    assert audit.append("lab-001", "call", {"n": 4})["seq"] == 4
    assert audit.verify(chain) == 5


def test_the_halt_file_is_flushed(home, idle_daemons, monkeypatch):
    # Slice 1.6: the halt file was written to a temp file and renamed with no flush of either, so a power loss could
    # leave no halt file, or an empty one, after `knight halt` said the engagement was halted. The temp file is now
    # flushed before it takes the halt file's name, and the folder after, so the name survives too.
    path = audit.halt_path("lab-001")
    flushes = Flushes(monkeypatch, note=path.exists)
    audit.halt("lab-001", "drill", "tester")
    file = flushes.of(path)
    assert file, "the halt file was never flushed"
    assert all(flushes.calls[i][2] is False for i, _ in file), "the halt file was flushed only after it took its name"
    folder = flushes.of(path.parent)
    assert folder, "the halt file's folder was never flushed"
    assert folder[0][0] > file[-1][0] and flushes.calls[folder[0][0]][2] is True
    assert json.loads(path.read_text())["halted"] is True and path.stat().st_mode & 0o077 == 0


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
        # A killed container is gone from the next list, as on a real daemon; one listed again was not killed.
        killed = any(dockerargv.sub(c) == "kill" for c in calls)
        return subprocess.CompletedProcess(cmd, 0, "0123456789ab\n0123456789cd\n" if "ps" in cmd and not killed else "", "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", fake)
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(fake))
    doc = audit.halt("lab-001", "drill", "tester")
    assert doc["containers_killed"][:2] == ["0123456789ab", "0123456789cd"] and doc["incomplete"] == []
    assert "label=knight.engagement=lab-001" in calls[0]
    assert dockerargv.args(calls[1]) == ["kill", "--", "0123456789ab", "0123456789cd"]
    # The second sweep lists again; each sweep lists running containers, then created ones after its kill.
    assert len([c for c in calls if "ps" in c and "-a" not in c]) == 2
    assert len([c for c in calls if "ps" in c and "status=created" in c]) == 2


def test_halt_without_docker_still_blocks_new_calls(home, real_stop_containers, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda n: None)
    doc = audit.halt("lab-001", "drill", "tester")
    assert doc["containers_killed"] == [] and audit.halted("lab-001")
    # Nothing was reached, so the halt says it cannot vouch that anything stopped.
    assert doc["incomplete"] and audit.read("lab-001")[-1]["kind"] == "halt_incomplete"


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


# --- A live session keeps the test daemon for its unit tests ----------------------
# Each test below failed before its fix.


def test_a_live_session_stands_aside_only_for_live_tests(request, monkeypatch):
    # LIVE was read once per session, and both autouse guards stood aside for every test whenever it was set. The CI
    # lab job runs whole files with KNIGHT_LAB_TESTS=1, so their unit tests ran on the real lanes daemon, the real
    # docker info and the real sweep: they broke on their fakes, and a halt reached CI's daemon and knight-re.
    monkeypatch.setattr(conftest, "LIVE", True)
    # This test is a unit test in a file that also holds live tests: it keeps the test daemon and the halt stubs.
    assert conftest.live_test(request.node) is False

    def node(*marks):
        return types.SimpleNamespace(iter_markers=lambda name: [m.mark for m in marks] if name == "skipif" else [])

    # A test marked as the live tests are, by its own marker or its module's pytestmark, stands aside.
    assert conftest.live_test(node(live)) is True
    re_live = pytest.mark.skipif(False, reason="set KNIGHT_RE_TESTS=1 on a Mac with knight-re running")
    assert conftest.live_test(node(re_live)) is True
    # A skip that only names the switch, as one that skips a unit test in a live session does, is not a live test.
    assert conftest.live_test(node(pytest.mark.skipif(False, reason="KNIGHT_LAB_TESTS is set"))) is False
    # Outside a live session nothing stands aside: a live test is skipped there anyway.
    monkeypatch.setattr(conftest, "LIVE", False)
    assert conftest.live_test(node(live)) is False
    # And the guards this test was given are the unit ones, whatever the session.
    assert daemons.lanes() == conftest.TEST_DAEMON and daemons.knight_re() is None


def test_resume_needs_the_operators_key(home, keys, tmp_path, idle_daemons):
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    audit.halt("lab-001", "drill", "tester")
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(audit.AuditError, match="does not match"):
        audit.resume("lab-001", "operator-1", other_private, keys[1], verified_scope=verified)
    assert audit.halted("lab-001")
    audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert not audit.halted("lab-001")
    assert audit.read("lab-001")[-1]["kind"] == "resume"
    with pytest.raises(audit.AuditError, match="not halted"):
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)


def test_a_resume_that_cannot_be_recorded_leaves_the_engagement_halted(home, keys, tmp_path, idle_daemons, capsys):
    # Resume deleted the halt file before it wrote its chain entry, so a chain that took no entry left the
    # engagement running with no record of who lifted the halt. A chain that does not verify now refuses the resume
    # (decision D14: the recovery is a new engagement id). A torn tail is cut only by the signed knight audit repair, a
    # command outside append and resume; the resume itself still refuses it.
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    audit.halt("lab-001", "drill", "tester")
    path = audit.chain_path("lab-001")
    with path.open("a") as fh:
        fh.write('{"seq": 1, "kind": "ca')
    before = path.read_bytes()
    assert cli.main(["resume", "lab-001", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1])]) == 2
    assert audit.halted("lab-001") and path.read_bytes() == before
    assert "the audit chain of 'lab-001' does not verify" in capsys.readouterr().err


def test_an_acknowledgement_is_signed_and_lifts_the_pause_for_its_run_id_only(home, keys, tmp_path, capsys):
    # GA-255: a paused run id stays paused in every process until the operator signs an acknowledgement. Only an
    # acknowledgement whose signature verifies under the operator's key, and that names the newest pause, lifts it.
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1", "r2"], "threshold": 3, "refusals": []})
    audit.append("lab-001", "credential_revoke", {"run_id": "r3", "token_id": "abcdefgh", "reason": "engagement halted"})
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1])["seq"] == 0
    assert audit.paused(audit.entries("lab-001"), "r3", keys[1])["kind"] == "credential_revoke"
    assert audit.paused(audit.entries("lab-001"), "r9", keys[1]) is None
    # An entry that only says so lifts nothing, and neither does another key.
    audit.append("lab-001", "pause_acknowledged", {"run_id": "r1", "pause_entry": {"seq": 0}, "statement": "{}", "signature": "00"})
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1])["seq"] == 0
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(audit.AuditError, match="does not match"):
        audit.acknowledge("lab-001", "r1", "operator-1", other_private, keys[1], verified_scope=scope.verify(lab, keys[1]))
    args = ["--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1])]
    assert cli.main(["audit", "acknowledge", "lab-001", "--run-id", "r1", *args]) == 0
    assert "acknowledged the pause of run r1 at audit chain entry 0" in capsys.readouterr().out
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "pause_acknowledged" and entry["data"]["run_id"] == "r1" and entry["data"]["operator"] == "operator-1"
    assert entry["data"]["pause_entry"] == {"seq": 0, "hash": audit.read("lab-001")[0]["hash"]}
    assert entry["data"]["signer"]["kind"] == "ed25519" and len(entry["data"]["signer"]["signature_sha256"]) == 64
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is None
    # Its run id only: r2 shares the pause entry and stays paused, and so does r3.
    assert audit.paused(audit.entries("lab-001"), "r2", keys[1])["seq"] == 0
    assert audit.paused(audit.entries("lab-001"), "r3", keys[1])["seq"] == 1
    # A pause after the acknowledgement needs one of its own; a run id with no pause has nothing to acknowledge.
    audit.append("lab-001", "credential_revoke", {"run_id": "r1,r5", "token_id": "abcdefgh", "reason": "1 refused calls since the last renewal"})
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1])["kind"] == "credential_revoke"
    assert cli.main(["audit", "acknowledge", "lab-001", "--run-id", "r9", *args]) == 2
    assert "run r9 is not paused" in capsys.readouterr().err


def test_an_acknowledgement_with_a_scope_for_another_engagement_is_refused(home, keys, tmp_path):
    # The scope sets the signer policy, so one for another engagement must not decide who lifts this one's pause.
    other = tmp_path / "other.yaml"
    other.write_text((ROOT / "examples" / "scope" / "lab.yaml").read_text().replace("engagement: lab-001", "engagement: lab-002"))
    scope.sign(other, keys[0])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    with pytest.raises(audit.AuditError, match="the scope is for 'lab-002', not 'lab-001'"):
        audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=scope.verify(other, keys[1]))
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1])["seq"] == 0
    assert [e["kind"] for e in audit.read("lab-001")] == ["injection_suspected"]


# Each test below pins behavior this slice must keep. An acknowledgement counts only when
# the operator's key signed a statement naming this engagement, this run id and this pause entry, and its own fields
# say the same; every other one leaves the pause in place.

PAUSE_HASH, STALE_HASH = "a" * 64, "c" * 64
HAND_PAUSE = {"seq": 0, "engagement": "lab-001", "kind": "injection_suspected", "data": {"run_ids": ["r1"]}, "hash": PAUSE_HASH}


def hand_ack(private, seq=1, statement=None, data=None, **said):
    named = {"seq": 0, "hash": PAUSE_HASH}
    body = {"engagement": "lab-001", "run_id": "r1", "acknowledge": "pause", "pause_entry": named, "operator": "operator-1", "time": "2026-10-26T00:00:00Z", **said}
    text = statement if statement is not None else json.dumps(body, sort_keys=True)
    fields = {"run_id": "r1", "operator": "operator-1", "pause_entry": named, "statement": text, "signature": scope._private_key(private).sign(text.encode()).hex(), "signer": {"kind": "ed25519"}}
    return {"seq": seq, "engagement": "lab-001", "kind": audit.ACKNOWLEDGED, "data": {**fields, **(data or {})}, "hash": "b" * 64}


def test_a_hand_built_acknowledgement_lifts_its_pause(keys):
    assert audit.paused([HAND_PAUSE, hand_ack(keys[0])], "r1", keys[1]) is None


def _other_key(keys, tmp_path):
    private, public = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(private, public)
    return [HAND_PAUSE, hand_ack(private)], keys[1]


def _edited_after_signing(keys, tmp_path):
    ack = hand_ack(keys[0])
    ack["data"]["statement"] = ack["data"]["statement"].replace('"r1"', '"r1" ')
    return [HAND_PAUSE, ack], keys[1]


def _garbage_key(keys, tmp_path):
    (tmp_path / "garbage.pub").write_text("not a key\n")
    return [HAND_PAUSE, hand_ack(keys[0])], tmp_path / "garbage.pub"


WRONG_ACKNOWLEDGEMENTS = {
    "signed by another key": _other_key,
    "statement edited after signing": _edited_after_signing,
    "another engagement": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], engagement="lab-002")], keys[1]),
    "another run id": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], run_id="r2")], keys[1]),
    "a stale pause hash": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], pause_entry={"seq": 0, "hash": STALE_HASH})], keys[1]),
    "another pause seq": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], pause_entry={"seq": 5, "hash": PAUSE_HASH})], keys[1]),
    "not an acknowledgement": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], acknowledge="halt")], keys[1]),
    "a statement that is not a mapping": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], statement="[]")], keys[1]),
    "entry names another pause than it signed": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], data={"pause_entry": {"seq": 0, "hash": STALE_HASH}})], keys[1]),
    "entry names another run id than it signed": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0], data={"run_id": "r2"})], keys[1]),
    "written before the pause": lambda keys, tmp: (
        [hand_ack(keys[0], seq=0, pause_entry={"seq": 1, "hash": PAUSE_HASH}, data={"pause_entry": {"seq": 1, "hash": PAUSE_HASH}}), dict(HAND_PAUSE, seq=1)],
        keys[1],
    ),
    "no public key": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0])], None),
    "a public key file that is missing": lambda keys, tmp: ([HAND_PAUSE, hand_ack(keys[0])], tmp / "missing.pub"),
    "a public key file that is garbage": _garbage_key,
}


@pytest.mark.parametrize("wrong", WRONG_ACKNOWLEDGEMENTS.values(), ids=WRONG_ACKNOWLEDGEMENTS.keys())
def test_an_acknowledgement_that_is_wrong_in_any_way_leaves_the_pause(keys, tmp_path, wrong):
    chain, public = wrong(keys, tmp_path)
    pause = next(e for e in chain if e["kind"] == "injection_suspected")
    assert audit.paused(chain, "r1", public) is pause


# --- the legal hold ----------------------------------------------------
# A hold refuses close until a signed release names it (07 IR-05, GA-030). The chain sets it, so no file lifts it.


def refused_call(cls, kind="call", status="refused"):
    return {"status": status, "run_id": "r1", "target": "192.0.2.10", "reasons": ["fixed"], "failure_class": cls} if kind == "call" else {"status": status, "source": "crtsh", "failure_class": cls}


def test_an_out_of_scope_refusal_sets_a_legal_hold(home, keys):
    # Slice 2.1 (failed before its fix: audit had no legal_hold, so nothing held an engagement a target steered).
    audit.append("lab-001", "call", {"status": "done", "run_id": "r1", "target": "192.0.2.10", "reasons": []})
    audit.append("lab-001", "call", refused_call("policy"))
    audit.append("lab-001", "call", refused_call("target_caused", status="failed"))
    audit.append("lab-001", "osint_query", refused_call("decoy", kind="osint_query"))
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) is None
    audit.append("lab-001", "call", refused_call("target_caused"))
    audit.append("lab-001", "osint_query", refused_call("target_caused", kind="osint_query"))
    hold = audit.legal_hold(audit.entries("lab-001"), keys[1])
    assert hold["seq"] == 4 and hold["kind"] == "call"
    # A target_caused refusal of a lookup holds as well.
    assert audit.legal_hold(audit.entries("lab-001")[5:], keys[1])["kind"] == "osint_query"


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []}),
        ("lane_stopped", {"lane": "recon", "call": 1, "run_id": "r1", "target": "192.0.2.10", "reasons": ["decoy"]}),
        ("authorization_revoked", {"entry": {"host": "192.0.2.10"}, "reason": "the record is gone"}),
        ("credential_revoke", {"run_id": "r1", "token_id": "abcdefgh", "reason": "engagement halted"}),
    ],
)
def test_each_trigger_sets_a_legal_hold(home, keys, kind, data):
    # Failed before its fix: no legal_hold. The triggers of map 2.1 question 9.
    audit.append("lab-001", "credential_issue", {"run_id": "r1", "token_id": "abcdefgh"})
    audit.append("lab-001", kind, data)
    hold = audit.legal_hold(audit.entries("lab-001"), keys[1])
    assert hold["seq"] == 1 and hold["kind"] == kind


def hold_args(lab, keys, *extra, reason="the client confirmed no dispute"):
    return ["engagement", "hold", "release", "lab-001", "--reason", reason, "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def test_a_signed_release_lifts_the_hold_and_a_later_trigger_sets_a_new_one(home, keys, tmp_path, capsys):
    # Slice 2.1 (failed before its fix: knight engagement hold release did not exist).
    lab = signed_lab(tmp_path, keys)
    assert cli.main(hold_args(lab, keys)) == 2
    assert "engagement 'lab-001' is under no legal hold" in capsys.readouterr().err
    audit.append("lab-001", "call", refused_call("target_caused"))
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    first, second = audit.entries("lab-001")
    # An entry that only says so lifts nothing, and a release signed by another key is refused.
    audit.append("lab-001", audit.HOLD_RELEASED, {"hold_entry": {"seq": 0, "hash": first["hash"]}, "through": {"seq": 1, "hash": second["hash"]}, "statement": "{}", "signature": "00"})
    assert audit.legal_hold(audit.entries("lab-001"), keys[1])["seq"] == 0
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(audit.AuditError, match="does not match"):
        audit.release_hold("lab-001", "operator-1", other_private, keys[1], reason="r", verified_scope=scope.verify(lab, keys[1]))
    assert cli.main(hold_args(lab, keys, reason=" ")) == 2
    assert "a hold release needs a reason" in capsys.readouterr().err
    assert cli.main(hold_args(lab, keys)) == 0
    out = capsys.readouterr().out
    assert "released the legal hold set at audit chain entry 0 and the 1 later trigger through entry 1" in out and "signed with the key file" in out
    entry = audit.read("lab-001")[-1]
    assert entry["kind"] == "legal_hold_released" and entry["data"]["operator"] == "operator-1"
    assert entry["data"]["hold_entry"] == {"seq": 0, "hash": first["hash"]} and entry["data"]["through"] == {"seq": 1, "hash": second["hash"]}
    assert entry["data"]["reason"] == "the client confirmed no dispute" and entry["data"]["signer"]["kind"] == "ed25519"
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) is None
    # Without the operator's key no release counts, so the hold stands.
    assert audit.legal_hold(audit.entries("lab-001"), None)["seq"] == 0
    # A release changes no fact a plan was made from.
    assert audit.HOLD_RELEASED in decision.NO_FACT
    # A trigger after the release sets a new hold, which needs a release of its own.
    audit.append("lab-001", "credential_revoke", {"run_id": "r2", "token_id": "abcdefgh", "reason": "engagement halted"})
    assert audit.legal_hold(audit.entries("lab-001"), keys[1])["kind"] == "credential_revoke"
    assert cli.main(hold_args(lab, keys)) == 0
    assert "released the legal hold set at audit chain entry 4" in capsys.readouterr().out
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) is None


def test_a_hold_release_needs_the_signer_policy(home, keys, tmp_path, monkeypatch, capsys):
    # Failed before its fix: no release command. With passkey approvers pinned, the key file alone
    # releases nothing, as for a resume.
    from knight import authenticator, passkey

    lab = enrolled_lab(tmp_path, keys, SoftAuthenticator())
    verified = scope.verify(lab, keys[1])
    hold = audit.append("lab-001", "authorization_revoked", {"entry": {"host": "192.0.2.10"}, "reason": "the record is gone"})
    before = audit.chain_path("lab-001").read_bytes()

    def no_authenticator(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("no authenticator answered")

        return sign

    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(hold_args(lab, keys)) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main(hold_args(lab, keys, "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to release a legal hold"):
        audit.release_hold("lab-001", "operator-1", keys[0], keys[1], reason="r", verified_scope=verified)
    assert audit.chain_path("lab-001").read_bytes() == before
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) == hold


def test_a_trigger_that_lands_while_a_release_is_signed_refuses_it(home, keys, tmp_path):
    # Failed before its fix: no release. A release covers the triggers it names and no others.
    owner = SoftAuthenticator()
    lab = enrolled_lab(tmp_path, keys, owner)
    verified = scope.verify(lab, keys[1])
    hold = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    landed = []

    def late(document, approvers, summary):
        landed.append(audit.append("lab-001", "call", refused_call("target_caused")))
        return owner.signer()(document, approvers, summary)

    with pytest.raises(audit.AuditError, match="a new legal hold trigger landed at audit chain entry (\\d+) while this release was signed") as refused:
        audit.release_hold("lab-001", "operator-1", keys[0], keys[1], reason="r", verified_scope=verified, passkey_signer=late)
    assert f"entry {landed[0]['seq']} while" in str(refused.value)
    assert audit.HOLD_RELEASED not in [e["kind"] for e in audit.read("lab-001")]
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) == hold


HOLD_HASH, LATER_HASH = "d" * 64, "e" * 64
HAND_HOLD = {"seq": 0, "engagement": "lab-001", "kind": "lane_stopped", "data": {"lane": "recon"}, "hash": HOLD_HASH}
HAND_LATER = {"seq": 1, "engagement": "lab-001", "kind": "credential_revoke", "data": {"run_id": "r1"}, "hash": LATER_HASH}


def hand_release(private, seq=2, statement=None, data=None, **said):
    named, through = {"seq": 0, "hash": HOLD_HASH}, {"seq": 1, "hash": LATER_HASH}
    body = {"engagement": "lab-001", "release": "legal_hold", "hold_entry": named, "through": through, "reason": "r", "operator": "operator-1", "time": "2026-10-30T00:00:00Z", **said}
    text = statement if statement is not None else json.dumps(body, sort_keys=True)
    fields = {"operator": "operator-1", "reason": "r", "hold_entry": named, "through": through, "statement": text, "signature": scope._private_key(private).sign(text.encode()).hex(), "signer": {"kind": "ed25519"}}
    return {"seq": seq, "engagement": "lab-001", "kind": audit.HOLD_RELEASED, "data": {**fields, **(data or {})}, "hash": "f" * 64}


def test_a_hand_built_release_lifts_the_hold_it_names(keys):
    assert audit.legal_hold([HAND_HOLD, HAND_LATER, hand_release(keys[0])], keys[1]) is None


def _release_by_other_key(keys, tmp_path):
    private, public = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(private, public)
    return [HAND_HOLD, HAND_LATER, hand_release(private)], keys[1]


WRONG_RELEASES = {
    "signed by another key": _release_by_other_key,
    "another engagement": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], engagement="lab-002")], keys[1]),
    "not a release": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], release="pause")], keys[1]),
    "a stale hold hash": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], hold_entry={"seq": 0, "hash": LATER_HASH}, data={"hold_entry": {"seq": 0, "hash": LATER_HASH}})], keys[1]),
    "a through that names no trigger": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], through={"seq": 7, "hash": LATER_HASH}, data={"through": {"seq": 7, "hash": LATER_HASH}})], keys[1]),
    "a statement that is not a mapping": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], statement="[]")], keys[1]),
    "entry names another hold than it signed": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0], data={"hold_entry": {"seq": 0, "hash": LATER_HASH}})], keys[1]),
    "written before the hold": lambda keys, tmp: ([hand_release(keys[0], seq=-1), HAND_HOLD, HAND_LATER], keys[1]),
    "no public key": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0])], None),
    "a public key file that is missing": lambda keys, tmp: ([HAND_HOLD, HAND_LATER, hand_release(keys[0])], tmp / "missing.pub"),
}


@pytest.mark.parametrize("wrong", WRONG_RELEASES.values(), ids=WRONG_RELEASES.keys())
def test_a_release_that_is_wrong_in_any_way_leaves_the_hold(keys, tmp_path, wrong):
    chain, public = wrong(keys, tmp_path)
    assert audit.legal_hold(chain, public) is HAND_HOLD


def test_a_release_through_an_earlier_trigger_leaves_the_later_one_holding(keys):
    # A release lifts the triggers from its hold through the one it names; a trigger after that still holds.
    release = hand_release(keys[0], through={"seq": 0, "hash": HOLD_HASH}, data={"through": {"seq": 0, "hash": HOLD_HASH}})
    assert audit.legal_hold([HAND_HOLD, HAND_LATER, release], keys[1]) is HAND_LATER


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


# Slice 2.1 pins this: the chain is read without the evidence key, so verify and show work with custody gone.


def test_audit_verify_needs_no_key(home, capsys):
    from knight import keystore, records

    keystore.create("lab-001", keystore.FileCustody(), scope={})
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
    run.write_record(run.Result("refused", call, reasons=["a reason"]), {})
    keystore.FileCustody.path().unlink()
    shutil.rmtree(records.keys_dir("lab-001"))
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert "2 entries" in capsys.readouterr().out
    assert cli.main(["audit", "show", "lab-001"]) == 0
    assert "evidence_key" in capsys.readouterr().out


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
    # reached, it makes a halt incomplete only when the chain holds work on it (docs/architecture.md, on halt).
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
    # The old daemon is gone, so no later halt can reach it: the work closes after this one report
    # (docs/architecture.md, on halt).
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
    monkeypatch.setattr(audit, "read_text", lambda engagement, **k: seen.append(audit.halt_path(engagement).exists()) or real(engagement, **k))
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


def test_a_halt_on_a_chain_with_a_torn_tail_still_kills_and_exits_1(home, real_stop_containers, monkeypatch, capsys):
    # Decision D14, kept as a pin, since knight audit repair is a signed command outside append and halt: a
    # halt writes on top of a last line that parses but does not verify, and records nothing on a torn one. It still
    # kills, exits 1 and says why in the chain's words; it said only that json could not decode the line.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    path = audit.chain_path("lab-001")
    with path.open("a") as fh:
        fh.write('{"seq": 1, "kind": "ca')
    before = path.read_bytes()
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert here.state == there.state == "killed" and audit.halted("lab-001")
    assert "INCOMPLETE: the halt could not be recorded in the audit chain: the chain's last line, line 2, is cut short: it has no newline" in capsys.readouterr().err
    assert path.read_bytes() == before


def test_a_hostile_daemons_ps_output_never_becomes_a_flag(home, real_stop_containers, real_drop_all, monkeypatch):
    # A daemon VM root controls answers docker ps with anything. Its words went straight into docker kill and
    # docker exec, so a reply of `--signal=0` made the halt's kill a signal that kills nothing.
    calls = []

    def fake(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "--signal=0\nabc123def456\n" if dockerargv.sub(cmd) == "ps" else "", "")

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", fake)
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(fake))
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


def test_open_work_lists_a_commit_once():
    # A commit entry is a call start that holds its claim, so the claim view and the start both name it.
    # Failed before the change: the claim half was not read; without one row per entry a halt's gap names it twice.
    re = {"name": "knight-re", "host": RE, "id": "re-1"}
    claim = {"plan_sha256": "e" * 64, "plan_entry": 0, "rank": 1, "key": "re/ghidra", "target": "juice-shop.lab.test"}
    entries = [
        {"seq": 0, "kind": "plan", "data": {"sha256": "e" * 64}},
        {"seq": 1, "kind": "call_started", "data": {"run_id": "r1", "lane": "re", "tool": "ghidra", "plan": {"sha256": "e" * 64, "rank": 1, "entry": 0}, "daemon": re, "claim": claim}},
    ]
    assert [c["seq"] for c in decision.open_claims(entries)] == [1]
    assert [s["seq"] for s in audit.open_starts(entries)] == [1]
    assert audit.open_work(entries) == [(1, re)]
    gap = audit._gaps(entries, [{"name": "knight-re", "host": RE, "reached": False, "id": None, "error": down(RE)}], None)
    assert [g["entries"] for g in gap["daemons"]] == [[1]]


# --- A broken chain never stops the kill ------------------------------------------
# Each test below failed before its fix.


@pytest.mark.parametrize("line", [
    b"\xff\xfe not text\n",
    b'{"kind": "call_started", "seq": [1], "data": {}}\n',
    b'{"kind": "plan_claim", "seq": 9, "data": {"plan_entry": [1], "rank": 1}}\n',
    b'{"kind": "halt_incomplete", "seq": 9, "data": {"daemons": [{"reported_id": "x", "entries": [[1]]}]}}\n',
    b"[" * 100_000 + b"\n",
], ids=["not-utf8", "list-seq", "list-claim-key", "list-entry", "deep-nesting"])
def test_a_chain_halt_cannot_read_still_lets_it_kill_on_every_daemon(home, real_stop_containers, monkeypatch, capsys, line):
    # The halt reads the chain before its first kill, and it caught only AuditError and OSError: a byte that is not
    # UTF-8, a line nested past the recursion limit, or a seq or claim key that is a list escaped as an exception, so
    # knight halt printed a traceback and swept no daemon. A broken chain must never stop a kill.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    with audit.chain_path("lab-001").open("ab") as fh:
        fh.write(line)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert here.state == there.state == "killed" and audit.halted("lab-001")
    assert "INCOMPLETE: " in capsys.readouterr().err


def test_a_failure_reading_open_work_still_sweeps_the_known_daemons(home, real_stop_containers, monkeypatch):
    # Whatever goes wrong while the chain's open work is read, the lanes daemon and knight-re are still swept, and the
    # halt says it could not tell which daemons hold the work.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")

    def broken(entries):
        raise TypeError("unhashable type: 'list'")

    monkeypatch.setattr(audit, "open_work", broken)
    doc = audit.halt("lab-001", "drill", "tester")
    assert here.state == there.state == "killed"
    assert any("open work could not be read" in why for why in doc["incomplete"])
    assert kinds()[-2:] == ["halt", "halt_incomplete"]


# --- A kill is confirmed, and a lane stop says what it did not reach ---------------
# Each test below failed before its fix.

TEST_HOST = "unix:///knight-test/docker.sock"


def on_the_test_daemon(monkeypatch, **engine):
    """The lanes daemon as conftest names it, behind the docker command line fake, with its engine's quirks."""
    found = dockercli.Engine(TEST_HOST, "test-daemon", **engine)
    dockercli.DockerCLI(found).install(monkeypatch)
    return found


def test_a_kill_the_daemon_refuses_leaves_the_halt_incomplete(home, real_stop_containers, real_drop_all, real_identity, monkeypatch, capsys):
    # docker kill's exit code was never read, so a daemon that denied the signal (a snap or AppArmor docker answers
    # "permission denied") read as reached, the halt said it killed the container and exited 0, and the claims and
    # starts on that daemon closed while the tool kept running.
    engine = on_the_test_daemon(monkeypatch, kill_fails="Error response from daemon: cannot kill container: permission denied")
    cid = engine.start(engagement="lab-001", lane="scout", run="r1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert cid in engine.running
    halt, gap = audit.read("lab-001")[-2:]
    (row,) = halt["data"]["daemons"]
    assert row["reached"] is False and row["unconfirmed"] == [cid] and row["killed"] == [] and halt["data"]["containers_killed"] == []
    assert "permission denied" in row["error"] and cid in row["error"]
    assert gap["kind"] == "halt_incomplete" and cid in gap["data"]["reason"]
    assert f"INCOMPLETE: the Docker daemon test at {TEST_HOST} still listed {cid}" in capsys.readouterr().err


def test_a_kill_that_failed_only_because_its_container_had_exited_counts_as_killed(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # A pin, which passed before the fix only because the exit code was never read: docker kill fails as a whole when
    # one id fails, and an id fails when its container exited between the list and the kill. What the daemon lists
    # afterwards decides, and nothing left running is a kill that worked.
    engine = on_the_test_daemon(monkeypatch, kill_fails="Error response from daemon: No such container", kill_still_kills=True)
    cid = engine.start(engagement="lab-001", lane="scout", run="r1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    (row,) = audit.read("lab-001")[-1]["data"]["daemons"]
    assert row["reached"] is True and row["killed"] == [cid] and "unconfirmed" not in row


def test_a_guard_that_refuses_the_drop_is_an_error_on_its_daemon(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # Each guard drop's exit code was thrown away, so a guard that never dropped its traffic read as told. It is an
    # error on that daemon's row now, so work recorded there stays open; the kill that follows still kills the guard.
    engine = on_the_test_daemon(monkeypatch, exec_fails="OCI runtime exec failed: permission denied")
    gid = engine.start(engagement="lab-001", lane="scout", run="r1", role="guard")
    start = started("test", TEST_HOST, "test-daemon")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    halt, gap = audit.read("lab-001")[-2:]
    (row,) = halt["data"]["daemons"]
    assert row["reached"] is False and row["guards_dropped"] == [] and row["killed"] == [gid] and gid in row["error"] and "permission denied" in row["error"]
    assert gap["data"]["daemons"][0]["entries"] == [start["seq"]]
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [start["seq"]]


def test_a_container_listed_again_after_its_kill_is_not_counted_as_killed(home, real_stop_containers, monkeypatch):
    # The second sweep a second later listed the same id again, which shows the first kill did not take, yet the two
    # lists were only joined and the halt read as complete.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    box = fake.place("lab-001", "scout")
    monkeypatch.setattr(fake, "kill", lambda engagement, lane=None: [b.id for b in fake.boxes if b.state == "running"])
    doc = audit.halt("lab-001", "drill", "tester")
    (row,) = doc["daemons"]
    assert box.state == "running" and row["reached"] is False and row["unconfirmed"] == [box.id] and box.id in row["error"]
    assert kinds()[-1] == "halt_incomplete" and doc["incomplete"]


def test_a_lane_stop_on_a_daemon_that_does_not_answer_says_so(home, real_stop_containers, monkeypatch):
    # stop_containers returned the killed ids alone and the sweep swallowed every daemon's error, so a lane stop at a
    # decoy on a daemon that did not answer recorded kill_error None, which reads as a lane with nothing running.
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(down="Cannot connect to the Docker daemon"))
    killed = audit.stop_containers("lab-001", "scout")
    assert list(killed) == [] and killed.errors == [f"the Docker daemon test at {TEST_HOST} did not answer: Cannot connect to the Docker daemon"]


# --- A daemon that answers without end cannot hold the halt ------------------------
# Each test below failed before its fix.


def test_a_daemon_whose_sweep_does_not_finish_cannot_hold_the_halt(home, real_stop_containers, monkeypatch):
    # sweep() waited on every daemon's thread with no deadline, so one daemon that stalled kept halt from writing its
    # entry and from exiting at all. Past the deadline its row is unreached and the halt goes on.
    desktop, re = two_daemons(monkeypatch)
    release = threading.Event()
    monkeypatch.setattr(re, "kill", lambda engagement, lane=None: release.wait(10) and [])
    monkeypatch.setattr(audit, "SWEEP_SECONDS", 0.2)
    here = desktop.place("lab-001", "scout")
    start = started("knight-re", RE, "re-1")
    try:
        began = time.monotonic()
        assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
        assert time.monotonic() - began < 5
    finally:
        release.set()
    assert here.state == "killed"
    halt, gap = audit.read("lab-001")[-2:]
    rows = {r["host"]: r for r in halt["data"]["daemons"]}
    assert rows[RE]["reached"] is False and rows[RE]["error"] == f"the Docker daemon knight-re at {RE} did not finish its sweep in 0.2 seconds"
    assert gap["data"]["daemons"][0]["entries"] == [start["seq"]]


# --- A halt acts on every container it is told of, and reads a daemon's reply to a cap ---
# Each test below failed before its fix.


def test_a_halt_kills_every_container_on_a_daemon_listing_more_than_one_kill_takes(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # Five batches of 32 workers on one engagement run about 320 containers, half of them guards. docker ps refused a
    # reply of more than 256 ids on every daemon, so the halt dropped no guard and killed nothing on the lanes daemon,
    # exited 1, and every rerun did the same while the count stayed above 256.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    guards = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}", role="guard") for n in range(160)]
    tools = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}") for n in range(160)]
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert engine.running == {} and sorted(engine.dropped) == sorted(guards) and sorted(engine.killed) == sorted(guards + tools)
    # One docker kill names at most MAX_IDS ids, so its own reply stays under the cap it is read to.
    kills = [dockerargv.args(c)[2:] for c in docker.argvs if dockerargv.sub(c) == "kill"]
    assert sorted(len(k) for k in kills) == [64, daemons.MAX_IDS]


def test_a_lane_stop_kills_every_container_of_its_lane_past_one_kills_worth(home, real_stop_containers, monkeypatch):
    # A lane stop at a decoy went through the same docker ps, so past 256 containers it killed none of the lane's.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    dockercli.DockerCLI(engine).install(monkeypatch)
    scout = [engine.start(engagement="lab-001", lane="scout", run="r1") for _ in range(300)]
    web = engine.start(engagement="lab-001", lane="web", run="r1")
    killed = audit.stop_containers("lab-001", "scout")
    assert sorted(killed) == sorted(scout) and killed.errors == [] and list(engine.running) == [web]


def test_a_docker_ps_reply_cut_at_its_byte_cap_is_acted_on_and_listed_again(home, real_stop_containers, monkeypatch):
    # A reply over the byte cap was refused whole. What was read is killed now, the word the cut split is dropped, and
    # the daemon is listed again for the rest, so a daemon running more than one reply holds still loses every one,
    # within daemons.ROUNDS rounds of kills.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    ids = [engine.start(engagement="lab-001", lane="scout", run="r1") for _ in range(5)]
    # Three ids as docker ps -q prints them, 13 bytes each, and the start of a fourth.
    monkeypatch.setattr(daemons, "MAX_PS", 3 * 13 + 5)
    killed = audit.stop_containers("lab-001", "scout")
    assert sorted(killed) == sorted(ids) and killed.errors == [] and engine.running == {}
    assert [len(dockerargv.args(c)) - 2 for c in docker.argvs if dockerargv.sub(c) == "kill"] == [3, 2]


class Flood:
    """subprocess.Popen for one docker command that writes `out` without end, and records whether Knight stopped it."""

    def __init__(self, out: bytes) -> None:
        self.out, self.procs = out, []

    def __call__(self, cmd, **kwargs):
        import dockerinfo

        proc = dockerinfo.Process(list(cmd), self.out, b"", 0, False)
        self.procs.append(proc)
        return proc


def test_a_halt_reads_a_daemons_reply_only_to_its_cap_and_stops_the_docker_command_line(monkeypatch):
    # docker ps, docker kill and docker exec were read whole through subprocess.run, so a daemon VM root controls could
    # stream gigabytes into the halt's own process before any cap was checked, and the halt could die unrecorded.
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    flood = Flood(b"0123456789ab\n" * 100_000)
    monkeypatch.setattr(subprocess, "Popen", flood)
    listed = daemons.running(conftest.TEST_DAEMON, "--filter", "label=knight.engagement=lab-001")
    assert listed.more is True and len(listed) == daemons.MAX_PS // 13 and flood.procs[0].killed
    flood = Flood(b"x" * (4 * daemons.MAX_REPLY))
    monkeypatch.setattr(subprocess, "Popen", flood)
    assert daemons.failure(conftest.TEST_DAEMON, "exec", "0123456789ab", "/bin/sh", "/usr/local/bin/guard.sh", "drop") == f"docker exec wrote more than {daemons.MAX_REPLY} bytes, so Knight stopped reading it"
    assert flood.procs[0].killed


def test_a_halt_sends_no_guard_drop_to_knight_re(home, real_stop_containers, monkeypatch):
    # No guard runs on knight-re, yet a halt ran docker exec in every container its guest listed as a guard, the guest
    # choosing both the ids and what each exec wrote back. knight-re's containers are still killed.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout", role="guard"), re.place("lab-001", "re", role="guard")
    audit.halt("lab-001", "drill", "tester")
    assert [e for e in re.events if e[0] == "drop_guards"] == [] and there.state == "killed"
    assert ("drop_guards", "lab-001", [here.id]) in desktop.events and here.dropped


def test_a_daemon_that_kills_but_does_not_say_who_it_is_still_counts_as_one_the_halt_reached(home, real_stop_containers, monkeypatch, capsys):
    # A docker info past its time limit counted the same as a kill that failed: a halt that killed every container on
    # the only daemon wrote halt_incomplete with none_reached, "no container is known to have stopped", and exited 1.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    boxes = [fake.place("lab-001", "scout") for _ in range(4)]

    def slow():
        raise daemons.DaemonError(f"the Docker daemon test at {TEST_HOST} did not answer: docker info did not finish in 5 seconds")

    monkeypatch.setattr(fake, "identity", slow)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert kinds()[-1] == "halt" and "INCOMPLETE" not in capsys.readouterr().err
    (row,) = audit.read("lab-001")[-1]["data"]["daemons"]
    assert row["reached"] is False and row["answered"] is True and sorted(row["killed"]) == sorted(b.id for b in boxes)
    assert "docker info did not finish" in row["error"]
    # Work recorded on that daemon cannot be matched to it without its id, so it stays open and the halt says why.
    start = started("test", TEST_HOST, "test-daemon")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    gap = audit.read("lab-001")[-1]["data"]
    assert gap["none_reached"] is False and "no container is known to have stopped" not in gap["reason"] and gap["daemons"][0]["entries"] == [start["seq"]]


def test_a_second_sweep_that_cannot_say_who_its_daemon_is_still_confirms_its_kills(home, real_stop_containers, monkeypatch):
    # The merge kept the first sweep's unconfirmed ids whenever the second sweep was not reached, even when only its
    # docker info failed and its kill took them, so an id stood in both killed and unconfirmed and the chain said it
    # was "still listed after the halt's kill".
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    box = fake.place("lab-001", "scout")
    kill, identity, sweeps = fake.kill, fake.identity, []

    def first_kill_unconfirmed(engagement, lane=None):
        sweeps.append(lane)
        if len(sweeps) == 1:
            raise daemons.UnconfirmedError(f"the Docker daemon test at {TEST_HOST} did not kill {box.id}: permission denied", [], [box.id])
        return kill(engagement, lane)

    def second_identity_slow():
        if sweeps:
            raise daemons.DaemonError(f"the Docker daemon test at {TEST_HOST} did not answer: docker info did not finish in 5 seconds")
        return identity()

    monkeypatch.setattr(fake, "kill", first_kill_unconfirmed)
    monkeypatch.setattr(fake, "identity", second_identity_slow)
    doc = audit.halt("lab-001", "drill", "tester")
    (row,) = doc["daemons"]
    assert box.state == "killed" and row["killed"] == [box.id] and "unconfirmed" not in row
    assert doc["incomplete"] == [] and kinds()[-1] == "halt"


# --- A lane stop, a kill nobody confirmed, and drops that cannot hold the kill back ---
# Each test below failed before its fix, except where it says it is a pin.


def test_a_lane_stop_on_a_daemon_that_killed_but_did_not_say_who_it_is_records_no_kill_error(home, real_stop_containers, monkeypatch):
    # stop_containers built its errors from `reached`, so a daemon whose docker info ran late but whose kills were
    # confirmed went into the lane_stopped entry's kill_error as a daemon the kill did not reach.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    boxes = [fake.place("lab-001", "scout") for _ in range(2)]

    def slow():
        raise daemons.DaemonError(f"the Docker daemon test at {TEST_HOST} did not answer: docker info did not finish in 5 seconds")

    identity = fake.identity
    monkeypatch.setattr(fake, "identity", slow)
    killed = audit.stop_containers("lab-001", "scout")
    assert sorted(killed) == sorted(b.id for b in boxes) and killed.errors == []
    # A daemon whose kill was not confirmed is still named.
    monkeypatch.setattr(fake, "identity", identity)
    denied = f"the Docker daemon test at {TEST_HOST} did not kill 0123456789ab: permission denied"
    monkeypatch.setattr(fake, "kill", lambda engagement, lane=None: (_ for _ in ()).throw(daemons.UnconfirmedError(denied, [], ["0123456789ab"])))
    assert audit.stop_containers("lab-001", "scout").errors == [denied]


def test_a_call_whose_container_may_still_run_keeps_its_start_open(home):
    # A `call` or `osint_query` entry naming its start closed it whatever it said, so a timeout kill nobody confirmed
    # closed the start, and no later halt dialled that daemon or reported it unreached.
    re = {"name": "knight-re", "host": RE, "id": "re-1"}

    def e(seq, kind, **data):
        return {"seq": seq, "kind": kind, "data": data}

    entries = [e(0, "call_started", daemon=re), e(1, "call_started", daemon=re), e(2, "call", start_entry=0, unstopped=True), e(3, "osint_query", start_entry=1, unstopped=True)]
    assert [w["seq"] for w in audit.open_starts(entries)] == [0, 1]
    # The next halt that reaches the daemon closes them, as for any open start.
    assert audit.open_starts([*entries, e(4, "halt", daemons=[{"name": "knight-re", "host": RE, "reached": True, "id": "re-1"}])]) == []


@pytest.mark.parametrize("step", ["running", "failure"])
def test_the_halts_docker_ps_kill_and_exec_reach_the_command_line_with_their_time_limit(monkeypatch, step):
    # A pin: the halt's docker ps, kill and exec went through subprocess.run with PS_SECONDS at first, and go through
    # the bounded reader now, where no test read the limit; one that dropped it left each sweep thread stuck.
    import dockerinfo

    procs = []

    def popen(cmd, **kwargs):
        proc = dockerinfo.Process(list(cmd), b"", b"", 0, True)
        procs.append(proc)
        return proc

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", popen)
    if step == "running":
        with pytest.raises(daemons.DaemonError, match=rf"^the Docker daemon test at {TEST_HOST} did not answer: docker ps did not finish in 10 seconds$"):
            daemons.running(conftest.TEST_DAEMON, "--filter", "label=knight.engagement=lab-001")
    else:
        assert daemons.failure(conftest.TEST_DAEMON, "kill", "--", "0123456789ab") == "docker kill did not finish in 10 seconds"
    assert [p.waited for p in procs] == [daemons.PS_SECONDS]


def slow_exec(docker, delay, stalled=()):
    """The fake docker command line, with each docker exec taking `delay` seconds and each one at a guard in `stalled` 2 seconds.

    Returns the Popen stand in and the moments the first docker kill and the last docker exec were sent.
    """
    real, seen = docker.popen, {}

    def popen(cmd, **kwargs):
        sub = dockerargv.sub(cmd)
        if sub == "exec":
            time.sleep(2 if dockerargv.args(cmd)[1] in stalled else delay)
            seen["exec"] = time.monotonic()
        if sub == "kill":
            seen.setdefault("kill", time.monotonic())
        return real(cmd, **kwargs)

    return popen, seen


def test_a_halt_starts_its_kill_within_the_drops_time_however_many_guards_there_are(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # Every listed guard was told to drop one docker exec at a time before any kill. Five 32 worker batches put 160
    # guards on Docker Desktop; at a few tenths of a second an exec, the first kill came only after the sweep's own
    # deadline. The drops run side by side now, under a time of their own, and the kill follows them.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    guards = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}", role="guard") for n in range(160)]
    tools = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}") for n in range(160)]
    monkeypatch.setattr(guard, "DROP_SECONDS", 3.0, raising=False)
    popen, seen = slow_exec(docker, 0.05)
    monkeypatch.setattr(subprocess, "Popen", popen)
    began = time.monotonic()
    doc = audit.halt("lab-001", "drill", "tester")
    assert seen["kill"] - began < 3.5, f"the first docker kill came {seen['kill'] - began:.1f} seconds into the halt"
    assert sorted(doc["guards_dropped"]) == sorted(guards) and engine.running == {} and doc["incomplete"] == []
    assert sorted(engine.killed) == sorted(guards + tools)


def test_guards_whose_drop_stalls_never_hold_the_kill_back(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # Each stalled exec held the sequential loop for its own time limit, so a few guards whose exec stalled pushed the
    # kill on that daemon past the sweep's deadline. Past the drops' time the kill goes ahead, and the guards not
    # answered are said, never counted as dropped; the kill takes them with the rest.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    guards = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}", role="guard") for n in range(4)]
    tools = [engine.start(engagement="lab-001", lane="scout", run=f"r{n}") for n in range(4)]
    monkeypatch.setattr(guard, "DROP_SECONDS", 0.5, raising=False)
    popen, seen = slow_exec(docker, 0.0, stalled=guards[:2])
    monkeypatch.setattr(subprocess, "Popen", popen)
    began = time.monotonic()
    doc = audit.halt("lab-001", "drill", "tester")
    assert seen["kill"] - began < 1.5, f"the first docker kill came {seen['kill'] - began:.1f} seconds into the halt"
    assert sorted(doc["guards_dropped"]) == sorted(guards[2:]) and engine.running == {} and sorted(engine.killed) == sorted(guards + tools)
    (row,) = doc["daemons"]
    assert row["reached"] is False and "did not answer the drop of 2 guards within 0.5 seconds" in row["error"]


# --- A halt file that cannot be written, and created containers ------------------------
# Each test below failed before its fix.


def test_a_full_disk_does_not_stop_the_halt_sweeping(home, real_stop_containers, monkeypatch, capsys):
    # A full disk failed the halt file write with OSError before any sweep, so `knight halt` ended in an error and
    # every container ran on. The sweep runs anyway; the halt exits 1 and says new calls are not refused.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")

    def full(path, data):
        raise OSError(errno.ENOSPC, "No space left on device", str(path))

    monkeypatch.setattr(audit.paths, "replace_private", full)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert here.state == there.state == "killed" and not audit.halted("lab-001")
    err = capsys.readouterr().err
    assert "INCOMPLETE: the halt file could not be written" in err and "No space left on device" in err and "new calls are not refused" in err
    assert "New calls are refused" not in err
    halt, gap = audit.read("lab-001")[-2:]
    assert halt["kind"] == "halt" and halt["data"]["containers_killed"] and gap["kind"] == "halt_incomplete"
    assert "the halt file could not be written" in gap["data"]["reason"] and "new calls are not refused" in gap["data"]["reason"]


def test_a_halt_removes_created_containers(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # docker ps -q lists running containers alone, so a container docker run had made and not yet started (the
    # created state) was never found: it started after the halt and ran on. A halt now lists the created ones with
    # -a and a status filter after its kill and removes them with docker rm -f; another engagement's stay.
    engine = dockercli.Engine(TEST_HOST, "test-daemon")
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    running = engine.start(engagement="lab-001", lane="scout", run="r1")
    made = engine.create(engagement="lab-001", lane="scout", run="r2")
    other = engine.create(engagement="lab-002", lane="scout", run="r3")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert engine.running == {} and list(engine.created) == [other] and engine.removed == [made]
    removes = [dockerargv.args(c) for c in docker.argvs if dockerargv.sub(c) == "rm"]
    assert removes == [["rm", "-f", "--", made]]
    halt = audit.read("lab-001")[-1]
    assert halt["kind"] == "halt" and halt["data"]["containers_killed"] == [running, made]
    (row,) = halt["data"]["daemons"]
    assert row["reached"] is True and row["killed"] == [running, made]


def test_a_created_container_the_daemon_will_not_remove_leaves_the_halt_incomplete(home, real_stop_containers, monkeypatch, capsys):
    # A created container whose removal failed may still start; the halt says so and exits 1.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    box = fake.place("lab-001", "scout", state="created")
    fake.rm_fails = "Error response from daemon: permission denied"
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert box.state == "created"
    halt, gap = audit.read("lab-001")[-2:]
    (row,) = halt["data"]["daemons"]
    assert row["reached"] is False and row["unconfirmed"] == [box.id] and "permission denied" in row["error"]
    assert gap["kind"] == "halt_incomplete" and box.id in gap["data"]["reason"]
    assert "INCOMPLETE: " in capsys.readouterr().err


# --- Each daemon runs its own second sweep ------------------------------------------------
# Each test below failed before its fix, except where it says it is a pin.


def test_a_stalled_daemon_does_not_delay_another_daemons_second_sweep(home, real_stop_containers, monkeypatch):
    # The halt ran its second sweep only once the first had joined every daemon, so one daemon that stalled held the
    # second sweep on every other daemon until SWEEP_SECONDS. Each daemon's thread now runs its own second pass
    # SECOND_SWEEP_SECONDS after its first.
    desktop, re = two_daemons(monkeypatch)
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0.2)
    monkeypatch.setattr(audit, "SWEEP_SECONDS", 3.0)
    release = threading.Event()
    monkeypatch.setattr(re, "kill", lambda engagement, lane=None: release.wait(10) and [])
    kills, kill = [], desktop.kill
    monkeypatch.setattr(desktop, "kill", lambda engagement, lane=None: kills.append(time.monotonic()) or kill(engagement, lane))
    here = desktop.place("lab-001", "scout")
    try:
        doc = audit.halt("lab-001", "drill", "tester")
    finally:
        release.set()
    assert here.state == "killed" and len(kills) == 2
    gap = kills[1] - kills[0]
    assert 0.2 <= gap < 1.5, f"the lanes daemon's second sweep came {gap:.1f} seconds after its first"
    rows = {r["host"]: r for r in doc["daemons"]}
    assert rows[DESKTOP]["reached"] is True and rows[RE]["reached"] is False
    assert rows[RE]["error"] == f"the Docker daemon knight-re at {RE} did not finish its sweep in 3 seconds"


def test_a_timed_out_identity_check_skips_that_daemons_second_pass(home, real_stop_containers, monkeypatch, capsys):
    # A daemon that does not say who it is in time is slow or stalled, so its second
    # pass is skipped. Its first pass still tries every step, its row is not reached, and the halt is incomplete and
    # exits 1, even with no recorded work there, since what started on it after the first pass was never looked for.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")

    def slow():
        raise daemons.DaemonTimeout(f"the Docker daemon desktop-linux at {DESKTOP} did not answer: docker info did not finish in 5 seconds")

    monkeypatch.setattr(desktop, "identity", slow)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert here.state == there.state == "killed"
    assert [e[0] for e in desktop.events if e[0] != "start"] == ["drop_guards", "kill", "remove_created"]
    assert [e[0] for e in re.events if e[0] != "start"] == ["kill", "remove_created"] * 2
    halt, gap = audit.read("lab-001")[-2:]
    rows = {r["host"]: r for r in halt["data"]["daemons"]}
    assert rows[DESKTOP]["reached"] is False and rows[DESKTOP]["killed"] == [here.id] and "docker info did not finish" in rows[DESKTOP]["error"]
    assert rows[RE]["reached"] is True
    assert gap["kind"] == "halt_incomplete" and f"the Docker daemon desktop-linux at {DESKTOP} did not say who it is in time, so its second sweep was skipped" in gap["data"]["reason"]
    assert "INCOMPLETE: " in capsys.readouterr().err


def test_a_docker_info_past_its_time_limit_is_a_daemon_timeout(real_identity, monkeypatch):
    # The timeout is its own kind, so the sweep can tell a daemon too slow to answer from one that answered wrong.
    import dockerinfo

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kwargs: dockerinfo.Process(list(cmd), b"", b"", 0, True))
    with pytest.raises(daemons.DaemonTimeout, match=r"did not answer: docker info did not finish in 5 seconds$"):
        container.Docker(conftest.TEST_DAEMON).identity()


def test_a_daemon_named_only_by_the_chain_reread_is_still_swept(home, real_stop_containers, monkeypatch):
    # A pin: a call that passed the gate just before the halt file landed can write its start, on a daemon no earlier
    # read named, while the first sweep runs. The halt reads the chain again and sweeps that daemon too.
    desktop, re = two_daemons(monkeypatch, re_configured=False)
    there = re.place("lab-001", "re")
    kill = desktop.kill

    def kill_and_start(engagement, lane=None):
        if not [e for e in audit.read("lab-001") if e["kind"] == "call_started"]:
            started("knight-re", RE, "re-1")
        return kill(engagement, lane)

    monkeypatch.setattr(desktop, "kill", kill_and_start)
    doc = audit.halt("lab-001", "drill", "tester")
    assert there.state == "killed" and doc["incomplete"] == []
    assert [(r["host"], r["reached"]) for r in doc["daemons"]] == [(DESKTOP, True), (RE, True)]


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
    # The tool itself, not the first labelled container, which is now the name lookup's guard.
    for _ in range(300):
        if livelab.tool_running(eng):
            break
        time.sleep(0.2)
    time.sleep(2)  # let the scan itself start
    started = time.monotonic()
    audit.halt(eng, "drill", "test")
    livelab.wait_stopped(eng, started, seconds=5)
    worker.join(30)
    assert out["result"].status == "halted"
    assert audit.verify(audit.chain_path(eng)) >= 2


@pytest.mark.parametrize(("line", "expected"), [("[]", "is not an entry"), ("5", "is not an entry"), ('{"seq": false}', "has seq False"), ('{"seq": 0.0}', "has seq 0.0")])
def test_a_chain_line_that_is_not_an_entry_is_refused(line, expected):
    with pytest.raises(audit.AuditError, match=expected):
        audit.verified_entries(line + "\n")


def test_read_text_takes_a_shared_lock(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    audit.append("lab-001", "note", {})
    ops = []
    real = fcntl.flock
    monkeypatch.setattr(audit.fcntl, "flock", lambda fh, op: ops.append(op) or real(fh, op))
    assert audit.read_text("lab-001")
    # Shared, and tried without blocking so the wait has a deadline.
    assert fcntl.LOCK_SH | fcntl.LOCK_NB in ops and not any(op & fcntl.LOCK_EX for op in ops)
    assert audit.read_text("other") is None


# --- knight audit repair cuts a torn tail under a signed statement --------------------
# Each test below failed before its change: nothing could cut a torn tail, so it refused every later write until a
# new engagement id, and knight audit show raised JSONDecodeError on it.

TORN = b'{"seq": 4, "kind": "ca'


def tear(path, fragment=TORN):
    with path.open("ab") as fh:
        fh.write(fragment)
    return path.read_bytes()


def signed_lab(tmp_path, keys):
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    return lab


def enrolled_lab(tmp_path, keys, auth):
    """The lab scope with one passkey approver, signed with the key file and the passkey."""
    lab = tmp_path / "enrolled.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.add_approver(lab, auth.approver("laptop"))
    scope.sign(lab, keys[0], auth.signer())
    return lab


def repair_args(lab, keys, *extra):
    return ["audit", "repair", "lab-001", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def hand_chain(path, marks):
    """A chain written by hand whose entry i carries "sync": "full" only when marks[i]; older writers wrote none."""
    prev, lines = audit.GENESIS, []
    for seq, marked in enumerate(marks):
        entry = {"seq": seq, "time": "2026-10-28T00:00:00.000000Z", "engagement": "lab-001", "kind": "call", "prev": prev, "data": {"n": seq}}
        if marked:
            entry["sync"] = "full"
        entry["hash"] = audit._digest(entry)
        prev = entry["hash"]
        lines.append(json.dumps(entry, sort_keys=True))
    path.write_text("\n".join(lines) + "\n")


def test_repair_cuts_a_torn_tail_signed_and_records_it(chain, keys, tmp_path, capsys):
    lab = signed_lab(tmp_path, keys)
    head = audit.entries("lab-001")[-1]
    tear(chain)
    assert cli.main(repair_args(lab, keys)) == 0
    assert f"cut the torn tail of the audit chain of lab-001 after entry 3: {len(TORN)} bytes, signed with the key file" in capsys.readouterr().out
    assert audit.verify(chain) == 5
    entry = audit.entries("lab-001")[-1]
    data = entry["data"]
    assert entry["kind"] == "chain_repair" and entry["sync"] == "full" and entry["prev"] == head["hash"]
    assert data["head"] == {"seq": 3, "hash": head["hash"]} and data["operator"] == "operator-1"
    assert data["length"] == len(TORN) and data["sha256"] == hashlib.sha256(TORN).hexdigest()
    assert data["signer"]["kind"] == "ed25519" and len(data["signer"]["signature_sha256"]) == 64 and "passkey" not in data
    # The statement the operator signed names this engagement, the head the fragment hung from and the fragment.
    scope._public_key(keys[1]).verify(bytes.fromhex(data["signature"]), data["statement"].encode())
    said = json.loads(data["statement"])
    assert said["engagement"] == "lab-001" and said["repair"] == "torn_tail" and said["head"] == data["head"]
    assert said["fragment"] == {"length": len(TORN), "sha256": hashlib.sha256(TORN).hexdigest()}
    # The chain takes writes again.
    audit.append("lab-001", "call", {"n": 5})
    assert audit.verify(chain) == 6


def test_repair_takes_a_chain_whose_older_entries_carry_no_marker(home, keys, tmp_path):
    # A chain an older Knight began and this one writes on: every entry from the first marked one on is marked.
    path = audit.chain_path("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    hand_chain(path, [False, False, True, True])
    tear(path)
    entry = audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=scope.verify(signed_lab(tmp_path, keys), keys[1]))
    assert entry["seq"] == 4 and audit.verify(path) == 5


def _edited(chain, keys, tmp_path, monkeypatch):
    lines = _lines(chain)
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    chain.write_text("\n".join(lines) + "\n")
    return "the chain before its torn tail does not verify (entry 1 was changed after it was written)", None


def _missing(chain, keys, tmp_path, monkeypatch):
    lines = _lines(chain)
    del lines[1]
    chain.write_text("\n".join(lines) + "\n")
    return "the chain before its torn tail does not verify (line 2 has seq 2, expected 1)", None


def _parses(chain, keys, tmp_path, monkeypatch):
    tear(chain, b'{"seq": 4}')
    return "its last line parses as JSON though it has no newline", None


def _unmarked(chain, keys, tmp_path, monkeypatch):
    hand_chain(chain, [False] * 4)
    return 'entry 3, the last before the torn tail, carries no "sync": "full"', None


def _mixed(chain, keys, tmp_path, monkeypatch):
    hand_chain(chain, [True, False, True, True])
    return 'entry 1 carries no "sync": "full" though entry 0 before it does', None


def _alone(chain, keys, tmp_path, monkeypatch):
    chain.write_bytes(b"")
    return "no entry before the torn tail", None


def _changed(chain, keys, tmp_path, monkeypatch):
    from knight import passkey

    real, swapped = passkey.check_document, chain.read_bytes() + TORN.replace(b"ca", b"xx")

    def swap(*args, **kwargs):
        chain.write_bytes(swapped)
        return real(*args, **kwargs)

    monkeypatch.setattr(passkey, "check_document", swap)
    return "the torn tail changed while this repair was signed", swapped


def _unsigned(chain, keys, tmp_path, monkeypatch):
    scope.signature_path(tmp_path / "lab.yaml").unlink()
    return "no readable signature", None


def _wrong_key(chain, keys, tmp_path, monkeypatch):
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    return "the private key does not match the operator's public key", ("--key", str(other_private))


REPAIR_REFUSALS = {
    "an edited entry": _edited,
    "a missing line": _missing,
    "a fragment that parses": _parses,
    "an unmarked tail": _unmarked,
    "a mixed tail": _mixed,
    "nothing before the fragment": _alone,
    "a changed fragment": _changed,
    "an unsigned scope": _unsigned,
    "a wrong key": _wrong_key,
}


@pytest.mark.parametrize("case", REPAIR_REFUSALS)
def test_repair_refuses(chain, keys, tmp_path, monkeypatch, capsys, case):
    lab = signed_lab(tmp_path, keys)
    said, extra = REPAIR_REFUSALS[case](chain, keys, tmp_path, monkeypatch)
    if case != "a fragment that parses":
        tear(chain)
    before = chain.read_bytes()
    args = repair_args(lab, keys)
    if isinstance(extra, tuple):
        args[args.index("--key") : args.index("--key") + 2] = extra
    assert cli.main(args) == 2
    assert said in capsys.readouterr().err
    # Nothing is cut and nothing is written.
    assert chain.read_bytes() == (extra if isinstance(extra, bytes) else before)


def test_repair_with_pinned_approvers_and_only_the_key_file_is_refused(chain, keys, tmp_path, monkeypatch, capsys):
    from knight import authenticator, passkey

    lab = enrolled_lab(tmp_path, keys, SoftAuthenticator())
    verified = scope.verify(lab, keys[1])
    before = tear(chain)

    def no_authenticator(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("no authenticator answered")

        return sign

    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(repair_args(lab, keys)) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main(repair_args(lab, keys, "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to repair a torn chain tail"):
        audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert chain.read_bytes() == before


def test_a_repair_cannot_be_replayed_on_another_tail(chain, keys, tmp_path, monkeypatch, capsys):
    from knight import authenticator

    # The clock is held still, so the two statements differ only in the head and the fragment they name.
    monkeypatch.setattr(audit, "_now", lambda: "2026-10-29T00:00:00.000000Z")
    owner = SoftAuthenticator()
    lab = enrolled_lab(tmp_path, keys, owner)
    scope.verify(lab, keys[1])
    made = []

    def keep(method):
        def sign(document, approvers, summary):
            made.append(owner.signer()(document, approvers, summary))
            return made[-1]

        return sign

    monkeypatch.setattr(authenticator, "signer", keep)
    tear(chain)
    assert cli.main(repair_args(lab, keys)) == 0
    assert "signed with passkey laptop" in capsys.readouterr().out
    (first,) = [e for e in audit.entries("lab-001") if e["kind"] == "chain_repair"]
    # The signer is kept, the assertion never is: the chain holds its digest only.
    assert first["data"]["signer"]["kind"] == "webauthn" and "passkey" not in first["data"] and "authenticator_data" not in json.dumps(first["data"])
    # The same fragment torn again on a later head gets the first assertion back: it was made over the first head.
    audit.append("lab-001", "call", {"n": 9})
    before = tear(chain)
    monkeypatch.setattr(authenticator, "signer", lambda method: lambda document, approvers, summary: made[0])
    assert cli.main(repair_args(lab, keys)) == 2
    assert "challenge does not match" in capsys.readouterr().err
    assert chain.read_bytes() == before


def test_a_crash_between_the_cut_and_the_record_leaves_a_chain_that_verifies(chain, keys, tmp_path, monkeypatch, capsys):
    lab = signed_lab(tmp_path, keys)
    before = chain.read_bytes()
    tear(chain)

    def crash(fd, line, length, folder):
        raise OSError(errno.EIO, "the machine lost power")

    real = audit._write_entry
    monkeypatch.setattr(audit, "_write_entry", crash)
    with pytest.raises(OSError, match="lost power"):
        audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=scope.verify(lab, keys[1]))
    monkeypatch.setattr(audit, "_write_entry", real)
    # The cut landed and the record did not: the chain verifies, and the signed statement is all that was lost.
    assert chain.read_bytes() == before and audit.verify(chain) == 4
    # A second run finds no torn tail and says so; it makes up no record of a cut it did not make.
    assert cli.main(repair_args(lab, keys)) == 2
    assert "the audit chain of 'lab-001' has no torn tail" in capsys.readouterr().err
    assert chain.read_bytes() == before
    audit.append("lab-001", "call", {"n": 4})
    assert audit.verify(chain) == 5


def test_audit_show_reads_a_chain_with_a_torn_tail(chain, capsys):
    tear(chain)
    assert cli.main(["audit", "show", "lab-001"]) == 1
    out, err = capsys.readouterr()
    assert [line.split()[0] for line in out.splitlines()] == ["0", "1", "2", "3"]
    assert f"the chain's last line, line 5, is cut short: {len(TORN)} bytes with no newline" in err
    assert "knight audit repair" in err


def test_a_scope_verify_on_a_torn_tail_records_nothing_and_refuses_a_record_it_needs(chain, keys, tmp_path):
    # knight audit repair verifies its scope on the torn chain. The passkey settings record read the whole chain, so a
    # scope with approvers was refused on the fragment before any repair could run. The record now reads the entries
    # before an unterminated last line; a record it must write still meets append's refusal.
    lab = enrolled_lab(tmp_path, keys, SoftAuthenticator())
    before = tear(chain)
    with pytest.raises(scope.ScopeError, match="is cut short"):
        scope.verify(lab, keys[1])
    assert chain.read_bytes() == before
    chain.write_bytes(before[: -len(TORN)])
    scope.verify(lab, keys[1])
    before = tear(chain)
    assert scope.verify(lab, keys[1])["engagement"] == "lab-001" and chain.read_bytes() == before


def test_audit_show_and_verify_list_a_tool_set_entry(home, capsys):
    # GA-305a: the chain's `tool_set` entry is listed by `knight audit show` and counted by `knight audit verify`.
    from knight import supply

    audit.append("lab-001", "halt", {"reason": "drill"})
    entry = supply.record_tool_set("lab-001")
    assert entry is not None and entry["seq"] == 1
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert "2 entries" in capsys.readouterr().out
    assert cli.main(["audit", "show", "lab-001"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2 and lines[1].split()[0] == "1" and lines[1].split()[2] == supply.TOOL_SET


# --- the chain lock's sidecar -----------------------------------------------------------
# The holder of a chain's exclusive lock names itself in $KNIGHT_HOME/run/locks/<engagement>.json while it holds it,
# so a LockTimeout can say which process held the chain, by its pid and one word from a fixed vocabulary.

CANARY = "canary.lab.test"


def sidecar(home, engagement="lab-001"):
    return home / "run" / "locks" / f"{engagement}.json"


def holding(start, gate):
    """A check or a step that runs under the chain's lock: it says it got there, then waits for the test to let go."""
    def hold(*args):
        start.set()
        assert gate.wait(5), "the test never let the holder go"
        return None
    return hold


def timed_out(fn):
    ended, value, _ = in_thread(fn)
    assert ended, "still waiting for the chain lock after 5 seconds"
    assert isinstance(value, audit.LockTimeout), value
    return str(value)


def test_a_lock_timeout_names_the_holder_pid_and_what(chain, home, keys, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2)
    # append: its check runs under the lock, after the sidecar is written.
    start, gate = threading.Event(), threading.Event()
    worker = threading.Thread(target=lambda: audit.append("lab-001", "call", {"n": 4}, check=holding(start, gate)), daemon=True)
    worker.start()
    try:
        assert start.wait(5)
        record = json.loads(sidecar(home).read_text())
        assert sorted(record) == ["pid", "started", "v", "what"] and record["pid"] == os.getpid() and record["what"] == "append"
        for said in (timed_out(lambda: audit.append("lab-001", "call", {"n": 5})), timed_out(lambda: audit.read_text("lab-001"))):
            assert "still locked by another writer" in said and f"the lock's holder is process {os.getpid()} (append)" in said
    finally:
        gate.set()
        worker.join(5)
    assert not sidecar(home).exists() and audit.verify(chain) == 5
    # repair: the second read of the torn tail runs under the lock, after the sidecar is written.
    lab = signed_lab(tmp_path, keys)
    tear(chain)
    real, calls = audit._torn_tail, []
    start, gate = threading.Event(), threading.Event()

    def torn(engagement, data):
        calls.append(engagement)
        if len(calls) == 2:
            holding(start, gate)()
        return real(engagement, data)

    monkeypatch.setattr(audit, "_torn_tail", torn)
    worker = threading.Thread(target=lambda: cli.main(repair_args(lab, keys)), daemon=True)
    worker.start()
    try:
        assert start.wait(5)
        assert json.loads(sidecar(home).read_text())["what"] == "repair"
        assert f"the lock's holder is process {os.getpid()} (repair)" in timed_out(lambda: audit.append("lab-001", "call", {"n": 6}))
    finally:
        gate.set()
        worker.join(5)
    assert not sidecar(home).exists() and audit.verify(chain) == 6 and audit.read("lab-001")[-1]["kind"] == "chain_repair"


def test_a_timeout_with_no_sidecar_or_a_dead_pid_says_unknown(chain, home, monkeypatch):
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2)
    gone = subprocess.Popen([shutil.which("true") or "/usr/bin/true"])
    gone.wait()
    holder = hold_chain_lock()
    try:
        said = timed_out(lambda: audit.append("lab-001", "call", {"n": 4}))
        assert "the lock's holder is unknown" in said and "process" not in said
        sidecar(home).parent.mkdir(parents=True, exist_ok=True)
        sidecar(home).write_text(json.dumps({"v": 1, "pid": gone.pid, "started": None, "what": "append"}))
        said = timed_out(lambda: audit.append("lab-001", "call", {"n": 4}))
        assert "the lock's holder is unknown" in said and str(gone.pid) not in said
    finally:
        let_go(holder)
    assert audit.verify(chain) == 4


def _fifo(path):
    os.mkfifo(path)


def _link(path):
    target = path.parent / "elsewhere.json"
    target.write_text(json.dumps({"v": 1, "pid": os.getpid(), "started": None, "what": "append"}))
    path.symlink_to(target)


@pytest.mark.parametrize("forged", [
    {"v": 1, "pid": os.getpid(), "started": None, "what": CANARY},
    {"v": 1, "pid": os.getpid(), "started": None, "what": "\x1b[31mappend"},
    {"v": 1, "pid": os.getpid(), "started": None, "what": "append", "note": CANARY},
    {"v": 1, "pid": os.getpid(), "started": None},
    {"v": 2, "pid": os.getpid(), "started": None, "what": "append"},
    {"v": 1, "pid": str(os.getpid()), "started": None, "what": "append"},
    {"v": 1, "pid": True, "started": None, "what": "append"},
    {"v": 1, "pid": 0, "started": None, "what": "append"},
    {"v": 1, "pid": -1, "started": None, "what": "append"},
    {"v": 1, "pid": 2**80, "started": None, "what": "append"},
    {"v": 1, "pid": os.getpid(), "started": CANARY, "what": "append"},
    [CANARY],
    "x" * 5000,
    b"\xff\xfe" + CANARY.encode(),
    _fifo,
    _link,
])
def test_a_forged_sidecar_is_not_trusted_for_more_than_a_pid_and_a_vocabulary_word(chain, home, monkeypatch, forged):
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2)
    path = sidecar(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    if callable(forged):
        forged(path)
    elif isinstance(forged, bytes):
        path.write_bytes(forged)
    else:
        path.write_text(forged if isinstance(forged, str) else json.dumps(forged))
    holder = hold_chain_lock()
    try:
        said = timed_out(lambda: audit.append("lab-001", "call", {"n": 4}))
    finally:
        let_go(holder)
    assert "the lock's holder is unknown" in said and CANARY not in said and "\x1b" not in said
    # A sidecar that passes every check names its pid and its word, and nothing else the file holds.
    path.unlink()
    path.write_text(json.dumps({"v": 1, "pid": os.getpid(), "started": 1.5, "what": "repair"}))
    holder = hold_chain_lock()
    try:
        said = timed_out(lambda: audit.append("lab-001", "call", {"n": 4}))
    finally:
        let_go(holder)
    assert f"the lock's holder is process {os.getpid()} (repair)" in said and "1.5" not in said
    assert audit.verify(chain) == 4


def test_a_failed_sidecar_write_never_fails_an_append(chain, home, monkeypatch):
    from knight import paths

    real = paths.replace_volatile
    tried = []

    def refuse(cause):
        def replace(path, data):
            tried.append(path)
            raise cause
        return replace

    # A write the system refuses, and any other exception the write raises.
    for n, cause in enumerate((OSError(errno.ENOSPC, "No space left on device"), RuntimeError("boom")), start=4):
        monkeypatch.setattr(paths, "replace_volatile", refuse(cause))
        assert audit.append("lab-001", "call", {"n": n})["seq"] == n
        assert tried[-1] == sidecar(home) and not sidecar(home).exists()
    monkeypatch.setattr(paths, "replace_volatile", real)
    # A remove that fails leaves a sidecar, and the append still lands.
    locks = sidecar(home).parent

    def shut(entries):
        locks.chmod(0o500)
        return None

    locks.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        assert audit.append("lab-001", "call", {"n": 6}, check=shut)["seq"] == 6
    finally:
        locks.chmod(0o700)
    assert sidecar(home).exists() and audit.verify(chain) == 7


def test_the_chain_bytes_and_hashes_are_identical_with_and_without_sidecars(home, tmp_path, monkeypatch, idle_daemons):
    from knight import paths

    monkeypatch.setattr(audit, "_now", lambda: "2026-11-06T00:00:00.000000Z")
    real = paths.replace_volatile
    written: list[tuple[str, dict]] = []

    def watch(path, data):
        if path.parent.name == "locks":
            written.append((path.name, json.loads(data)))
        return real(path, data)

    def refuse(path, data):
        if path.parent.name == "locks":
            raise OSError(errno.EACCES, "Permission denied")
        return real(path, data)

    def write(home, replace):
        monkeypatch.setenv("KNIGHT_HOME", str(home))
        monkeypatch.setattr(paths, "replace_volatile", replace)
        seen = []
        for i in range(3):
            audit.append("lab-001", "call", {"n": i}, check=lambda entries: seen.append(sidecar(home).exists()))
        audit.append("lab-001", "call", {"n": 3})
        audit.read_text("lab-001")
        audit.entries("lab-001")
        return audit.chain_path("lab-001").read_bytes(), seen

    with_bytes, with_seen = write(tmp_path / "with", watch)
    without_bytes, without_seen = write(tmp_path / "without", refuse)
    assert with_bytes == without_bytes and audit.verify(tmp_path / "with" / "audit" / "lab-001.jsonl") == 4
    assert [json.loads(line)["hash"] for line in with_bytes.splitlines()] == [json.loads(line)["hash"] for line in without_bytes.splitlines()]
    # Each append held a sidecar while it held the lock, and only the four appends wrote one: the reads wrote none.
    assert with_seen == [True] * 3 and without_seen == [False] * 3
    assert [name for name, _ in written] == ["lab-001.json"] * 4
    assert all(record["what"] == "append" and record["pid"] == os.getpid() for _, record in written)
    assert not sidecar(tmp_path / "with").exists()
    # A halt's appends, which write past a broken tail, write no sidecar and read none.
    monkeypatch.setattr(paths, "replace_volatile", watch)
    audit.halt("lab-001", "drill", "operator-1")
    assert len(written) == 4 and audit.read("lab-001")[-1]["kind"] == "halt"


def test_a_halt_under_a_held_chain_lock_reads_no_sidecar(home, real_stop_containers, monkeypatch, capsys):
    # The halt waits for the chain lock with named=False, so a LockTimeout in a halt neither reads the
    # holder's sidecar nor names a holder, even with a sidecar there that names a live process.
    from knight import observe

    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2, raising=False)
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    audit.append("lab-001", "call", {"n": 0})
    held = observe.hold_chain("lab-001", "append")
    assert held is not None and observe.chain_holder("lab-001") is not None
    read: list[object] = []
    real_holder, real_read = observe.chain_holder, observe._read_record
    monkeypatch.setattr(observe, "chain_holder", lambda *a, **k: (read.append(("chain_holder", a)), real_holder(*a, **k))[1])
    monkeypatch.setattr(observe, "_read_record", lambda *a, **k: (read.append(("_read_record", a)), real_read(*a, **k))[1])
    holder = hold_chain_lock()
    try:
        ended, value, _ = in_thread(lambda: cli.main(["halt", "lab-001", "--reason", "drill"]))
        direct = in_thread(lambda: audit.read_text("lab-001", strict=False))
    finally:
        let_go(holder)
        observe.let_chain(held)
    assert ended and value == 1
    assert here.state == there.state == "killed" and audit.halted("lab-001")
    err = capsys.readouterr().err
    assert "INCOMPLETE: " in err and "lock" in err and "lock's holder" not in err and "holder" not in err
    assert direct[0] and isinstance(direct[1], audit.LockTimeout) and "holder" not in str(direct[1])
    assert read == []
