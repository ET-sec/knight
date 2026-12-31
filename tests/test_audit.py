import ast
import collections
import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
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
import dockerinfo
import fakebackend
from flushes import Flushes
from knight import audit, cli, close, container, daemons, decision, guard, paths, run, scope, signer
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


def test_a_chain_line_that_holds_one_name_twice_breaks_the_chain(home):
    # Failing before the fix: the chain was parsed with json.loads, which keeps the last of two values for one
    # name, so a line holding "kind" twice with the same value hashed as the entry did and verified; another reader of
    # the same line may take the first value. The chain is read as signer.loads reads a signature, a name twice refused.
    entry = audit.append("lab-001", "call", {"n": 0})
    path = audit.chain_path("lab-001")
    line = path.read_text().splitlines()[0]
    twice = '{"kind": "call", ' + line[1:]
    assert json.loads(twice) == entry
    path.write_text(twice + "\n")
    with pytest.raises(audit.AuditError, match="line 1 is not JSON"):
        audit.verify(path)
    with pytest.raises(audit.AuditError, match="line 1 is not JSON"):
        audit.entries("lab-001")
    # An append reads the tail the same way, so nothing is chained onto the line.
    with pytest.raises(audit.AuditError, match="line 1 is not JSON"):
        audit.append("lab-001", "call", {"n": 1})
    assert path.read_text() == twice + "\n"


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


@pytest.mark.parametrize("number", [float("inf"), float("-inf"), float("nan")], ids=["infinity", "minus infinity", "nan"])
@pytest.mark.parametrize("checked", [False, True], ids=["no check", "a check"])
def test_append_refuses_a_number_that_is_not_finite_and_the_chain_stays_readable(chain, number, checked):
    # Failing before the fix: the line was written with the number as Infinity or NaN, which signer.loads refuses,
    # so every later read and append of the chain refused it as not JSON. The entry is refused
    # before anything is written, and the chain reads and takes the next entry.
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="a number that is not finite"):
        audit.append("lab-001", "call", {"took": number}, check=(lambda _chain: None) if checked else None)
    assert chain.read_bytes() == before
    head = audit.entries("lab-001")[-1]
    assert audit.append("lab-001", "call", {"took": 1.5})["seq"] == head["seq"] + 1
    assert audit.entries("lab-001")[-1]["data"] == {"took": 1.5}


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


def test_append_writes_a_lead_entry_and_its_entry_in_one_all_or_none_write(chain, monkeypatch):
    # A call's start writes its token's removed entry just
    # ahead of the start, in one write under one lock (audit.append `lead`), so the two land together or neither does and
    # the chain never holds a removed entry whose start was never written. Nothing exercised `lead`: a mutant that wrote
    # the lead and the entry in two _write_entry calls, breaking all-or-none, survived. This pins the one write.
    lead = [("tool_key", {"op": "removed", "source": "mcp-fuzz--reports", "key_id": "0123456789abcdef"})]
    writes: list[bytes] = []
    ran_after: list[int] = []
    real_write = audit._write_entry

    def spy(fd, line, length, folder):
        writes.append(line)
        return real_write(fd, line, length, folder)

    monkeypatch.setattr(audit, "_write_entry", spy)
    entry = audit.append("lab-001", "call", {"n": 4}, lead=lead, after=lambda: ran_after.append(1))
    # One write holds both entries, so no torn second write can leave the lead without its start; `after` ran once.
    assert len(writes) == 1
    assert b'"op": "removed"' in writes[0] and b'"n": 4' in writes[0]
    assert ran_after == [1]
    # Both are on the chain, the lead just ahead of its entry, and the chain verifies the two together.
    tail = [json.loads(line) for line in chain.read_text().splitlines()[-2:]]
    assert tail[0]["kind"] == "tool_key" and tail[1] == entry and tail[1]["seq"] == tail[0]["seq"] + 1
    assert audit.verify(chain) == 6

    # A write that fails writes neither entry and runs no `after`: the chain is as it was before the append.
    def full(fd, line, length, folder):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(audit, "_write_entry", full)
    stored = chain.read_bytes()
    ran_after.clear()
    with pytest.raises(OSError) as raised:
        audit.append("lab-001", "call", {"n": 5}, lead=lead, after=lambda: ran_after.append(1))
    assert raised.value.errno == errno.ENOSPC
    assert chain.read_bytes() == stored and ran_after == []
    assert audit.verify(chain) == 6


def test_append_passes_a_raise_from_after_through_with_the_entries_written_and_the_lock_free(chain):
    # audit.append's contract says what `after` raises "passes through with the entries written".
    # run.py's own `after` absorbs only ToolKeyError/RecordError and _execute catches only AuditError, so any other
    # exception from `after`, once the start entry is written, escapes with the entry on the chain. Nothing pinned that,
    # nor that the lock is freed so the next append still runs. A plain re-read would not catch an `after` run before the
    # fsync inside _write_entry; raising from `after` and asserting the entry is already on a verifying chain does.
    before = audit.verify(chain)

    def boom() -> None:
        raise RuntimeError("the stand-in after step broke")

    with pytest.raises(RuntimeError, match="the stand-in after step broke"):
        audit.append("lab-001", "call", {"n": 4}, after=boom)
    # The entry is written and the chain verifies: `after` ran after the flushed write, not before it.
    assert audit.verify(chain) == before + 1
    assert audit.read("lab-001")[-1]["data"] == {"n": 4}
    # The lock was released, so a later append still runs on top.
    nxt = audit.append("lab-001", "call", {"n": 5})
    assert nxt["data"] == {"n": 5} and audit.verify(chain) == before + 2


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


def within(seconds, true):
    """Whether `true()` comes to hold within `seconds`, looked at every hundredth of one."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if true():
            return True
        time.sleep(0.01)
    return bool(true())


def halt_beside():
    """Knight halt on a thread of its own: the thread, and what it returned once it has ended."""
    out = []
    worker = threading.Thread(target=lambda: out.append(cli.main(["halt", "lab-001", "--reason", "drill"])), daemon=True)
    worker.start()
    return worker, out


def test_the_first_kill_waits_for_no_chain_lock(home, real_stop_containers, monkeypatch):
    # Failed before its fix: the halt read the chain before any sweep and waited up to LOCK_SECONDS, a whole minute,
    # for its lock, which a process that hangs holds while its tools run on. The test above cuts that wait to 0.2 seconds,
    # so it never showed this. Here the wait is the one Knight ships.
    assert audit.LOCK_SECONDS == 60.0
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    holder = hold_chain_lock()
    try:
        worker, out = halt_beside()
        killed = within(3, lambda: here.state == there.state == "killed")
        waiting, file = worker.is_alive(), audit.halt_path("lab-001").exists()
    finally:
        let_go(holder)
    worker.join(20)
    assert killed, "nothing was killed while the chain's lock was held"
    assert waiting and file, "the halt did not wait for the lock, so this shows nothing"
    # Once the lock is let go the halt ends as any other, its entry in the chain.
    assert out == [0] and audit.read("lab-001")[-1]["kind"] == "halt"


def test_what_starts_while_the_halt_waits_for_the_chain_is_killed_after_it(home, real_stop_containers, monkeypatch, capsys):
    # Both passes of the first sweep can be over long before the lock is let go, by a process that then goes on.
    monkeypatch.setattr(audit, "PROMPT_READ_SECONDS", 0.0, raising=False)
    desktop, _ = two_daemons(monkeypatch)
    here = desktop.place("lab-001", "scout")
    started("desktop-linux", DESKTOP, "desktop-1")
    holder = hold_chain_lock()
    try:
        worker, out = halt_beside()
        assert within(3, lambda: here.state == "killed")
        time.sleep(0.3)  # the second pass, at once in this home, is over too
        late = desktop.place("lab-001", "scout")
    finally:
        let_go(holder)
    worker.join(20)
    assert out == [0] and late.state == "killed"
    assert "Still waiting for the audit chain" in capsys.readouterr().err
    [row] = [r for r in audit.read("lab-001")[-1]["data"]["daemons"] if r["host"] == DESKTOP]
    assert len(row["killed"]) == 2 and row["reached"] is True


def test_a_known_daemon_that_stalls_delays_no_daemon_the_chain_alone_names(home, real_stop_containers, monkeypatch):
    desktop, re = two_daemons(monkeypatch, re_configured=False)
    box = re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    go_on, real = threading.Event(), desktop.identity

    def stalled():
        go_on.wait(20)
        return real()

    monkeypatch.setattr(desktop, "identity", stalled)
    try:
        worker, out = halt_beside()
        killed = within(3, lambda: box.state == "killed")
        waiting = worker.is_alive()
    finally:
        go_on.set()
    worker.join(20)
    assert killed and waiting and out == [0]


def test_with_no_thread_the_first_sweep_still_comes_before_the_chain(home, idle_daemons, monkeypatch):
    events = []
    real_sweep, real_read, real_start = audit.sweep, audit._sweep_entries, threading.Thread.start

    def no_thread(self):
        if self.name == "halt-first-sweep":
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(audit, "sweep", lambda *a, **k: events.append("sweep") or real_sweep(*a, **k))
    monkeypatch.setattr(audit, "_sweep_entries", lambda engagement: events.append("chain") or real_read(engagement))
    monkeypatch.setattr(threading.Thread, "start", no_thread)
    said = audit.halt("lab-001", "drill", "tester")
    assert events[:2] == ["sweep", "chain"] and said["incomplete"] == []


def test_a_sweep_that_raises_never_ends_the_halt(home, idle_daemons, monkeypatch, capsys):
    # A sweep holds itself to raising nothing, and two readers found ways it can. The first one's error came out where the
    # halt asked for the rows and ended it: no second try, no entry, a traceback. It is said now, and the halt goes on.
    audit.append("lab-001", "call", {"n": 1})
    real, calls = audit.sweep, []

    def sweep(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise ValueError("stand-in: the sweep's contract is broken")
        return real(*args, **kwargs)

    monkeypatch.setattr(audit, "sweep", sweep)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert "INCOMPLETE: a sweep ended in an error (ValueError: stand-in: the sweep's contract is broken)" in capsys.readouterr().err
    [halt, note] = audit.read("lab-001")[-2:]
    assert (halt["kind"], note["kind"]) == ("halt", audit.HALT_INCOMPLETE) and "a sweep ended in an error" in note["data"]["reason"]
    # It was swept once more in the main line, and that sweep's daemons are in the entry.
    assert [r["reached"] for r in halt["data"]["daemons"]] == [True] and audit.halted("lab-001")


def test_when_every_sweep_raises_the_halt_still_leaves_its_file_and_its_entry(home, monkeypatch, capsys):
    audit.append("lab-001", "call", {"n": 1})

    def broken(*args, **kwargs):
        raise ValueError("stand-in: the sweep's contract is broken")

    monkeypatch.setattr(audit, "sweep", broken)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert "INCOMPLETE: a sweep ended in an error" in capsys.readouterr().err
    assert audit.halted("lab-001") and kinds()[-2:] == ["halt", audit.HALT_INCOMPLETE]


def test_a_lanes_daemon_that_cannot_be_named_for_any_reason_leaves_the_others_swept(home, real_stop_containers, monkeypatch, capsys):
    # docker context inspect can print bytes that are no text, and only DaemonError and OSError were caught there.
    _, re = two_daemons(monkeypatch)
    box = re.place("lab-001", "re")
    started("knight-re", RE, "re-1")

    def unnameable(path=None):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "stand-in")

    monkeypatch.setattr(daemons, "lanes", unnameable)
    cli.main(["halt", "lab-001", "--reason", "drill"])
    assert box.state == "killed" and "halt" in kinds() and "Traceback" not in capsys.readouterr().err


def no_threads(monkeypatch):
    def refused(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(threading.Thread, "start", refused)


def test_a_machine_with_no_thread_left_still_kills_and_leaves_the_entry(home, real_stop_containers, monkeypatch, capsys):
    # Each alone: one sweep starts a thread for every daemon, and nothing caught a machine that gives
    # none, so the halt killed nothing and left no entry. It works in its own thread then, one daemon after the other.
    desktop, re = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), re.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    no_threads(monkeypatch)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert here.state == there.state == "killed" and kinds()[-1] == "halt" and audit.halted("lab-001")
    # Nothing was waited for, so nothing says so.
    assert "Still waiting" not in capsys.readouterr().err


@pytest.mark.parametrize(("line", "code", "out", "err"), [
    ("echo out; echo err >&2; exit 3", 3, b"out\n", b"err\n"),
    ("exit 0", 0, b"", b""),
    ("head -c 200000 /dev/zero", None, bytes(1000), b""),
])
def test_a_docker_command_of_the_stop_is_read_without_a_thread_as_with_one(monkeypatch, line, code, out, err):
    # The other half of the same find: every docker command is read by two threads, so on such a machine a sweep in the
    # halt's own thread ran and killed nothing. The commands of a stop are read right there then.
    cmd = ["/bin/sh", "-c", line]
    with_threads = daemons.short(cmd, 10, (1000, 1000), None)
    no_threads(monkeypatch)
    alone = daemons.short(cmd, 10, (1000, 1000), None)
    assert (alone.stdout, alone.stderr) == (out, err) == (with_threads.stdout, with_threads.stderr)
    if code is not None:
        assert alone.returncode == with_threads.returncode == code


def test_a_docker_command_read_without_a_thread_keeps_its_time_limits(monkeypatch):
    no_threads(monkeypatch)
    begun = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        daemons.short(["/bin/sh", "-c", "exec sleep 30"], 0.5, (1000, 1000), None)
    # A child that keeps the pipe open past the command's exit holds nothing for longer than its bound.
    monkeypatch.setattr(daemons, "READER_END_SECONDS", 0.3)
    with pytest.raises(daemons.StreamsHeld) as held:
        daemons.short(["/bin/sh", "-c", "echo said; sleep 5 & exit 0"], 10, (1000, 1000), None)
    assert held.value.stdout == b"said\n" and held.value.returncode == 0 and time.monotonic() - begun < 4


def test_guards_are_told_to_drop_without_a_thread_too(monkeypatch):
    told = []
    monkeypatch.setattr(daemons, "failure", lambda daemon, *args: told.append(args[1]))
    no_threads(monkeypatch)
    assert guard._drops(daemons.Daemon("desktop-linux", DESKTOP), ["g1", "g2"]) == {"g1": None, "g2": None} and told == ["g1", "g2"]


def test_the_person_who_waits_is_told_what_for_and_nobody_else_is(home, real_stop_containers, monkeypatch):
    # The screen was silent for up to a minute for each wait, so whoever pressed stop took it for hung and pressed Ctrl-C.
    monkeypatch.setattr(audit, "PROMPT_READ_SECONDS", 0.2)
    desktop, _ = two_daemons(monkeypatch)
    desktop.place("lab-001", "scout")
    started("desktop-linux", DESKTOP, "desktop-1")
    lines = []
    holder = hold_chain_lock()
    try:
        worker = threading.Thread(target=lambda: audit.halt("lab-001", "drill", "tester", tell=lines.append), daemon=True)
        worker.start()
        told = within(5, lambda: lines)
    finally:
        let_go(holder)
    worker.join(20)
    assert told and len(lines) == 1
    assert lines[0].startswith("killed 1 running containers on the daemons Knight knows; new calls are refused. Still waiting for the audit chain")
    # Two reads of the chain, the halt's entry, and the entry that says why it is incomplete.
    assert "up to 60 seconds each time it is asked, four times at most" in lines[0] and "Let this halt end by itself" in lines[0]
    # With the lock free there is nothing to say, and a line that cannot be printed costs the halt nothing.
    audit.halt("lab-001", "again", "tester", tell=lines.append)
    assert len(lines) == 1


def test_a_waiting_line_that_cannot_be_printed_costs_the_halt_nothing(home, idle_daemons, monkeypatch):
    monkeypatch.setattr(audit, "PROMPT_READ_SECONDS", 0.0)

    def closed(line):
        raise BrokenPipeError(errno.EPIPE, "stand-in: nobody reads")

    holder = hold_chain_lock()
    worker = threading.Thread(target=lambda: audit.halt("lab-001", "drill", "tester", tell=closed), daemon=True)
    worker.start()
    time.sleep(0.5)
    let_go(holder)
    worker.join(20)
    assert audit.read("lab-001")[-1]["kind"] == "halt"


def test_two_sweeps_of_one_halt_never_take_the_same_daemon(home, real_stop_containers, monkeypatch):
    # Each sweep names the lanes daemon for itself. When only the first could, the second found it in the chain and swept it
    # at the same time. The first hands over what it took.
    desktop, _ = two_daemons(monkeypatch, re_configured=False)
    desktop.place("lab-001", "scout")
    started("desktop-linux", DESKTOP, "desktop-1")
    names, real = [], desktop.kill
    kills = []

    def lanes(path=None):
        names.append(1)
        if len(names) > 1:
            raise daemons.DaemonError("stand-in: docker context inspect did not finish")
        return desktop.daemon

    monkeypatch.setattr(daemons, "lanes", lanes)
    monkeypatch.setattr(desktop, "kill", lambda *args, **kwargs: kills.append(1) or real(*args, **kwargs))
    audit.halt("lab-001", "drill", "tester")
    # The first sweep's two passes, and no other.
    assert len(kills) == 2 and len(names) >= 2


ENDS_EARLY = """
import sys, time
from pathlib import Path
from knight import audit
def sweep(*args, **kwargs):
    time.sleep(1.0)
    Path(sys.argv[1]).write_text("swept to its end")
    return []
def interrupted(engagement):
    raise KeyboardInterrupt
audit.sweep, audit._sweep_entries = sweep, interrupted
audit.halt("lab-001", "drill", "tester")
"""


def test_a_halt_that_is_interrupted_ends_only_once_its_first_sweep_has(home, tmp_path):
    # Ctrl-C while the halt waits for the chain: the process used to end with the sweep's thread in the middle of its kills.
    home.mkdir(parents=True, exist_ok=True)
    mark = tmp_path / "mark"
    child = subprocess.run([sys.executable, "-c", ENDS_EARLY, str(mark)], check=False, env=childenv.child_env(home), capture_output=True, text=True, timeout=60)
    assert child.returncode != 0 and "KeyboardInterrupt" in child.stderr, child.stderr
    assert mark.read_text() == "swept to its end"


def test_a_pipe_at_the_settings_file_never_holds_the_halt(home):
    # The sweep reads the docker context from knight.toml before its first kill, and a plain open waits on a pipe for ever.
    home.mkdir(parents=True, exist_ok=True)
    settings = home / "knight.toml"
    os.mkfifo(settings)
    ended, value, _ = in_thread(lambda: daemons.context_name(settings))
    assert ended, "the read of knight.toml waits on a pipe"
    assert isinstance(value, daemons.DaemonError) and "is not an ordinary file" in str(value)
    # An ordinary file is read as before, through a link too.
    settings.unlink()
    real = home / "real.toml"
    real.write_text('[docker]\ncontext = "lab"\n')
    settings.symlink_to(real)
    assert daemons.context_name(settings) == "lab"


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


# A halt closes an off-lab knight-net call's net relay, but only
# the process it can prove is the relay: the start names the relay's pid and its start time, and the halt signals that
# pid only while both still match. A pid the system gave to another process is reported, never signalled.
def _sleeper():
    proc = subprocess.Popen(["/bin/sleep", "60"])
    from knight import knightd

    deadline = time.monotonic() + 5
    started = knightd.process_started(proc.pid)
    while started is None and time.monotonic() < deadline:
        time.sleep(0.05)
        started = knightd.process_started(proc.pid)
    return proc, started


def _relay_start(pid, started):
    return audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c" * 32, "run_id": "r1", "lane": "web", "tool": "zap", "plan": None,
                                                         "daemon": {"name": "knight-net", "host": "unix:///knight-test/net.sock", "id": "net-1"},
                                                         "target": "203.0.113.7", "address": "203.0.113.7", "net_relay": {"pid": pid, "started": started}})


def test_close_relays_signals_a_relay_whose_pid_and_start_time_still_match(home):
    proc, started = _sleeper()
    try:
        start = _relay_start(proc.pid, started)
        rows = audit.close_relays(audit.read("lab-001"))
        # Signalled is not closed; the exit is confirmed (confirm_relays).
        assert rows == [{"start_entry": start["seq"], "pid": proc.pid, "closed": False, "reason": None, "signalled": True, "_started": started}]
        assert audit.confirm_relays(rows) == [{"start_entry": start["seq"], "pid": proc.pid, "closed": True, "reason": None}]
        assert proc.wait(timeout=10) == -signal.SIGTERM
    finally:
        proc.kill()


def test_a_signalled_relay_that_does_not_exit_is_not_closed_and_makes_the_halt_incomplete(home, idle_daemons, monkeypatch):
    # A halt recorded closed true once SIGTERM was sent, and _gaps never read the
    # relay rows, so a relay that lived on left a clean halt. Its exit is now confirmed, and each row not closed joins
    # `incomplete` and the halt_incomplete entry.
    proc = subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print(1, flush=True); time.sleep(60)"],
                            stdout=subprocess.PIPE, env=childenv.child_env(os.environ["KNIGHT_HOME"]))
    try:
        proc.stdout.readline()
        from knight import knightd

        _relay_start(proc.pid, knightd.process_started(proc.pid))
        monkeypatch.setattr(audit, "RELAY_EXIT_SECONDS", 1)
        doc = audit.halt("lab-001", "drill", "tester")
        (row,) = doc["relays"]
        assert row["closed"] is False and "had not exited" in row["reason"]
        assert any(f"net relay (pid {proc.pid})" in line for line in doc["incomplete"]), doc["incomplete"]
        assert audit.read("lab-001")[-1]["kind"] == "halt_incomplete"
        assert proc.poll() is None
    finally:
        proc.kill()


def test_every_relay_row_not_closed_joins_the_halts_incomplete(home, idle_daemons, monkeypatch):
    monkeypatch.setattr(audit, "port_relays", lambda: ([], "could not list the holders of port 60023 (lsof failed or timed out)"))
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("lsof failed" in line for line in doc["incomplete"]), doc["incomplete"]


def test_a_zombie_relay_has_exited(monkeypatch):
    from knight import knightd

    proc, started = _sleeper()
    proc.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    assert knightd.process_started(proc.pid) == started  # not reaped yet: the kernel keeps its entry
    assert audit._relay_gone(proc.pid, started) is True
    proc.wait(timeout=10)
    alive, alive_started = _sleeper()
    try:
        assert audit._relay_gone(alive.pid, alive_started) is False
    finally:
        alive.kill()


def test_close_relays_never_signals_a_pid_that_started_at_another_time(home):
    proc, started = _sleeper()
    try:
        start = _relay_start(proc.pid, started - 100)
        rows = audit.close_relays(audit.read("lab-001"))
        assert rows[0]["start_entry"] == start["seq"] and rows[0]["closed"] is False
        assert "started at another time" in rows[0]["reason"]
        time.sleep(0.2)
        assert proc.poll() is None
    finally:
        proc.kill()


@pytest.mark.parametrize("relay", [{"pid": 0, "started": 1.0}, {"pid": "1", "started": 1.0}, {"pid": True, "started": 1.0},
                                   {"pid": 1, "started": None}, {"pid": 1, "started": "x"}, {"pid": 2 ** 40, "started": 1.0}])
def test_close_relays_signals_nothing_a_start_names_that_is_not_a_relay_it_can_prove(home, relay, monkeypatch):
    sent = []
    monkeypatch.setattr(audit.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    _relay_start(relay["pid"], relay["started"])
    rows = audit.close_relays(audit.read("lab-001"))
    assert sent == [] and len(rows) == 1 and rows[0]["closed"] is False and rows[0]["reason"]


def test_a_relay_that_is_gone_is_reported_closed_and_a_closed_start_is_not_read(home):
    proc, started = _sleeper()
    proc.kill()
    proc.wait(timeout=10)
    start = _relay_start(proc.pid, started)
    rows = audit.confirm_relays(audit.close_relays(audit.read("lab-001")))
    assert rows == [{"start_entry": start["seq"], "pid": proc.pid, "closed": True, "reason": "the relay had already exited"}]
    audit.append("lab-001", "call", {"call_id": "c" * 32, "status": "done", "start_entry": start["seq"]})
    assert audit.close_relays(audit.read("lab-001")) == []


def test_a_halt_closes_an_open_relay_and_says_so(home, idle_daemons):
    proc, started = _sleeper()
    try:
        start = _relay_start(proc.pid, started)
        doc = audit.halt("lab-001", "drill", "tester")
        assert doc["relays"] == [{"start_entry": start["seq"], "pid": proc.pid, "closed": True, "reason": None}]
        assert proc.wait(timeout=10) == -signal.SIGTERM
        halt = next(e for e in reversed(audit.read("lab-001")) if e["kind"] == "halt")
        assert halt["data"]["relays"] == doc["relays"]
    finally:
        proc.kill()


def test_a_halt_also_signals_a_relay_the_port_proves_that_no_start_names_yet(home, idle_daemons, monkeypatch):
    # The relay opens before the guard starts and only the call's commit names it, so a halt in
    # that window found no relay in the chain while guest root stalled the guard's docker commands. The halt also
    # signals every relay the port's holders prove (confine.relay_port_problems, on macOS), once.
    proc, started = _sleeper()
    try:
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid], None))
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: True)
        doc = audit.halt("lab-001", "drill", "tester")
        assert proc.wait(timeout=10) == -signal.SIGTERM
        (row,) = doc["relays"]
        assert row["start_entry"] is None and row["pid"] == proc.pid and row["closed"] is True
        assert "the relay port's holders" in row["proven_by"]
    finally:
        proc.kill()


def test_a_relay_both_a_start_and_the_port_name_is_signalled_once(home, idle_daemons, monkeypatch):
    proc, started = _sleeper()
    try:
        start = _relay_start(proc.pid, started)
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid], None))
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: True)
        doc = audit.halt("lab-001", "drill", "tester")
        assert [r["start_entry"] for r in doc["relays"]] == [start["seq"]]
    finally:
        proc.kill()


def test_a_port_that_cannot_be_read_is_said_in_the_halt_and_signals_nothing(home, idle_daemons, monkeypatch):
    monkeypatch.setattr(audit, "port_relays", lambda: ([], "could not list the holders of port 60023 (lsof failed or timed out)"))
    doc = audit.halt("lab-001", "drill", "tester")
    (row,) = doc["relays"]
    assert row["pid"] is None and row["closed"] is False and "lsof failed" in row["reason"]


def test_a_halt_reads_the_relay_port_again_after_its_second_sweep(home, idle_daemons, monkeypatch):
    # A call preparing while the halt landed could start its relay after the halt's first read
    # of the port. The halt reads the holders again once its second sweep is done and signals any new relay.
    proc, started = _sleeper()
    reads = []

    def port_relays():
        reads.append(1)
        return ([proc.pid] if len(reads) > 1 else []), None

    try:
        monkeypatch.setattr(audit, "port_relays", port_relays)
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: True)
        doc = audit.halt("lab-001", "drill", "tester")
        assert len(reads) == 2 and [r["pid"] for r in doc["relays"]] == [proc.pid] and doc["relays"][0]["closed"] is True
        assert proc.wait(timeout=10) == -signal.SIGTERM
    finally:
        proc.kill()


def test_a_halt_records_the_relay_ports_problems(home, idle_daemons, monkeypatch):
    # What the port's read found that is not Knight's relay is said in the halt, never dropped.
    monkeypatch.setattr(audit.sys, "platform", "darwin")
    from knight import confine

    monkeypatch.setattr(confine, "relay_port_problems", lambda: (["nc (pid 77) holds port 60023 and is not Knight's net relay under its own profile"], []))
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("nc (pid 77)" in r["reason"] for r in doc["relays"]) and any("nc (pid 77)" in line for line in doc["incomplete"])


def test_a_start_whose_relay_pid_is_not_a_number_never_stops_the_halt(home, idle_daemons):
    # A pid that is a list made the halt raise TypeError before any sweep.
    _relay_start([1], 1.0)
    doc = audit.halt("lab-001", "drill", "tester")
    (row,) = doc["relays"]
    assert row["pid"] is None and row["closed"] is False and audit.halted("lab-001")


def _written_after_the_first_read(monkeypatch, pid, started, wait=lambda: None):
    """A relay's start, written in the halt's first sweep once the first chain read, which goes on beside it, is over: only the
    second read names it. Written ahead of the first read, it showed nothing about the second. `wait` runs just before it."""
    real_sweep, real_entries = audit.sweep, audit._sweep_entries
    first_read, wrote = threading.Event(), []

    def entries(engagement):
        try:
            return real_entries(engagement)
        finally:
            first_read.set()

    def sweep(*args, **kwargs):
        if not wrote:
            wrote.append(first_read.wait(10))
            wait()
            _relay_start(pid, started)
        return real_sweep(*args, **kwargs)

    monkeypatch.setattr(audit, "_sweep_entries", entries)
    monkeypatch.setattr(audit, "sweep", sweep)
    return wrote


# A relay that lives on for a moment after its first signal, as one that ends its connections does.
SLOW_RELAY = """import signal, sys, time
end = []
def term(*_):
    end.append(time.monotonic() + 1)
signal.signal(signal.SIGTERM, term)
with open(sys.argv[1], "w"):
    pass
while not end or time.monotonic() < end[0]:
    time.sleep(0.02)
"""


@pytest.mark.parametrize("still", [True, False], ids=["still a relay", "gone by then"])
def test_a_relay_the_second_chain_read_and_the_port_both_give_has_one_row(home, idle_daemons, monkeypatch, tmp_path, still):
    # The port's first read runs beside the sweeps, so it can give a relay that the second read of the chain has just
    # given. The halt's page and its entry then held the relay twice. It is signalled as often as before.
    from knight import knightd

    ready = tmp_path / "ready"
    proc = subprocess.Popen([sys.executable, "-c", SLOW_RELAY, str(ready)], env=childenv.child_env(home))
    late, real_close, real_kill = threading.Event(), audit.close_relays, os.kill
    sent = []

    def kill(pid, sig):
        # Counted where it is sent: two signals close together are one to the process.
        if pid == proc.pid and sig == signal.SIGTERM:
            sent.append(sig)
        return real_kill(pid, sig)

    def close_relays(entries, *args, **kwargs):
        rows = real_close(entries, *args, **kwargs)
        if any(row["pid"] == proc.pid for row in rows):
            late.set()
        return rows

    def port_relays():
        return ([proc.pid] if late.wait(10) else []), None

    try:
        assert within(10, ready.exists)
        wrote = _written_after_the_first_read(monkeypatch, proc.pid, knightd.process_started(proc.pid))
        monkeypatch.setattr(audit, "close_relays", close_relays)
        monkeypatch.setattr(audit, "port_relays", port_relays)
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: still)
        monkeypatch.setattr(audit.os, "kill", kill)
        doc = audit.halt("lab-001", "drill", "tester")
        start = next(e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED)
        assert doc["relays"] == [{"start_entry": start["seq"], "pid": proc.pid, "closed": True, "reason": None}] and wrote == [True]
        halt = next(e for e in audit.read("lab-001") if e["kind"] == "halt")
        assert halt["data"]["relays"] == doc["relays"] and not any("net relay" in line for line in doc["incomplete"])
        assert proc.wait(timeout=10) == 0 and len(sent) == (2 if still else 1)
    finally:
        proc.kill()
        proc.wait()


def test_a_relay_the_port_gives_first_and_the_second_chain_read_finds_gone_has_one_row(home, idle_daemons, monkeypatch):
    # The port's road signalled the relay, it went, and only then the chain named it.
    proc, started = _sleeper()
    try:
        wrote = _written_after_the_first_read(monkeypatch, proc.pid, started, wait=lambda: proc.wait(timeout=10))
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid] if proc.poll() is None else [], None))
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: True)
        doc = audit.halt("lab-001", "drill", "tester")
        start = next(e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED)
        # The row reads as that of any relay this halt signalled and saw go: it had not exited of itself.
        assert doc["relays"] == [{"start_entry": start["seq"], "pid": proc.pid, "closed": True, "reason": None}] and wrote == [True]
        assert proc.returncode == -signal.SIGTERM
    finally:
        proc.kill()


def _row(start, pid, **more):
    held = {"start_entry": start, "pid": pid, "closed": False, "reason": None, **more}
    return held if start is not None else {**held, "proven_by": "the relay port's holders"}


def test_one_relay_is_one_line_when_it_lives_on_and_two_that_shared_a_pid_are_two(monkeypatch):
    # Joined by pid and start time and by nothing less, so no relay goes unnamed.
    monkeypatch.setattr(audit, "_relay_gone", lambda pid, started: False)
    kept = audit.confirm_relays([_row(3, 77, signalled=True, _started=1.0), _row(None, 77, signalled=True, _started=1.0)], seconds=0)
    assert [r["start_entry"] for r in kept] == [3] and not kept[0]["closed"]
    (line,) = audit.relay_gaps(kept)
    assert "(pid 77) named by audit chain entry 3 may still run" in line
    # The pid given to a second relay: another process, with a line of its own.
    two = [_row(3, 77, signalled=True, _started=1.0), _row(None, 77, signalled=True, _started=2.0)]
    assert [r["start_entry"] for r in audit.confirm_relays(two, seconds=0)] == [3, None]
    # The port's row says what no start's does: the start proved nothing, or the port's own proof failed on one that lives on.
    unproven = [_row(3, 77, reason="the start does not name a relay"), _row(None, 77, signalled=True, _started=1.0)]
    assert len(audit.confirm_relays(unproven, seconds=0)) == 2
    unread = [_row(3, 77, signalled=True, _started=1.0), _row(None, 77, reason="whether the pid is still Knight's net relay could not be read")]
    assert len(audit.confirm_relays(unread, seconds=0)) == 2
    # And one the port alone proves keeps its row, as a problem of the port with no pid does.
    alone = [_row(None, 78, signalled=True, _started=1.0), _row(None, None, reason="could not list the holders")]
    assert len(audit.confirm_relays(alone, seconds=0)) == 2
    gone = [_row(3, 77, signalled=True, _started=1.0), _row(None, 78, closed=True, reason="the relay had already exited")]
    assert [r["pid"] for r in audit.confirm_relays(gone, seconds=0)] == [77, 78]
    # A relay that went late, seen by the port's look alone, keeps the word that it did.
    looks = iter([False, True])
    monkeypatch.setattr(audit, "_relay_gone", lambda pid, started: next(looks))
    (late,) = audit.confirm_relays([_row(3, 77, signalled=True, _started=1.0), _row(None, 77, signalled=True, _started=1.0)], seconds=0)
    assert late["closed"] and "had not exited 0 s later" in late["reason"]
    # Two relays that shared a pid and are both gone are two rows still.
    monkeypatch.setattr(audit, "_relay_gone", lambda pid, started: True)
    both = [_row(3, 77, signalled=True, _started=1.0), _row(None, 77, signalled=True, _started=2.0)]
    assert [(r["start_entry"], r["closed"]) for r in audit.confirm_relays(both, seconds=0)] == [(3, True), (None, True)]


@pytest.mark.parametrize("second", ["signalled", "never proved", "never proved, its time unread"])
def test_a_relay_that_runs_on_under_the_pid_of_one_that_went_is_never_closed_with_it(monkeypatch, second):
    # A row was closed by the pid alone, so a second relay given the pid of
    # one that went, both within one halt, was read as gone while it ran.
    from knight import knightd

    def process_started(pid):
        if "unread" in second:
            raise OSError("no answer")
        return 2.0

    monkeypatch.setattr(audit, "_relay_gone", lambda pid, started: started == 1.0)
    monkeypatch.setattr(knightd, "process_started", process_started)
    port = _row(None, 77, signalled=True, _started=2.0) if second == "signalled" else _row(None, 77, reason="could not be read")
    rows = audit.confirm_relays([_row(3, 77, signalled=True, _started=1.0), port], seconds=0)
    assert [(r["start_entry"], r["closed"]) for r in rows] == [(3, True), (None, False)]
    (line,) = audit.relay_gaps(rows)
    assert "(pid 77) named by the port's holders may still run" in line


def test_a_halt_signals_a_relay_whose_start_was_written_during_its_sweep(home, idle_daemons, monkeypatch):
    # The chain is read again after the second sweep.
    proc, started = _sleeper()
    try:
        wrote = _written_after_the_first_read(monkeypatch, proc.pid, started)
        doc = audit.halt("lab-001", "drill", "tester")
        assert wrote == [True], "the start was written with the first chain read still on its way"
        assert [r["pid"] for r in doc["relays"]] == [proc.pid] and doc["relays"][0]["closed"] is True
        assert proc.wait(timeout=10) == -signal.SIGTERM
    finally:
        proc.kill()


def test_a_relay_whose_start_time_cannot_be_read_is_never_read_as_gone(home, monkeypatch):
    # process_started gives None for "no such process" and for "could not read"; a live
    # relay was recorded closed. None now asks the kernel whether the pid is there.
    from knight import knightd

    proc, started = _sleeper()
    try:
        _relay_start(proc.pid, started)
        monkeypatch.setattr(knightd, "process_started", lambda pid: None)
        (row,) = audit.close_relays(audit.read("lab-001"))
        assert row["closed"] is False and "could not be read" in row["reason"] and proc.poll() is None
        assert audit._relay_gone(proc.pid, started) is False
    finally:
        proc.kill()


def test_a_relay_a_start_names_without_a_start_time_is_signalled_once_the_port_proves_it(home, idle_daemons, monkeypatch):
    # A pid the chain could not prove was counted as handled, so the port check skipped it
    # too and the halt left it running. Only a pid signalled or gone is handled; the port's proof covers the rest.
    proc, started = _sleeper()
    try:
        _relay_start(proc.pid, None)
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid], None))
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: True)
        doc = audit.halt("lab-001", "drill", "tester")
        assert proc.wait(timeout=10) == -signal.SIGTERM
        assert all(r["closed"] for r in doc["relays"]) and not any("may still run" in line for line in doc["incomplete"]), doc
    finally:
        proc.kill()


def test_a_pid_given_to_another_process_is_a_relay_gone(home):
    # The 5.6 read's mutants.
    proc, started = _sleeper()
    try:
        assert audit._relay_gone(proc.pid, started - 100) is True and audit._relay_gone(proc.pid, started) is False
    finally:
        proc.kill()


def test_a_relay_line_joins_the_halts_other_lines_and_never_replaces_them(home, real_stop_containers, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(audit, "port_relays", lambda: ([], "the relay port's holders could not be read: lsof failed"))
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("reached no Docker daemon" in line for line in doc["incomplete"]) and any("lsof failed" in line for line in doc["incomplete"])


def test_a_failed_second_read_of_the_port_is_said_beside_a_start_with_no_pid(home, idle_daemons, monkeypatch):
    # The 5.6 follow-up's C: a pid-less row from a malformed start hid the second port read's
    # failure. Rows are compared by their reasons, never by the missing pid.
    _relay_start([1], 1.0)
    reads = iter([([], None), ([], "the relay port's holders could not be read: lsof failed")])
    monkeypatch.setattr(audit, "port_relays", lambda: next(reads))
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("lsof failed" in line for line in doc["incomplete"]), doc["incomplete"]


def test_a_pid_the_port_proved_that_is_no_longer_a_relay_is_never_signalled(home, monkeypatch):
    # confine._is_relay is asked again just before the signal.
    proc, started = _sleeper()
    try:
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid], None))
        monkeypatch.setattr(audit, "_still_a_relay", lambda pid: False)
        (row,) = audit.close_port_relays(set())
        assert row["closed"] is False and "no longer Knight's net relay" in row["reason"]
        time.sleep(0.2)
        assert proc.poll() is None
    finally:
        proc.kill()


@pytest.mark.parametrize(("lane", "signalled"), [(None, True), ("web", True), ("other", False)])
def test_a_lane_stop_and_a_revoked_proof_end_their_calls_relays(home, idle_daemons, lane, signalled):
    # Only a halt cut relays; a lane stop (its lane's starts) and a proof that stopped
    # holding (the engagement's) now end them too, and a relay that lives on is one of the stop's errors.
    proc, started = _sleeper()
    try:
        _relay_start(proc.pid, started)
        killed = audit.stop_containers("lab-001", lane=lane)
        if signalled:
            assert proc.wait(timeout=10) == -signal.SIGTERM and killed.errors == []
        else:
            time.sleep(0.3)
            assert proc.poll() is None
    finally:
        proc.kill()


def test_a_lane_stop_signals_its_relays_while_a_container_sweep_stalls(home, idle_daemons, monkeypatch):
    # As a halt does, so a guest that stalls the docker commands keeps no route open.
    # The sweep begins first and the relay waits for no daemon.
    proc, started = _sleeper()
    go_on, real_sweep = threading.Event(), audit.sweep

    def stalled(*args, **kwargs):
        go_on.wait(20)
        return real_sweep(*args, **kwargs)

    monkeypatch.setattr(audit, "sweep", stalled)
    try:
        _relay_start(proc.pid, started)
        worker, _ = stop_beside("web")
        assert proc.wait(timeout=10) == -signal.SIGTERM and worker.is_alive()
    finally:
        go_on.set()
        proc.kill()
    worker.join(20)
    assert not worker.is_alive()


def test_a_relay_check_that_cannot_be_read_says_the_read_failed(home, monkeypatch):
    from knight import confine

    proc, started = _sleeper()
    try:
        monkeypatch.setattr(audit, "port_relays", lambda: ([proc.pid], None))
        monkeypatch.setattr(confine, "_is_relay", lambda pid: (_ for _ in ()).throw(OSError(5, "Input/output error")))
        (row,) = audit.close_port_relays(set())
        assert row["closed"] is False and "could not be read" in row["reason"] and proc.poll() is None
    finally:
        proc.kill()


def test_port_relays_reads_nothing_off_macos(monkeypatch):
    monkeypatch.setattr(audit.sys, "platform", "linux")
    assert audit.port_relays() == ([], None)


def test_a_halt_with_no_relay_keeps_its_entrys_shape(home, idle_daemons):
    doc = audit.halt("lab-001", "drill", "tester")
    halt = next(e for e in reversed(audit.read("lab-001")) if e["kind"] == "halt")
    assert "relays" not in doc and "relays" not in halt["data"]


# What a halt on a Mac asks about the net relay's port (confine._relay_port_rows), written out here, so a change of it is seen.
PORT_ASK = ["/usr/sbin/lsof", "-nP", "-iTCP:60023", "-sTCP:LISTEN", "-iUDP:60023"]


@pytest.fixture(params=["as-this-machine", "as-a-mac"])
def either_host(request, monkeypatch):
    """The test run as this machine is and as on a Mac, where a halt also asks who holds the net relay's port."""
    if request.param == "as-a-mac":
        monkeypatch.setattr(audit.sys, "platform", "darwin")


def on_the_port(run, asked, held=""):
    """`run`, a test's stand in for subprocess.run, which also answers PORT_ASK as a Mac does: exit 1 and no line with
    nobody on the port, or the lines `held`. Each time it is asked goes to `asked`; any other command goes to `run`."""

    def answer(cmd, **kwargs):
        if list(cmd) != PORT_ASK:
            return run(cmd, **kwargs)
        asked.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, held, "")

    return answer


def test_a_halt_on_a_mac_asks_who_holds_the_relays_port_beside_its_docker_commands(home, real_stop_containers, monkeypatch):
    # The tests' stand ins took this question for a docker command, which only a Mac could show. With
    # nobody on the port the halt is complete; a holder that is not Knight's relay is named, so the answer is read.
    from knight import confine

    monkeypatch.setattr(audit.sys, "platform", "darwin")
    monkeypatch.setattr(confine, "_is_relay", lambda pid: False)
    docker = dockercli.DockerCLI(dockercli.Engine(TEST_HOST, "test-daemon")).install(monkeypatch)
    asked = []
    monkeypatch.setattr(subprocess, "run", on_the_port(docker.run, asked))
    doc = audit.halt("lab-001", "drill", "tester")
    assert asked and doc["incomplete"] == [] and "relays" not in doc
    line = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnc 77 tester 3u IPv4 0x1 0t0 TCP 127.0.0.1:60023 (LISTEN)\n"
    monkeypatch.setattr(subprocess, "run", on_the_port(docker.run, asked, held=line))
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("nc (pid 77) holds port 60023" in why for why in doc["incomplete"]), doc["incomplete"]


def test_halt_kills_labelled_containers(home, real_stop_containers, monkeypatch, either_host):
    calls = []

    def fake(cmd, **kwargs):
        calls.append(cmd)
        # A killed container is gone from the next list, as on a real daemon; one listed again was not killed.
        killed = any(dockerargv.sub(c) == "kill" for c in calls)
        return subprocess.CompletedProcess(cmd, 0, "0123456789ab\n0123456789cd\n" if "ps" in cmd and not killed else "", "")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", on_the_port(fake, []))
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


def test_a_unit_test_halt_that_stubs_nothing_fails_before_any_docker_command(tmp_path, monkeypatch, either_host):
    # Failed before its fix (tests/conftest.py): two halts in test_plan.py stubbed nothing, so every run of the suite
    # listed and killed lab-001's containers on whatever daemon the developer's shell or CI named. A halt sweeps
    # through audit.sweep, a lane stop through audit.stop_containers, and a guard drop through guard.drop_all.
    seen = []
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", on_the_port(lambda cmd, **k: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""), []))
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
    net_live = pytest.mark.skipif(False, reason="set KNIGHT_NET_TESTS=1 on a Mac with knight-net running")
    assert conftest.live_test(node(net_live)) is True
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
    assert entry["data"]["signer"]["kind"] == "pair" and len(entry["data"]["signer"]["signature_sha256"]) == 64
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
    # Signed by the pair: a hand-built chain holds no signer_pair entry, so nothing in it is history.
    fields = {"run_id": "r1", "operator": "operator-1", "pause_entry": named, "statement": text,
              "signature": signer.sign("acknowledge", text.encode(), scope.private_pair(private)), "signer": {"kind": "pair"}}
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
    # Failed before its fix: no legal_hold. The triggers of a legal hold.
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
    # The first pair-signed entry of the chain carries the signer_pair entry just ahead of it.
    marker, entry = audit.read("lab-001")[-2:]
    assert marker["kind"] == audit.SIGNER_PAIR and marker["seq"] == 3 and entry["prev"] == marker["hash"]
    assert entry["kind"] == "legal_hold_released" and entry["data"]["operator"] == "operator-1"
    assert entry["data"]["hold_entry"] == {"seq": 0, "hash": first["hash"]} and entry["data"]["through"] == {"seq": 1, "hash": second["hash"]}
    assert entry["data"]["reason"] == "the client confirmed no dispute" and entry["data"]["signer"]["kind"] == "pair"
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) is None
    # Without the operator's key no release counts, so the hold stands.
    assert audit.legal_hold(audit.entries("lab-001"), None)["seq"] == 0
    # A release changes no fact a plan was made from.
    assert audit.HOLD_RELEASED in decision.NO_FACT
    # A trigger after the release sets a new hold, which needs a release of its own.
    audit.append("lab-001", "credential_revoke", {"run_id": "r2", "token_id": "abcdefgh", "reason": "engagement halted"})
    assert audit.legal_hold(audit.entries("lab-001"), keys[1])["kind"] == "credential_revoke"
    assert audit.legal_hold(audit.entries("lab-001"), keys[1])["seq"] == 5
    assert cli.main(hold_args(lab, keys)) == 0
    # The chain holds its signer_pair entry already, so the second release writes no second one.
    assert "released the legal hold set at audit chain entry 5 on lab-001, signed with the key file; recorded as entry 6" in capsys.readouterr().out
    assert [e["kind"] for e in audit.read("lab-001")].count(audit.SIGNER_PAIR) == 1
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
    # Signed by the pair: a hand-built chain holds no signer_pair entry, so nothing in it is history.
    fields = {"operator": "operator-1", "reason": "r", "hold_entry": named, "through": through, "statement": text,
              "signature": signer.sign("release_hold", text.encode(), scope.private_pair(private)), "signer": {"kind": "pair"}}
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


# --- the signer pair in the chain --- Every statement the operator signs into the chain is signed by the pair, and
# an engagement's chain holds one signer_pair entry whose signed statement says whether what precedes it is history.
# A reader decides by the entry's place: before a signer_pair entry that says history true, the one knight scope
# keygen --upgrade writes, the stored hex is history, checked with the pair's Ed25519 half; with no signer_pair
# entry, before one that says history false, and at or after any, only a format 2 document checked with both halves
# counts.

W2_TIME = "2026-12-04T00:00:00Z"


def ed25519_alone(keys, kind):
    """Sign as Knight did before the pair: the pair's Ed25519 half over the bare statement, stored as hex."""
    return lambda text: scope.private_pair(keys[0]).ed25519.sign(text.encode()).hex()


def with_the_pair(keys, kind):
    """Sign as Knight does now: a format 2 document of `kind`, stored whole."""
    return lambda text: signer.sign(kind, text.encode(), scope.private_pair(keys[0]))


def written_ack(pause, sign, run_id="r1"):
    """A pause_acknowledged entry written straight to the chain, as Knight wrote one before it signed with a pair, signed by `sign`."""
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    text = json.dumps({"engagement": "lab-001", "run_id": run_id, "acknowledge": "pause", "pause_entry": named, "operator": "operator-1", "time": W2_TIME}, sort_keys=True)
    data = {"run_id": run_id, "operator": "operator-1", "pause_entry": named, "statement": text, "signature": sign(text), "signer": {"kind": "ed25519"}}
    return audit.append("lab-001", audit.ACKNOWLEDGED, data)


def written_release(hold, through, sign):
    """A legal_hold_released entry written straight to the chain, signed by `sign`."""
    named, last = {"seq": hold["seq"], "hash": hold["hash"]}, {"seq": through["seq"], "hash": through["hash"]}
    text = json.dumps({"engagement": "lab-001", "release": "legal_hold", "hold_entry": named, "through": last, "reason": "r", "operator": "operator-1", "time": W2_TIME}, sort_keys=True)
    data = {"operator": "operator-1", "reason": "r", "hold_entry": named, "through": last, "held": 1, "statement": text, "signature": sign(text), "signer": {"kind": "ed25519"}}
    return audit.append("lab-001", audit.HOLD_RELEASED, data)


def chain_head(engagement="lab-001"):
    """The entry a signer_pair entry appended to the chain now follows, as its statement names it: the
    last entry's seq and hash, or seq -1 and the genesis hash on an empty chain."""
    written = audit.read(engagement)
    return {"seq": written[-1]["seq"], "hash": written[-1]["hash"]} if written else {"seq": -1, "hash": audit.GENESIS}


def hand_marker(private, public, engagement="lab-001", **said):
    """The data of a signer_pair entry built by hand, signed by the pair in `private`, naming the pair in `public` and,
    unless `said` names another, the entry it would follow if appended to the chain now."""
    from knight import anchor

    pair = scope.read_public_pair(public)
    body = {"engagement": engagement, "signer_pair": anchor.fingerprint(pair), "before": anchor.fingerprint(pair.ed25519), "operator": "operator-1",
            "time": W2_TIME, "history": False, "follows": chain_head(engagement), **said}
    text = json.dumps(body, sort_keys=True)
    return {"operator": "operator-1", "statement": text, "signature": signer.sign("signer_pair", text.encode(), scope.private_pair(private)), "pair": anchor.fingerprint(pair)}


def test_an_acknowledgement_and_a_release_signed_before_the_pair_count_only_before_the_upgrades_history_marker(home, keys, tmp_path):
    # Failing before the fix: a chain with no signer_pair entry was read as history from end to end, so the
    # Ed25519 hex acknowledgement and release below lifted the pause and the hold before any marker was written.
    # History written by Ed25519 alone, as hex, counts only before the signer_pair entry that says history true, the one
    # knight scope keygen --upgrade writes.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    old_ack = written_ack(pause, ed25519_alone(keys, "acknowledge"))
    old_release = written_release(pause, pause, ed25519_alone(keys, "release_hold"))
    # No signer_pair entry: nothing is history, so neither counts.
    history = audit.entries("lab-001")
    assert audit.paused(history, "r1", keys[1]) == pause
    assert audit.legal_hold(history, keys[1]) == pause
    # The upgrade's signer_pair entry, history true, makes them history.
    marker = audit.append("lab-001", "signer_pair", hand_marker(*keys, history=True))
    later = audit.append("lab-001", "credential_revoke", {"run_id": "r2", "token_id": "abcdefgh", "reason": "engagement halted"})
    audit.acknowledge("lab-001", "r2", "operator-1", keys[0], keys[1], verified_scope=verified)
    audit.release_hold("lab-001", "operator-1", keys[0], keys[1], reason="r", verified_scope=verified)
    entries = audit.entries("lab-001")
    assert [e["kind"] for e in entries[marker["seq"]:]] == ["signer_pair", "credential_revoke", "pause_acknowledged", "legal_hold_released"]
    # The Ed25519 history before the signer_pair entry counts, and so does what the pair signed after it.
    assert audit.paused(entries, "r1", keys[1]) is None and audit.paused(entries, "r2", keys[1]) is None
    assert audit.legal_hold(entries, keys[1]) is None
    pair = scope.public_pair(keys[1])
    place = audit.pair_place(entries, pair, "lab-001")
    assert audit.pair_place(history, pair, "lab-001") == 0
    assert place == marker["seq"] < later["seq"] and old_ack["seq"] < place and old_release["seq"] < place


ANOTHER_PAIR = "this engagement's chain is under another pair; close it or start a new one"


def test_a_pair_signed_write_to_a_chain_under_another_pair_is_refused_before_anything_is_signed(home, keys, tmp_path, monkeypatch):
    # Failing before the fix: after a key rotation the new pair signed its acknowledgement and release and wrote
    # them to a chain whose signer_pair entry is the old pair's, where neither can ever count. A key rotation within an
    # engagement is not supported, so the write is refused with words before the new pair signs anything.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    audit.append("lab-001", "signer_pair", hand_marker(*keys))
    rotated = (tmp_path / "rotated.key", tmp_path / "rotated.pub")
    scope.generate_key(*rotated)
    before = audit.read_text("lab-001")
    signed: list[str] = []
    real_sign = signer.sign
    monkeypatch.setattr(signer, "sign", lambda kind, *rest: signed.append(kind) or real_sign(kind, *rest))
    with pytest.raises(audit.AuditError, match=ANOTHER_PAIR):
        audit.acknowledge("lab-001", "r1", "operator-1", *rotated, verified_scope=verified)
    with pytest.raises(audit.AuditError, match=ANOTHER_PAIR):
        audit.release_hold("lab-001", "operator-1", *rotated, reason="r", verified_scope=verified)
    with pytest.raises(audit.AuditError, match=ANOTHER_PAIR):
        audit.sign_statement("acknowledge", b"{}", *rotated, chain=audit.entries("lab-001"))
    assert signed == [] and audit.read_text("lab-001") == before
    # The pair the chain is under still signs into it.
    audit.acknowledge("lab-001", "r1", "operator-1", *keys, verified_scope=verified)
    assert signed == ["acknowledge"] and audit.paused(audit.entries("lab-001"), "r1", keys[1]) is None
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) == pause


@pytest.mark.parametrize("history", [None, False, True], ids=["no signer_pair entry", "before a history false entry", "before a history true entry"])
def test_a_forged_ed25519_acknowledgement_and_release_count_only_before_a_history_true_signer_pair_entry(home, keys, history):
    # Failing before the fix for the first two: with no signer_pair entry the chain was all history, and a
    # signer_pair entry said nothing of what precedes it, so an Ed25519 hex acknowledgement and release appended by a
    # writer of the chain file lifted the pause and the hold. Only the entry knight scope keygen --upgrade writes,
    # history true, makes what precedes it history; the third case keeps that.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    written_ack(pause, ed25519_alone(keys, "acknowledge"))
    written_release(pause, pause, ed25519_alone(keys, "release_hold"))
    if history is not None:
        audit.append("lab-001", "signer_pair", hand_marker(*keys, history=history))
    entries = audit.entries("lab-001")
    counted = None if history else pause
    assert audit.paused(entries, "r1", keys[1]) == counted
    assert audit.legal_hold(entries, keys[1]) == counted


def test_after_the_signer_pair_entry_only_the_pair_counts_and_before_it_only_ed25519_history(home, keys):
    # Failing before W2: the reader knew no signer_pair entry and checked every stored signature as Ed25519 hex, so an
    # Ed25519-only acknowledgement written after the pair took over still lifted the pause. Condition 2: the place
    # decides, never the stored value's own form.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    # A format 2 document written before the signer_pair entry is not history, so it counts for nothing.
    early = written_ack(pause, with_the_pair(keys, "acknowledge"))
    assert isinstance(early["data"]["signature"], dict) and early["data"]["signature"]["format"] == 2
    marker = audit.append("lab-001", "signer_pair", hand_marker(*keys, history=True))
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) == pause
    # Ed25519 alone after it is refused: the pause stands.
    written_ack(pause, ed25519_alone(keys, "acknowledge"))
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) == pause
    # The same for a release of a legal hold: Ed25519 alone after the signer_pair entry releases nothing.
    written_release(pause, pause, ed25519_alone(keys, "release_hold"))
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) == pause
    # The pair's own document after it counts, so the refusals above came from the place alone.
    written_ack(pause, with_the_pair(keys, "acknowledge"))
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) is None
    written_release(pause, pause, with_the_pair(keys, "release_hold"))
    assert audit.legal_hold(audit.entries("lab-001"), keys[1]) is None
    assert audit.pair_place(audit.entries("lab-001"), scope.public_pair(keys[1]), "lab-001") == marker["seq"] > early["seq"]


def test_acknowledge_on_a_fresh_chain_writes_the_signer_pair_entry_just_ahead_of_its_own(home, keys, tmp_path):
    # Failing before W2: acknowledge signed with Ed25519 alone, stored 128 hex digits and wrote no signer_pair entry,
    # so the chain held two entries and the signature was a string.
    from knight import anchor

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    returned = audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified)
    entries = audit.entries("lab-001")
    assert [e["kind"] for e in entries] == ["injection_suspected", "signer_pair", "pause_acknowledged"]
    marker, entry = entries[1], entries[2]
    assert returned == entry and marker["prev"] == pause["hash"] and entry["prev"] == marker["hash"]
    pair = scope.public_pair(keys[1])
    # The signer_pair entry is signed by the pair and names the pair and the Ed25519 key that signed the history.
    signer.verify("signer_pair", marker["data"]["statement"].encode(), marker["data"]["signature"], pair)
    said = json.loads(marker["data"]["statement"])
    assert said["engagement"] == "lab-001" and said["signer_pair"] == anchor.fingerprint(pair) == marker["data"]["pair"]
    assert said["before"] == anchor.fingerprint(pair.ed25519) and said["operator"] == "operator-1"
    # Written ahead of a pair-signed entry, it says that nothing before it is history, and names the
    # entry it follows.
    assert said["history"] is False
    assert said["follows"] == {"seq": pause["seq"], "hash": pause["hash"]}
    # The acknowledgement stores the format 2 document whole, and it verifies with both halves.
    document = entry["data"]["signature"]
    assert isinstance(document, dict) and document["format"] == 2 and sorted(document) == ["ed25519", "format", "mldsa65"]
    signer.verify("acknowledge", entry["data"]["statement"].encode(), document, pair)
    assert audit.pair_place(entries, pair, "lab-001") == 0
    assert audit.paused(entries, "r1", keys[1]) is None


def _altered_marker(keys, tmp_path):
    data = hand_marker(*keys)
    data["statement"] = data["statement"].replace('"operator-1"', '"operator-2"')
    return data, "does not verify"


def _another_pairs_marker(keys, tmp_path):
    private, public = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(private, public)
    return hand_marker(private, public), "does not verify"


BROKEN_MARKERS = {
    "its statement altered after signing": _altered_marker,
    "signed by another pair": _another_pairs_marker,
    "naming another engagement": lambda keys, tmp: (hand_marker(*keys, engagement="lab-002"), "names another pair or another engagement"),
    "naming another pair": lambda keys, tmp: (hand_marker(*keys, signer_pair="pair-sha256:" + "0" * 64), "names another pair or another engagement"),
    # The statement says true or false of what precedes it, and anything else is no marker to read by.
    "saying neither true nor false of history": lambda keys, tmp: (hand_marker(*keys, history="yes"), "does not say whether what precedes it is history"),
    # The statement names the entry it follows, and the entry stands just after that one.
    "naming no entry it follows": lambda keys, tmp: (hand_marker(*keys, follows=None), "does not name the entry it follows"),
    "naming another entry's hash": lambda keys, tmp: (hand_marker(*keys, follows=dict(chain_head(), hash="f" * 64)), "does not follow the entry its statement names"),
    "naming another entry's seq": lambda keys, tmp: (hand_marker(*keys, follows=dict(chain_head(), seq=5)), "does not follow the entry its statement names"),
}


@pytest.mark.parametrize("broken", BROKEN_MARKERS.values(), ids=BROKEN_MARKERS.keys())
def test_a_signer_pair_entry_that_does_not_hold_counts_no_acknowledgement_or_release(home, keys, tmp_path, broken):
    # Failing before W2: the reader knew no signer_pair entry, so a broken one changed nothing and the Ed25519 hex
    # acknowledgement and release after it still counted; audit.pair_place did not exist. A planted or broken marker
    # must close every signed entry after it, never open them to Ed25519 alone.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    data, why = broken(keys, tmp_path)
    # Written raw, so the hash chain stays whole and only the marker's own signature or words are wrong.
    marker = audit.append("lab-001", "signer_pair", data)
    for sign in (with_the_pair, ed25519_alone):
        written_ack(pause, sign(keys, "acknowledge"))
        written_release(pause, pause, sign(keys, "release_hold"))
    entries = audit.entries("lab-001")
    assert audit.verify(audit.chain_path("lab-001")) == 6
    assert audit.paused(entries, "r1", keys[1]) == pause
    assert audit.legal_hold(entries, keys[1]) == pause
    with pytest.raises(audit.AuditError, match=f"the signer_pair entry {marker['seq']} {why}"):
        audit.pair_place(entries, scope.public_pair(keys[1]), "lab-001")
    # With a sound signer_pair entry in its place the same chain lifts both, so the marker alone closed them.
    follows = {"seq": marker["seq"] - 1, "hash": marker["prev"]}
    sound = [dict(e, data=hand_marker(*keys, follows=follows)) if e["seq"] == marker["seq"] else e for e in entries]
    assert audit.paused(sound, "r1", keys[1]) is None and audit.legal_hold(sound, keys[1]) is None


def test_a_signer_pair_entry_moved_after_a_forged_acknowledgement_and_release_is_refused(home, keys):
    # Failing before the fix: the signer_pair statement named no place in the chain, so a writer of the chain file
    # could cut the chain back to the pause, append an Ed25519 hex acknowledgement and release, append the upgrade's
    # genuine history true marker again after them and hash every entry anew; the chain verified, the marker still
    # verified, and the forged entries counted as history before it.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    genuine = audit.append("lab-001", "signer_pair", hand_marker(*keys, history=True))
    assert audit.pair_place(audit.entries("lab-001"), scope.public_pair(keys[1]), "lab-001") == genuine["seq"]
    # The chain written again from the pause on, every entry hashed anew by append.
    path = audit.chain_path("lab-001")
    path.write_text(path.read_text().splitlines(keepends=True)[0])
    written_ack(pause, ed25519_alone(keys, "acknowledge"))
    written_release(pause, pause, ed25519_alone(keys, "release_hold"))
    moved = audit.append("lab-001", "signer_pair", genuine["data"])
    assert audit.verify(path) == 4 and moved["seq"] == 3
    entries = audit.entries("lab-001")
    assert audit.paused(entries, "r1", keys[1]) == pause
    assert audit.legal_hold(entries, keys[1]) == pause
    with pytest.raises(audit.AuditError, match="the signer_pair entry 3 does not follow the entry its statement names"):
        audit.pair_place(entries, scope.public_pair(keys[1]), "lab-001")


def test_a_pair_signed_entry_is_refused_when_the_chain_moves_while_its_signer_pair_entry_is_signed(home, keys, tmp_path, monkeypatch):
    # Failing before the fix: the signer_pair entry append_signed puts ahead of a pair-signed entry was signed
    # before the chain's lock was taken and named no place, so an entry another writer appended meanwhile went
    # unnoticed and the marker landed after it. The statement names the head it was signed for; a chain whose head
    # moved refuses the entry, writes nothing, and the command is run again.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    signed = audit.pair_entry

    def then_a_note(*args, **kwargs):
        data = signed(*args, **kwargs)
        audit.append("lab-001", "note", {})
        return data

    monkeypatch.setattr(audit, "pair_entry", then_a_note)
    with pytest.raises(audit.AuditError, match="the chain moved while the signer_pair entry was signed; run again"):
        audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert [e["kind"] for e in audit.entries("lab-001")] == ["injection_suspected", "note"]


@pytest.mark.parametrize("held", [False, True], ids=["no signer_pair entry at the read", "its own signer_pair entry at the read"])
def test_a_pair_signed_entry_is_refused_when_another_pairs_signer_pair_entry_lands_before_the_lock(home, keys, tmp_path, monkeypatch, held):
    # Failing before the fix: sign_statement refused a chain under another pair as it read the chain, before the
    # lock, and under the lock with_pair looked only for a chain with no signer_pair entry. Another
    # pair's entry landing between the read and the lock let the acknowledgement through, written after it where it can
    # never count and the engagement no longer signable. Under the lock the write is refused with the same words, and
    # nothing is written.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    if held:
        audit.append("lab-001", "signer_pair", hand_marker(*keys))
    rotated = (tmp_path / "rotated.key", tmp_path / "rotated.pub")
    scope.generate_key(*rotated)
    # The other pair's entry lands as the last signing before the lock ends: the lead's signer_pair entry when the chain
    # held none at append_signed's read, else the acknowledgement's own statement.
    name = "sign_statement" if held else "pair_entry"
    real = getattr(audit, name)

    def then_another_pair(*args, **kwargs):
        signed = real(*args, **kwargs)
        audit.append("lab-001", "signer_pair", hand_marker(*rotated))
        return signed

    monkeypatch.setattr(audit, name, then_another_pair)
    with pytest.raises(audit.AuditError, match=ANOTHER_PAIR):
        audit.acknowledge("lab-001", "r1", "operator-1", keys[0], keys[1], verified_scope=verified)
    kinds = [e["kind"] for e in audit.entries("lab-001")]
    assert kinds == ["injection_suspected"] + ["signer_pair"] * (2 if held else 1)
    assert audit.entries("lab-001")[-1]["data"]["pair"] == hand_marker(*rotated)["pair"]


def test_a_resume_is_refused_and_the_halt_stays_when_another_pairs_signer_pair_entry_lands_before_the_lock(home, keys, tmp_path, monkeypatch, idle_daemons):
    # Failing before the fix: with another pair's signer_pair entry landing between the resume's read and the
    # chain's lock, the resume was written after it, where no reader of this pair can verify it, and the halt file was
    # removed, so the halt lifted. Under the lock it is refused with ANOTHER_PAIR: nothing is written and the halt file
    # stays. The statements were signed before the lock, so the test cannot say nothing was signed.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt_file = audit.halt_path("lab-001").read_bytes()
    rotated = (tmp_path / "rotated.key", tmp_path / "rotated.pub")
    scope.generate_key(*rotated)
    real = audit.pair_entry

    def then_another_pair(*args, **kwargs):
        signed = real(*args, **kwargs)
        audit.append("lab-001", "signer_pair", hand_marker(*rotated))
        return signed

    monkeypatch.setattr(audit, "pair_entry", then_another_pair)
    with pytest.raises(audit.AuditError, match=ANOTHER_PAIR):
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    chain = audit.entries("lab-001")
    assert "resume" not in [e["kind"] for e in chain] and chain[-1]["data"]["pair"] == hand_marker(*rotated)["pair"]
    assert audit.halted("lab-001") and audit.halt_path("lab-001").read_bytes() == halt_file


def test_a_signer_pair_entry_whose_seq_is_no_whole_number_is_refused(home, keys):
    # Failing before the fix: pair_place returned 0 for a history true signer_pair entry whose seq was not
    # a whole number, a place no verified chain gives, so a reader took it as a marker that makes nothing history and
    # said nothing. Such a place is refused as the other broken markers are.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    marker = audit.append("lab-001", "signer_pair", hand_marker(*keys, history=True))
    pair = scope.public_pair(keys[1])
    assert audit.pair_place([pause, marker], pair, "lab-001") == 1
    with pytest.raises(audit.AuditError, match=r"the signer_pair entry 1\.0 does not stand at a whole seq"):
        audit.pair_place([pause, dict(marker, seq=1.0)], pair, "lab-001")


def test_a_signer_pair_entry_is_held_to_the_engagement_being_read_not_to_its_own_field(home, keys):
    # Failing before the fix: pair_place held the signer_pair entry's statement to the entry's own engagement
    # field, so in a chain of lab-001 an entry and statement that both named lab-002 gave a place, and the pair-signed
    # acknowledgement after it lifted the pause, where the bundle's checker, holding the entry to the manifest's
    # engagement, counts no signature in the chain. It is held to the engagement being read now: the one its caller
    # names, or for a reader handed the chain alone the one every entry names (audit.chain_engagement).
    pair = scope.public_pair(keys[1])
    follows = {"seq": 0, "hash": PAUSE_HASH}
    data = hand_marker(*keys, engagement="lab-002", history=True, follows=follows)
    marker = {"seq": 1, "engagement": "lab-002", "kind": audit.SIGNER_PAIR, "prev": PAUSE_HASH, "data": data, "hash": "c" * 64}
    chain = [HAND_PAUSE, marker, hand_ack(keys[0], seq=2)]
    assert audit.paused(chain, "r1", keys[1]) is HAND_PAUSE
    assert audit.place_for(chain, keys[1]) is None
    for named in ("lab-001", None):
        with pytest.raises(audit.AuditError, match=r"the signer_pair entry 1 names another pair or another engagement"):
            audit.pair_place(chain, pair, named)
    # Read as lab-002's, the entry is that engagement's own.
    assert audit.pair_place(chain, pair, "lab-002") == 1
    assert audit.chain_engagement(chain) is None and audit.chain_engagement(chain[:1]) == "lab-001" and audit.chain_engagement([]) is None
    # The same entry naming lab-001, in the entry and in its statement, holds for lab-001 alone.
    mine = dict(marker, engagement="lab-001", data=hand_marker(*keys, history=True, follows=follows))
    assert audit.pair_place([HAND_PAUSE, mine], pair, "lab-001") == 1 and audit.paused([HAND_PAUSE, mine, hand_ack(keys[0], seq=2)], "r1", keys[1]) is None
    with pytest.raises(audit.AuditError, match=r"names another pair or another engagement"):
        audit.pair_place([HAND_PAUSE, mine], pair, "lab-002")


def test_a_statement_with_a_lone_surrogate_reads_as_not_signed_never_a_traceback(home, keys):
    # Failing before the fix: a statement holding a lone surrogate, which a chain line can carry escaped, has no
    # UTF-8 bytes, so encoding it raised UnicodeEncodeError out of pair_place and statement_signed, past every reader
    # that catches AuditError or SignerError. It reads as not signed, as at a4849832.
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    marker = audit.append("lab-001", "signer_pair", dict(hand_marker(*keys, history=True), statement="\ud800"))
    pair = scope.public_pair(keys[1])
    with pytest.raises(audit.AuditError, match=r"the signer_pair entry 1 does not verify for the operator's pair"):
        audit.pair_place(audit.entries("lab-001"), pair, "lab-001")
    assert audit.paused(audit.entries("lab-001"), "r1", keys[1]) == pause and audit.legal_hold(audit.entries("lab-001"), keys[1]) == pause
    ack = hand_ack(keys[0])
    ack["data"]["statement"] = "\ud800"
    assert audit.statement_signed("acknowledge", ack, pair, 0) is False and audit.statement_signed("acknowledge", ack, pair, 2) is False
    assert audit.paused([HAND_PAUSE, ack], "r1", keys[1]) is HAND_PAUSE
    assert marker["seq"] == 1


def test_repair_on_a_chain_with_no_signer_pair_entry_writes_it_then_the_repair(chain, keys, tmp_path):
    # Failing before W2: repair signed with Ed25519 alone and wrote its chain_repair entry right after the head, with
    # no signer_pair entry ahead of it, so the chain held 5 entries and no place to read the pair from.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    head = audit.entries("lab-001")[-1]
    tear(chain)
    entry = audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert audit.verify(chain) == 6
    entries = audit.entries("lab-001")
    marker = entries[4]
    assert marker["kind"] == audit.SIGNER_PAIR and marker["prev"] == head["hash"]
    assert entry == entries[5] and entry["kind"] == "chain_repair" and entry["prev"] == marker["hash"]
    pair = scope.public_pair(keys[1])
    # Written ahead of the pair-signed repair, it says that nothing before it is history.
    assert json.loads(marker["data"]["statement"])["history"] is False
    # It names the head the torn tail hung from, the entry it follows.
    assert json.loads(marker["data"]["statement"])["follows"] == {"seq": head["seq"], "hash": head["hash"]}
    assert audit.pair_place(entries, pair, "lab-001") == 0
    signer.verify("repair", entry["data"]["statement"].encode(), entry["data"]["signature"], pair)
    # A chain that holds its signer_pair entry already takes the next repair with no second one.
    tear(chain)
    again = audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert again["seq"] == 6 and audit.verify(chain) == 7
    assert [e["kind"] for e in audit.entries("lab-001")].count(audit.SIGNER_PAIR) == 1


# --- knight scope keygen --upgrade writes the signer_pair entries (the wiring plan's Q7 A) ---
# The upgrade fixes where each engagement's Ed25519 history ends at one known moment: once the key files hold the pair,
# it writes a signer_pair entry in every engagement of the Knight home whose chain is there, is not closed and holds
# none yet. It refuses before the key files change when one of them is halted or under a legal hold.


def old_operator_key(tmp_path):
    """An operator key as knight scope keygen wrote it before the pair: one Ed25519 key in each file."""
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private, public = tmp_path / "old.key", tmp_path / "old.pub"
    private.touch(mode=0o600)
    private.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    return key, private, public


def old_history(engagement, key):
    """A pause, which is also a legal hold, acknowledged and released as Knight did before the pair: each statement
    signed by the Ed25519 key alone and stored as hex."""
    pause = audit.append(engagement, "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    named = {"seq": pause["seq"], "hash": pause["hash"]}
    ack = json.dumps({"engagement": engagement, "run_id": "r1", "acknowledge": "pause", "pause_entry": named, "operator": "operator-1", "time": W2_TIME}, sort_keys=True)
    audit.append(engagement, audit.ACKNOWLEDGED, {"run_id": "r1", "operator": "operator-1", "pause_entry": named, "statement": ack,
                                                  "signature": key.sign(ack.encode()).hex(), "signer": {"kind": "ed25519"}})
    release = json.dumps({"engagement": engagement, "release": "legal_hold", "hold_entry": named, "through": named, "reason": "r",
                          "operator": "operator-1", "time": W2_TIME}, sort_keys=True)
    audit.append(engagement, audit.HOLD_RELEASED, {"operator": "operator-1", "reason": "r", "hold_entry": named, "through": named, "held": 1,
                                                   "statement": release, "signature": key.sign(release.encode()).hex(), "signer": {"kind": "ed25519"}})
    return pause


def upgrade(private, public, *more):
    return cli.main(["scope", "keygen", "--private", str(private), "--public", str(public), "--upgrade", *more])


def snapshot(tmp_path, private, public, engagements):
    """The key files' bytes, the folder's names and each chain's bytes, to show that a refused upgrade changed none."""
    return (private.read_bytes(), public.read_bytes(), sorted(p.name for p in tmp_path.iterdir()),
            {e: audit.chain_path(e).read_bytes() for e in engagements})


def test_keygen_upgrade_writes_a_signer_pair_entry_in_each_open_engagement_and_its_history_still_counts(home, tmp_path, capsys):
    # Failing before W2's last part: the upgrade rewrote the key files and wrote no chain entry, so the place where each
    # engagement's history ends waited for whichever pair-signed command ran there first.
    from knight import anchor

    key, private, public = old_operator_key(tmp_path)
    pause = old_history("eng-open", key)
    audit.append("eng-closed", "note", {})
    audit.append("eng-closed", audit.CLOSED, {"operator": "operator-1"})
    audit.append("eng-marked", "note", {})
    audit.closed_path("eng-marked").parent.mkdir(parents=True, exist_ok=True)
    audit.closed_path("eng-marked").touch()
    closed = {e: audit.chain_path(e).read_bytes() for e in ("eng-closed", "eng-marked")}
    # A chain that does not verify takes none, and the upgrade names it.
    audit.append("eng-broken", "note", {})
    with audit.chain_path("eng-broken").open("a") as fh:
        fh.write("not an entry\n")
    broken = audit.chain_path("eng-broken").read_bytes()
    before = audit.entries("eng-open")
    assert upgrade(private, public, "--operator", "operator-1") == 0
    out, err = capsys.readouterr()
    entries = audit.entries("eng-open")
    assert entries[:-1] == before and entries[-1]["kind"] == audit.SIGNER_PAIR
    pair = scope.public_pair(public)
    marker = entries[-1]
    assert audit.pair_place(entries, pair, "eng-open") == marker["seq"]
    said = json.loads(marker["data"]["statement"])
    assert said["signer_pair"] == anchor.fingerprint(pair) and said["before"] == anchor.fingerprint(key.public_key())
    assert said["engagement"] == "eng-open" and said["operator"] == "operator-1"
    # It says that what precedes it is history, so the acknowledgement and the release Ed25519 signed
    # alone before it still count, read by their place.
    assert said["history"] is True
    # It names the chain's head under the lock, the entry it follows.
    assert said["follows"] == {"seq": before[-1]["seq"], "hash": before[-1]["hash"]}
    assert audit.paused(entries, "r1", public) is None and audit.legal_hold(entries, public) is None
    assert pause["seq"] < marker["seq"]
    # The closed engagements, by their entry or by their marker alone, take none.
    assert {e: audit.chain_path(e).read_bytes() for e in closed} == closed
    assert [line for line in out.splitlines() if "signer_pair" in line] == [
        f"wrote the signer_pair entry at audit chain entry {marker['seq']} of engagement eng-open"]
    assert audit.chain_path("eng-broken").read_bytes() == broken
    assert "the audit chain of engagement eng-broken does not verify" in err


def _halted(engagement):
    audit.append(engagement, "note", {})
    path = audit.halt_path(engagement)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}\n")
    return "is halted"


def _held(engagement):
    audit.append(engagement, "lane_stopped", {"lane": "recon"})
    return "is under a legal hold"


@pytest.mark.parametrize("stopped", [_halted, _held], ids=["halted", "under a legal hold"])
def test_keygen_upgrade_refuses_before_the_key_files_change_when_an_open_engagement_is_halted_or_held(home, tmp_path, capsys, stopped):
    # Failing before W2's last part: the upgrade read no chain, so it rewrote the key files with an engagement halted or
    # under a legal hold. It names each such engagement and what to do, and changes no file.
    key, private, public = old_operator_key(tmp_path)
    old_history("eng-open", key)
    why = stopped("eng-stopped")
    kept = snapshot(tmp_path, private, public, ("eng-open", "eng-stopped"))
    assert upgrade(private, public, "--operator", "operator-1") == 1
    err = capsys.readouterr().err
    assert f"engagement eng-stopped {why}" in err and "eng-open" not in err
    assert "then run knight scope keygen --upgrade again" in err
    assert snapshot(tmp_path, private, public, ("eng-open", "eng-stopped")) == kept


def test_keygen_upgrade_needs_the_operator_only_when_an_engagement_takes_an_entry(home, tmp_path, capsys):
    # Failing before W2's last part: keygen had no --operator, and the signer_pair entry's statement names the operator.
    key, private, public = old_operator_key(tmp_path)
    old_history("eng-open", key)
    kept = snapshot(tmp_path, private, public, ("eng-open",))
    assert upgrade(private, public) == 1
    assert "--operator" in capsys.readouterr().err
    assert snapshot(tmp_path, private, public, ("eng-open",)) == kept
    # With no chain to write in, the upgrade needs no operator.
    alone = tmp_path / "alone"
    alone.mkdir()
    _key, private, public = old_operator_key(alone)
    audit.chain_path("eng-open").unlink()
    assert upgrade(private, public) == 0
    assert "signer_pair" not in capsys.readouterr().out


@pytest.mark.parametrize("fails, error", [(1, audit.LockTimeout("the audit chain of 'eng-open' was still locked by another writer after 60 seconds")),
                                          (2, OSError(errno.ENOSPC, "No space left on device"))], ids=["once, the lock", "twice, a full disk"])
def test_keygen_upgrade_tries_a_failed_signer_pair_append_once_more_before_it_names_the_engagement(home, tmp_path, capsys, monkeypatch, fails, error):
    # Failing before the fix: one failed append of the history true signer_pair entry, a chain lock held past
    # its 60 seconds or a full disk, left the engagement with none for good, since the key files already hold the pair
    # and a second upgrade is refused. The append is tried once more; failing again, the engagement is named and the
    # command exits 1.
    key, private, public = old_operator_key(tmp_path)
    old_history("eng-open", key)
    before = audit.entries("eng-open")
    real = audit.append
    tries = []

    def failing(engagement, kind, *args, **kwargs):
        if kind == audit.SIGNER_PAIR:
            tries.append(engagement)
            if len(tries) <= fails:
                raise error
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", failing)
    status = upgrade(private, public, "--operator", "operator-1")
    err = capsys.readouterr().err
    assert tries == ["eng-open", "eng-open"]
    entries = audit.entries("eng-open")
    if fails == 1:
        assert status == 0 and "took no signer_pair entry" not in err
        assert entries[:-1] == before and audit.pair_place(entries, scope.public_pair(public), "eng-open") == entries[-1]["seq"]
    else:
        assert status == 1 and entries == before
        assert f"knight scope keygen --upgrade: engagement eng-open took no signer_pair entry, tried twice: {error}" in err


def test_a_second_keygen_upgrade_is_refused_and_writes_nothing(home, tmp_path, capsys):
    # Failing before W2's last part: the first upgrade wrote no signer_pair entry, so the chain below held one entry
    # fewer. The second is refused (the files already hold the pair) and writes no second entry.
    key, private, public = old_operator_key(tmp_path)
    old_history("eng-open", key)
    assert upgrade(private, public, "--operator", "operator-1") == 0
    assert [e["kind"] for e in audit.entries("eng-open")].count(audit.SIGNER_PAIR) == 1
    capsys.readouterr()
    kept = snapshot(tmp_path, private, public, ("eng-open",))
    assert upgrade(private, public, "--operator", "operator-1") == 1
    assert "already holds a signer pair" in capsys.readouterr().err
    assert snapshot(tmp_path, private, public, ("eng-open",)) == kept


def test_keygen_upgrade_on_a_host_whose_anchor_does_not_pin_the_pair_yet_still_writes_the_history_true_entry(home, tmp_path, capsys, monkeypatch):
    # Failing before the fix: with the anchor pinning the old Ed25519 key, the upgrade wrote no entry and left
    # it to the first statement the pair signed, so the chain had no signer_pair entry meanwhile and that later entry
    # put any forgery written in between into history. The upgrade signs the entry with the pair it holds, at once.
    from knight import anchor

    key, private, public = old_operator_key(tmp_path)
    old_history("eng-open", key)
    before = audit.chain_path("eng-open").read_bytes()

    def not_pinned(pair):
        raise anchor.AnchorError("the operator key is not the key the anchor pins")

    monkeypatch.setattr(anchor, "check_key", not_pinned)
    assert upgrade(private, public, "--operator", "operator-1") == 0
    out = capsys.readouterr().out
    pair = scope.read_public_pair(public)
    assert pair.ed25519.public_bytes_raw() == key.public_key().public_bytes_raw()
    text = audit.chain_path("eng-open").read_text()
    assert text.startswith(before.decode())
    entries = audit.verified_entries(text)
    marker = entries[-1]
    assert marker["kind"] == audit.SIGNER_PAIR and marker["seq"] == len(entries) - 1
    signer.verify("signer_pair", marker["data"]["statement"].encode(), marker["data"]["signature"], pair)
    assert json.loads(marker["data"]["statement"])["history"] is True
    assert f"wrote the signer_pair entry at audit chain entry {marker['seq']} of engagement eng-open" in out


# --- command line ---------------------------------------------------------------


def test_a_halt_from_the_command_line_records_no_user_name_of_this_machine(home, idle_daemons, monkeypatch, capsys):
    # The chain goes to the client with the bundle, and section 8 of both tiers prints who halted.
    import getpass

    monkeypatch.setattr(getpass, "getuser", lambda: "quillfeather")
    audit.append("lab-001", "call", {"n": 1})  # a halt of a name whose chain holds nothing exits 1
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    (entry,) = [e for e in audit.entries("lab-001") if e["kind"] == "halt"]
    assert entry["data"]["by"] == "the operator's account on this machine"
    assert "quillfeather" not in audit.chain_path("lab-001").read_text(encoding="utf-8") + audit.halt_path("lab-001").read_text(encoding="utf-8")
    assert "quillfeather" not in "".join(capsys.readouterr())


def test_cli_halt_resume_and_audit(home, keys, tmp_path, idle_daemons, capsys):
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    # Nothing but halts in its chain: Knight has not worked for this name, and says so.
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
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


# A chain is one engagement's only when every entry names it, as the bundle checker already
# holds (checker/knight_check.py). A chain copied under another engagement's name keeps every seq, link and hash.


def test_a_chain_copied_under_another_engagement_does_not_verify(chain, capsys):
    shutil.copyfile(chain, audit.chain_path("other-002"))
    assert cli.main(["audit", "verify", "other-002"]) == 2
    out = capsys.readouterr()
    assert "chain intact" not in out.out
    assert "entry 0 names another engagement than 'other-002'" in out.err
    with pytest.raises(audit.AuditError, match="entry 0 names another engagement than 'other-002'"):
        audit.entries("other-002")
    with pytest.raises(audit.AuditError, match="names another engagement"):
        audit.append("other-002", "call", {"n": 9}, check=lambda entries: None)
    assert len(audit.read("other-002")) == 4
    # The engagement whose chain it is still verifies, and a reader that names no engagement still reads it whole.
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert len(audit.entries("lab-001")) == 4
    assert len(audit.verified_entries(chain.read_text(encoding="utf-8"))) == 4


def test_one_entry_naming_another_engagement_breaks_the_chain_at_that_entry(home):
    audit.append("lab-001", "call", {"n": 0})
    audit.append("lab-002", "call", {"n": 1})
    first = audit.chain_path("lab-001").read_text(encoding="utf-8")
    second = audit.chain_path("lab-002").read_text(encoding="utf-8")
    # A second entry, linked and hashed after the first, whose own engagement field is another's.
    entry = json.loads(second)
    entry.update(seq=1, prev=json.loads(first)["hash"])
    entry["hash"] = audit._digest(entry)
    text = first + json.dumps(entry) + "\n"
    assert len(audit.verified_entries(text)) == 2
    with pytest.raises(audit.AuditError, match="entry 1 names another engagement than 'lab-001'"):
        audit.verified_entries(text, "lab-001")
    with pytest.raises(audit.AuditError, match="entry 0 names another engagement than 'lab-002'"):
        audit.verified_entries(text, "lab-002")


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


def test_a_silent_daemon_is_not_reached_by_another_one_with_the_same_id(home, real_stop_containers, monkeypatch, capsys):
    # Failed before: a halt matched work to the daemons it reached by their id alone. Two virtual machines copied from
    # one report the same id, so when the one that ran the work was silent and the other answered, the halt said it was
    # done, exited 0 and closed the work, while a tool could still run on the silent one.
    desktop, _ = two_daemons(monkeypatch, re_down=True, re_id="desktop-1")
    box = desktop.place("lab-001", "re")
    start = started("knight-re", RE, "desktop-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    entries = audit.read("lab-001")
    assert [e["kind"] for e in entries[-2:]] == ["halt", "halt_incomplete"]
    # The daemon that answered was swept all the same.
    assert box.state == "killed" and {r["host"]: r["reached"] for r in entries[-2]["data"]["daemons"]} == {DESKTOP: True, RE: False}
    why = (f"the Docker daemon knight-re at {RE} did not answer: {down(RE)}; the Docker daemon desktop-linux at {DESKTOP} answered with the "
           "same id, which does not show that this one stopped (docs/engineering/known-gaps.md says what to do)")
    assert entries[-1]["data"]["daemons"] == [{"name": "knight-re", "host": RE, "recorded_id": "desktop-1", "reported_id": None, "why": why, "entries": [start["seq"]]}]
    assert f"INCOMPLETE: {why}" in capsys.readouterr().err
    assert [e["seq"] for e in audit.open_starts(entries)] == [start["seq"]]


def test_a_recorded_socket_that_says_another_id_and_whose_kill_fails_is_not_answered_for_and_is_asked_again(home, real_stop_containers, monkeypatch, capsys):
    # Failed before: the recorded socket said another id, so the copy's answer closed the work and the halt said it was done,
    # though the kill on the recorded socket had failed. Without the copy the halt was INCOMPLETE, but it called that
    # daemon replaced, which closed the work too, so the next halt never asked the socket.
    for number, copied in enumerate((True, False)):
        eng = f"lab-00{number + 1}"
        _, re = two_daemons(monkeypatch, re_configured=False, re_id="re-9")
        box = re.place(eng, "re")
        start = audit.append(eng, "call_started", {"run_id": "r1", "lane": "re", "tool": "ghidra", "plan": None,
                                                   "daemon": {"name": "knight-re", "host": RE, "id": "desktop-1" if copied else "re-1"}})

        def refused(engagement, lane=None):
            raise daemons.DaemonError("docker kill: permission denied")

        with monkeypatch.context() as failing:
            failing.setattr(re, "kill", refused)
            assert cli.main(["halt", eng, "--reason", "drill"]) == 1
        gap = audit.read(eng)[-1]
        assert gap["kind"] == "halt_incomplete" and box.state == "running"
        assert [(g["host"], g["reported_id"], g["entries"]) for g in gap["data"]["daemons"]] == [(RE, None, [start["seq"]])]
        assert "docker kill: permission denied; besides, it reports id re-9, not " in capsys.readouterr().err
        assert [e["seq"] for e in audit.open_starts(audit.read(eng))] == [start["seq"]]
        # The next halt asks that socket again, and there the kill goes through.
        cli.main(["halt", eng, "--reason", "drill"])
        assert box.state == "killed" and audit.open_starts(audit.read(eng)) == []


def test_work_ends_by_its_own_socket_alone_for_every_pair_of_rows():
    # What a halt says of the work and what it does to it, for each answer of the recorded socket beside each of another one.
    # Failed before: a copy with the recorded id completed the halt, or a daemon with another id closed the work as replaced,
    # while the kill where the work ran had failed or nobody had asked there.
    work = {"name": "knight-re", "host": RE, "id": "x"}
    answers = {"no row": None, "silent": (False, None), "its kill failed": (False, "x"), "another's kill failed": (False, "y"), "in full": (True, "x"), "in full as another": (True, "y")}
    start = {"seq": 0, "kind": "call_started", "data": {"run_id": "r1", "lane": "re", "tool": "ghidra", "plan": None, "daemon": work}}

    def rows(host, *said):
        return [{"name": "n", "host": host, "reached": answers[s][0], "id": answers[s][1], "error": None if answers[s][0] else "it failed"} for s in said if answers[s] is not None]

    def after(swept):
        """Whether the halt is complete, and whether the work is closed once its entries are in the chain."""
        halt, gap = {"seq": 1, "kind": "halt", "data": {"daemons": swept}}, audit._gaps([start], swept, None)
        assert audit.reached_by(halt["data"], work) is (gap is None)
        told = [] if gap is None else [{"seq": 2, "kind": "halt_incomplete", "data": {**gap, "halt_entry": 1}}]
        return gap is None, audit.open_starts([start, halt, *told]) == []

    for own in answers:
        for other in answers:
            closed = own == "in full" or (own == "in full as another" and other != "its kill failed")
            for swept in (rows(RE, own) + rows(DESKTOP, other), rows(DESKTOP, other) + rows(RE, own)):
                assert after(swept) == (own == "in full", closed), (own, other)
    # Two rows for the recorded socket: one that was not reached is enough.
    for own in ("silent", "its kill failed", "another's kill failed"):
        for twice in (rows(RE, "in full", own), rows(RE, own, "in full")):
            assert after(twice + rows(DESKTOP, "in full")) == (False, False), own


def _halts(work, *halts):
    """What each of `halts`, its rows as (socket, reached, id), says and leaves after the ones before it: complete, closed."""
    chain, out = [{"seq": 0, "kind": "call_started", "data": {"run_id": "r1", "lane": "re", "tool": "ghidra", "plan": None, "daemon": work}}], []
    for swept in halts:
        rows = [{"name": "n", "host": host, "reached": reached, "id": daemon_id, "error": None if reached else "it failed"} for host, reached, daemon_id in swept]
        gap = audit._gaps(chain, rows, None)
        chain.append({"seq": len(chain), "kind": "halt", "data": {"daemons": rows}})
        if gap is not None:
            chain.append({"seq": len(chain), "kind": "halt_incomplete", "data": {**gap, "halt_entry": len(chain) - 1}})
        out.append((gap is None, audit.open_starts(chain) == []))
    return out, chain


def test_work_told_as_replaced_is_told_by_every_later_halt_until_something_confirms_it():
    # Failed before: the halt after the one that told it said it was done.
    work = {"name": "knight-re", "host": RE, "id": "x"}
    other, here = [(RE, True, "y")], [(RE, True, "x")]
    assert _halts(work, other, other, [], here, here)[0] == [(False, True), (False, True), (False, True), (True, True), (True, True)]
    # The recorded id stands unfinished at another socket, then it is seen no more: open, then closed, and never done.
    assert _halts(work, [*other, (DESKTOP, False, "x")], [*other, (DESKTOP, False, None)], other)[0] == [(False, False), (False, True), (False, True)]
    # What confirms it: an outcome of the call, or a release with its kill confirmed. What does not: `unstopped`, or the deadline.
    chain = _halts(work, other)[1]
    for kind, data, waits in (("call", {"unstopped": True}, True), ("call", {}, False), ("osint_query", {}, False), (audit.SLOT_RELEASE, {"how": "kill_confirmed"}, False),
                              (audit.SLOT_RELEASE, {"how": "deadline_passed"}, True), ("call", {"start_entry": 9}, True)):
        after = [*chain, {"seq": len(chain), "kind": kind, "data": {"start_entry": 0, **data}}]
        assert audit.told_replaced(after) == ([(0, work)] if waits else []), (kind, data)
    from knight import reconcile

    assert audit.RELEASE_CONFIRMED == reconcile.KILL_CONFIRMED


def test_a_halt_asks_the_socket_of_work_an_earlier_halt_told_as_replaced_again(home, real_stop_containers, monkeypatch):
    # An older halt could tell a daemon as replaced though its kill there had failed. Failed before: no later halt asked it.
    _, re = two_daemons(monkeypatch, re_configured=False, re_id="re-9")
    box = re.place("lab-001", "re")
    start = started("knight-re", RE, "re-1")
    audit.append("lab-001", "halt", {"halted": True, "daemons": [{"name": "knight-re", "host": RE, "reached": False, "id": "re-9"}]})
    audit.append("lab-001", "halt_incomplete", {"halt_entry": 1, "reason": "drill", "none_reached": True, "chain_verified": True, "daemons": [
        {"name": "knight-re", "host": RE, "recorded_id": "re-1", "reported_id": "re-9", "why": "id changed", "entries": [start["seq"]]}]})
    assert audit.open_starts(audit.read("lab-001")) == [] and box.state == "running"
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert box.state == "killed"


def test_a_socket_that_changes_hands_between_a_halts_two_sweeps_gave_no_whole_answer():
    # Failed before: the row kept the first id and read as reached, though the second sweep asked another daemon.
    def row(daemon_id):
        return {"name": "knight-re", "host": RE, "reached": True, "id": daemon_id, "guards_dropped": [], "killed": [], "swept": [], "error": None}

    for first, second in (("x", "y"), ("y", "x")):
        (merged,) = audit._merge([row(first)], [row(second)])
        assert merged["reached"] is False and f"reported id {first} and then {second} within this halt" in merged["error"]
        assert not audit.reached_by({"daemons": [merged]}, {"name": "knight-re", "host": RE, "id": "x"})
    (same,) = audit._merge([row("x")], [row("x")])
    assert same["reached"] is True and same["error"] is None and "second_id" not in same
    # One socket under two names is one row, in either order.
    for first, second in ((row("x"), {**row("y"), "name": "re"}), ({**row("y"), "name": "re"}, row("x"))):
        assert [r["reached"] for r in audit._merge([first], [second])] == [False]
    # Work recorded on either id is seen to stand there unfinished, so it stays open beside another daemon at its own socket.
    work = {"name": "old", "host": DESKTOP, "id": "x"}
    start = {"seq": 0, "kind": "call_started", "data": {"run_id": "r1", "lane": "re", "tool": "ghidra", "plan": None, "daemon": work}}
    for first, second in (("x", "z"), ("z", "x")):
        gap = audit._gaps([start], [{**row("y"), "host": DESKTOP}, *audit._merge([row(first)], [row(second)])], None)
        assert [g["reported_id"] for g in gap["daemons"]] == [None], (first, second)


def test_a_halt_that_could_not_read_the_chain_closes_no_work_on_a_socket_it_never_asked(home, real_stop_containers, monkeypatch):
    # Failed before: a halt that could not read the chain swept the daemons Knight knows and ended INCOMPLETE, but its
    # entry closed the work of any socket whose daemon has the id of one that answered. The next halt then found no
    # open work, never asked that socket, said it was done and exited 0, while the tool ran on.
    _, re = two_daemons(monkeypatch, re_configured=False, re_id="desktop-1")
    box = re.place("lab-001", "re")
    start = started("knight-re", RE, "desktop-1")
    with monkeypatch.context() as held:
        held.setattr(audit, "_sweep_entries", lambda engagement: ([], "another process holds the chain's lock"))
        assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    [halt] = [e for e in audit.read("lab-001") if e["kind"] == "halt"]
    assert [(r["host"], r["reached"], r["id"]) for r in halt["data"]["daemons"]] == [(DESKTOP, True, "desktop-1")] and box.state == "running"
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [start["seq"]]
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert box.state == "killed" and audit.open_starts(audit.read("lab-001")) == []


def test_two_daemons_with_one_id_that_both_answer_are_both_swept_and_the_halt_is_complete(home, real_stop_containers, monkeypatch):
    # A control, green before the change too: a halt always killed on every socket it knew.
    desktop, re = two_daemons(monkeypatch, re_id="desktop-1")
    here, there = desktop.place("lab-001", "re"), re.place("lab-001", "re")
    started("knight-re", RE, "desktop-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert here.state == there.state == "killed" and kinds()[-1] == "halt"
    assert audit.open_starts(audit.read("lab-001")) == []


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
    assert rows[RE] == {"name": "knight-re", "host": RE, "reached": True, "id": "re-1", "guards_dropped": [], "killed": [box.id], "swept": [], "error": None}


def test_a_daemon_whose_id_changed_makes_the_halt_incomplete(home, real_stop_containers, monkeypatch, capsys):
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
    # The old daemon may be gone for good, so the work closes and holds nothing up. Nobody saw it stop, so every later halt goes
    # on saying so. Failed before: the next halt said it was done and exited 0.
    assert audit.open_starts(audit.read("lab-001")) == []
    for _ in range(2):
        capsys.readouterr()
        assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
        assert f"with id re-1 ran the work at audit chain entry {start['seq']}, an earlier halt told it as replaced, and nothing has confirmed since" in capsys.readouterr().err
    # The recorded daemon answers there again, in full: that confirms it, for good.
    re.daemon_id = "re-1"
    assert [cli.main(["halt", "lab-001", "--reason", "drill"]) for _ in range(2)] == [0, 0]


def test_a_daemon_whose_socket_moved_is_reached_once_its_recorded_socket_answers_again(home, real_stop_containers, monkeypatch):
    # The halt sees the same here as with two machines copied from one: the recorded socket is silent and another one answers
    # with the recorded id. It cannot tell them apart, so it does not say it is done. Until then this test held the other
    # way, that a recorded id answering at another endpoint counts as reached, and a tool on a silent copy ran on.
    desktop, re = two_daemons(monkeypatch)
    moved = "unix:///knight-test/old/docker.sock"
    start = started("knight-re", moved, "re-1")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    halt, gap = audit.read("lab-001")[-2:]
    rows = {r["host"]: r for r in halt["data"]["daemons"]}
    assert rows[moved]["reached"] is False and rows[RE]["reached"] is True and rows[RE]["id"] == "re-1"
    assert gap["kind"] == "halt_incomplete" and [(g["host"], g["entries"]) for g in gap["data"]["daemons"]] == [(moved, [start["seq"]])]
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [start["seq"]]
    # The way out by hand (docs/engineering/known-gaps.md): a link at the recorded path, so the same daemon answers there too.
    linked = fakebackend.FakeBackend(daemon=daemons.Daemon("knight-re", moved), daemon_id="re-1")
    fakebackend.install(monkeypatch, desktop, re, linked)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert kinds()[-1] == "halt" and audit.open_starts(audit.read("lab-001")) == []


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


# What stands where the chain should: a link to a whole chain, a link to nothing, a link to a named pipe, and the pipe
# itself.
CHAIN_STANDS = ("link", "dangling", "link_to_a_pipe", "pipe")


def _stand_in(path, shape):
    """Move the chain at `path` aside and put `shape` in its place. Returns the file the chain is in now."""
    kept = path.parent.parent / "kept.jsonl"
    path.rename(kept)
    if shape == "link":
        path.symlink_to(kept)
    elif shape == "dangling":
        path.symlink_to(path.parent.parent / "made-elsewhere.jsonl")
    else:
        pipe = path if shape == "pipe" else path.parent.parent / "pipe"
        os.mkfifo(pipe, 0o600)
        if shape != "pipe":
            path.symlink_to(pipe)
    return kept


@contextlib.contextmanager
def _pipe_freed(path):
    """Free a reader that waits on the pipe at `path`, from 3 seconds on, so a test of one ends; yields the list of the
    times it had to. A write end opened without waiting is refused as long as nobody reads."""
    freed, over = [], threading.Event()

    def free():
        wait = 3.0
        while not over.wait(wait):
            wait = 0.2
            with contextlib.suppress(OSError):
                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
                freed.append(time.monotonic())

    thread = threading.Thread(target=free, daemon=True)
    thread.start()
    try:
        yield freed
    finally:
        over.set()
        thread.join()


@pytest.mark.parametrize("shape", ["link", "dangling"])
@pytest.mark.parametrize("write", [
    lambda: audit.append("lab-001", "call", {"n": 9}),
    lambda: audit.append("lab-001", "call", {"n": 9}, check=lambda _chain: None),
    lambda: audit.append("lab-001", "halt", {"n": 9}, follow_broken_tail=True),
    lambda: audit.ask_locked("lab-001", lambda _chain: None),
], ids=["append", "append_with_a_check", "the_halts_append", "a_commits_look"])
def test_no_writer_follows_a_link_in_the_chains_place(chain, shape, write):
    # Every writer opened the chain through a link, so the entries of an engagement went into a file Knight never made,
    # and a link to nothing had that file made wherever it pointed.
    kept = _stand_in(chain, shape)
    before = kept.read_bytes()
    with pytest.raises(audit.AuditError, match=f"^the audit chain {re.escape(str(chain))} is a symbolic link"):
        write()
    assert kept.read_bytes() == before and chain.is_symlink()
    assert not (chain.parent.parent / "made-elsewhere.jsonl").exists()


@pytest.mark.parametrize("check", [None, lambda _chain: None], ids=["append", "append_with_a_check"])
def test_no_writer_takes_another_users_chain(chain, monkeypatch, check):
    before, real = chain.read_bytes(), os.fstat

    def anothers(fd):
        info = real(fd)
        return types.SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1, st_size=info.st_size, st_dev=info.st_dev, st_ino=info.st_ino)

    with monkeypatch.context() as patch:
        patch.setattr(audit.os, "fstat", anothers)
        with pytest.raises(audit.AuditError, match=f"^the audit chain {re.escape(str(chain))} is not an ordinary file of this user's own"):
            audit.append("lab-001", "call", {"n": 9}, check=check)
    assert chain.read_bytes() == before


@pytest.mark.parametrize("shape", CHAIN_STANDS)
def test_verify_never_calls_a_chain_intact_that_every_writer_refuses(chain, capsys, shape):
    # It read through a link and said intact, and it waited for ever on a pipe.
    _stand_in(chain, shape)
    pipe = chain if shape == "pipe" else chain.parent.parent / "pipe"
    with _pipe_freed(pipe) as freed:
        assert cli.main(["audit", "verify", "lab-001"]) == 2
    out, err = capsys.readouterr()
    assert freed == [] and "intact" not in out
    assert f"the audit chain {chain} is " + ("not an ordinary file" if shape == "pipe" else "a symbolic link") in err


@pytest.mark.parametrize("shape", CHAIN_STANDS)
def test_resume_names_what_stands_in_the_chains_place_and_never_sends_back_to_halt_alone(home, keys, tmp_path, idle_daemons, shape):
    # The halt could not be recorded there, resume said to run knight halt again, and that could not be either.
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    scope.sign(lab, keys[0])
    audit.halt("lab-001", "drill", "tester")
    # Checked while the chain stands: the scope's check reads the chain too, and refuses a pipe there before resume is asked.
    verified = scope.verify(lab, keys[1])
    _stand_in(audit.chain_path("lab-001"), shape)
    pipe = audit.chain_path("lab-001") if shape == "pipe" else audit.chain_path("lab-001").parent.parent / "pipe"
    with _pipe_freed(pipe) as freed, pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "tester", *keys, verified_scope=verified)
    said = str(refused.value)
    assert freed == [] and said.startswith(f"the audit chain {audit.chain_path('lab-001')} is ")
    assert "No halt can be recorded there or lifted: put the chain Knight wrote back in its place" in said
    assert audit.halted("lab-001")


@pytest.mark.parametrize("shape", CHAIN_STANDS)
def test_a_halt_never_stops_for_what_stands_in_the_chains_place(home, real_stop_containers, monkeypatch, capsys, shape):
    # Every writer refuses such a chain, and knight halt alone goes on. It
    # kills, writes its file and says `INCOMPLETE` for the entry it could not write. A pipe there had the halt wait for a
    # writer before it killed anything, for as long as none came.
    desktop, vm = two_daemons(monkeypatch)
    here, there = desktop.place("lab-001", "scout"), vm.place("lab-001", "re")
    started("knight-re", RE, "re-1")
    path = audit.chain_path("lab-001")
    kept = _stand_in(path, shape)
    before = kept.read_bytes()
    with _pipe_freed(path) if "pipe" in shape else contextlib.nullcontext([]) as freed:
        assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    assert freed == [], "the halt waited on the pipe"
    assert here.state == there.state == "killed" and audit.halted("lab-001")
    said = capsys.readouterr().err
    what = "is not an ordinary file" if shape == "pipe" else "is a symbolic link"
    assert f"INCOMPLETE: the halt could not be recorded in the audit chain: the audit chain {path} {what}" in said
    assert kept.read_bytes() == before and not (path.parent.parent / "made-elsewhere.jsonl").exists()


def test_a_hostile_daemons_ps_output_never_becomes_a_flag(home, real_stop_containers, real_drop_all, monkeypatch, either_host):
    # A daemon VM root controls answers docker ps with anything. Its words went straight into docker kill and
    # docker exec, so a reply of `--signal=0` made the halt's kill a signal that kills nothing.
    calls = []

    def fake(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "--signal=0\nabc123def456\n" if dockerargv.sub(cmd) == "ps" else "", "")

    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", on_the_port(fake, []))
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


def stop_beside(lane):
    """stop_containers on a thread of its own: the thread, and what it returned once it has ended."""
    out = []
    worker = threading.Thread(target=lambda: out.append(audit.stop_containers("lab-001", lane)), daemon=True)
    worker.start()
    return worker, out


@pytest.mark.parametrize("lane", ["scout", None], ids=["a_lane_stop", "a_revoked_proof"])
def test_a_lane_stops_first_kill_waits_for_no_chain_lock(home, real_stop_containers, monkeypatch, lane):
    # A lane stop and a revoked proof read the chain before they killed, so a
    # process that hung on its lock left the tools beside a decoy running for a minute, and for another at the second read.
    assert audit.LOCK_SECONDS == 60.0
    desktop, vm = two_daemons(monkeypatch)
    here, there, other = desktop.place("lab-001", "scout"), vm.place("lab-001", "scout"), vm.place("lab-001", "web")
    started("knight-re", RE, "re-1")
    holder = hold_chain_lock()
    try:
        worker, out = stop_beside(lane)
        killed = within(3, lambda: here.state == there.state == "killed")
        waiting = worker.is_alive()
    finally:
        let_go(holder)
    worker.join(20)
    assert killed, "nothing was killed while the chain's lock was held"
    assert waiting, "the stop did not wait for the lock, so this shows nothing"
    [stop] = out
    assert sorted(stop) == sorted([here.id, there.id] + ([other.id] if lane is None else [])) and stop.errors == []
    assert other.state == ("killed" if lane is None else "running")


def test_what_starts_while_a_lane_stop_waits_for_the_chain_is_killed_after_it(home, real_stop_containers, monkeypatch):
    # A call past its last look before the stop can start its container after the first kill and before the chain is read.
    monkeypatch.setattr(audit, "PROMPT_READ_SECONDS", 0.0)
    desktop, _ = two_daemons(monkeypatch)
    here = desktop.place("lab-001", "scout")
    started("desktop-linux", DESKTOP, "desktop-1")
    holder = hold_chain_lock()
    try:
        worker, out = stop_beside("scout")
        assert within(3, lambda: here.state == "killed")
        time.sleep(0.3)  # the first sweep is over too
        late = desktop.place("lab-001", "scout")
    finally:
        let_go(holder)
    worker.join(20)
    assert late.state == "killed" and sorted(out[0]) == sorted([here.id, late.id]) and out[0].errors == []


def test_a_lane_stop_whose_chain_cannot_be_read_says_what_it_may_have_missed(home, real_stop_containers, monkeypatch):
    # The reason was dropped, so a stop that looked for no relay and for no daemon of the chain's own read as a whole one.
    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.2)
    desktop, _ = two_daemons(monkeypatch)
    here = desktop.place("lab-001", "scout")
    started("desktop-linux", DESKTOP, "desktop-1")
    holder = hold_chain_lock()
    try:
        ended, stop, _ = in_thread(lambda: audit.stop_containers("lab-001", "scout"))
    finally:
        let_go(holder)
    assert ended and list(stop) == [here.id] and here.state == "killed"
    [said] = stop.errors
    assert said.startswith("the audit chain could not be read whole, so a net relay or a Docker daemon that it alone names may have been missed (")
    assert "lock" in said


def test_a_known_daemon_that_stalls_delays_no_lane_stop_on_a_daemon_the_chain_alone_names(home, real_stop_containers, monkeypatch):
    desktop, vm = two_daemons(monkeypatch, re_configured=False)
    box = vm.place("lab-001", "scout")
    started("knight-re", RE, "re-1")
    go_on, real = threading.Event(), desktop.identity

    def stalled():
        go_on.wait(20)
        return real()

    monkeypatch.setattr(desktop, "identity", stalled)
    try:
        worker, out = stop_beside("scout")
        killed = within(3, lambda: box.state == "killed")
        waiting = worker.is_alive()
    finally:
        go_on.set()
    worker.join(20)
    assert killed and waiting and list(out[0]) == [box.id] and out[0].errors == []


def test_a_lane_stop_whose_sweep_ends_in_an_error_sweeps_once_more_and_says_so(home, real_stop_containers, monkeypatch):
    desktop, _ = two_daemons(monkeypatch)
    here = desktop.place("lab-001", "scout")
    real, calls = audit.sweep, []

    def once(*args, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise ValueError("no such letter")
        return real(*args, **kwargs)

    monkeypatch.setattr(audit, "sweep", once)
    stop = audit.stop_containers("lab-001", "scout")
    assert here.state == "killed" and list(stop) == [here.id]
    assert stop.errors == ["a sweep ended in an error (ValueError: no such letter)"]


def test_a_lane_stop_on_a_machine_with_no_thread_left_still_kills_its_lane(home, real_stop_containers, monkeypatch):
    desktop, vm = two_daemons(monkeypatch)
    here, there, other = desktop.place("lab-001", "scout"), vm.place("lab-001", "scout"), vm.place("lab-001", "web")
    started("knight-re", RE, "re-1")
    no_threads(monkeypatch)
    assert sorted(audit.stop_containers("lab-001", "scout")) == sorted([here.id, there.id])
    assert here.state == there.state == "killed" and other.state == "running"


def test_a_halt_and_a_lane_stop_reach_a_capture_sensors_daemon_by_its_calls_start(home, real_stop_containers, monkeypatch):
    # No guard holds a capture container, so the kill by its labels is the one stop it has. Its daemon is no
    # daemon a sweep knows by itself; the call's start entry names it, and that is what leads the kill there.
    desktop, _ = two_daemons(monkeypatch, re_configured=False)
    sensor = fakebackend.FakeBackend(daemon=daemons.Daemon("sensor-a", "unix:///run/sensor-a.sock"), daemon_id="sensor-1")
    route = container.backend
    monkeypatch.setattr(container, "backend", lambda daemon=None: sensor if daemon is not None and daemon.host == sensor.daemon.host else route(daemon))
    first = sensor.place("lab-001", "capture")
    assert audit.stop_containers("lab-001", "capture") == [] and first.state == "running"  # no start, so nothing leads there
    started("sensor-a", sensor.daemon.host, "sensor-1")
    assert list(audit.stop_containers("lab-001", "capture")) == [first.id] and first.state == "killed"
    second = sensor.place("lab-001", "capture")
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert second.state == "killed"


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
    # the daemon id it was recorded on; a halt or a start from an older Knight says nothing of daemons and closes. A
    # daemon elsewhere with that id closes nothing. Failed before: it closed it whatever the recorded socket said, and with no
    # row for that socket at all.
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
    assert [w["seq"] for w in audit.open_starts([*entries, reached])] == [2, 3]
    elsewhere = reached["data"]["daemons"][0]
    for own, still in [
        ({"reached": False, "id": None}, [2, 3]),       # silent
        ({"reached": False, "id": "re-1"}, [2, 3]),     # said who it is, and its kill failed
        ({"reached": True, "id": "re-1"}, []),
        ({"reached": True, "id": "re-2"}, [2, 3]),      # another daemon stands at the socket now: a halt_incomplete closes that
        ({"reached": False, "id": "re-2"}, [2, 3]),     # another daemon's id, and its kill failed
    ]:
        for rows in ([{"name": "knight-re", "host": RE, **own}, elsewhere], [elsewhere, {"name": "knight-re", "host": RE, **own}]):
            assert [w["seq"] for w in audit.open_starts([*entries, e(7, "halt", daemons=rows)])] == still, own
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


def test_own_networks_on_knight_net_reads_its_lab_and_egress_subnets(monkeypatch, tmp_path):
    # knight-net's calls run guards behind knight-egress and reach knight-lab, so the screen reads
    # Knight's own networks there as it does on the lanes daemon; only knight-re, which carries no egress, reads none.
    # A pin: own_networks needs no edit, and this holds that knight-net is never skipped as knight-re is.
    from knight import authorize

    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    net = fakebackend.FakeBackend(daemon=daemons.Daemon("knight-net", f"unix://{sock}"), subnets=["172.18.0.0/16"], egress=["172.19.0.0/16"])
    fakebackend.install(monkeypatch, net)
    host = authorize.OwnNetwork(ipaddress.ip_network("198.51.100.20/32"), "address", "")
    monkeypatch.setattr(authorize, "host_networks", lambda: [host])
    assert authorize.own_networks(net.daemon) == [
        authorize.OwnNetwork(ipaddress.ip_network("172.19.0.0/16"), "docker", "knight-egress"),
        authorize.OwnNetwork(ipaddress.ip_network("172.18.0.0/16"), "docker", "knight-lab"),
        host,
    ]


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


# A started call with no outcome at a head is a call_started entry no call or
# osint_query entry at or before the head names as its start_entry. Only that entry is an outcome: an unstopped call
# has one, and a halt, a slot_release or a halt_incomplete writes none.
NO_OUTCOME_CASES = {
    "a start alone": ([("call_started", {})], [0]),
    "a call names it": ([("call_started", {}), ("call", {"start_entry": 0})], []),
    "an osint query names it": ([("call_started", {}), ("osint_query", {"start_entry": 0})], []),
    "an unstopped call names it": ([("call_started", {}), ("call", {"start_entry": 0, "unstopped": True})], []),
    "an abandoned call names it": ([("call_started", {}), ("call", {"start_entry": 0, "status": "abandoned"})], []),
    "a halt reached its daemon": ([("call_started", {"daemon": {"name": "knight-re", "host": "h", "id": "re-1"}}),
                                   ("halt", {"daemons": [{"name": "knight-re", "host": "h", "reached": True, "id": "re-1"}]})], [0]),
    "a slot_release names it": ([("call_started", {}), ("slot_release", {"start_entry": 0})], [0]),
    "a halt_incomplete replaced its daemon": ([("call_started", {}), ("halt_incomplete", {"daemons": [{"reported_id": "re-2", "entries": [0]}]})], [0]),
    "a call names another start": ([("call_started", {}), ("call_started", {}), ("call", {"start_entry": 1})], [0]),
    "a start_entry that is no whole number": ([("call_started", {}), ("call", {"start_entry": "0"}), ("call", {"start_entry": True}),
                                               ("call", {"start_entry": 0.0})], [0]),
    "data that is no mapping": ([("call_started", {}), ("call", None)], [0]),
    "a call with no start": ([("call", {"status": "refused"})], []),
    "a start a later osint query and call both name": ([("call_started", {}), ("osint_query", {"start_entry": 0}), ("call", {"start_entry": 0})], []),
}


def no_outcome_chain(steps):
    return [{"seq": n, "kind": kind, "data": data} for n, (kind, data) in enumerate(steps)]


@pytest.mark.parametrize("case", sorted(NO_OUTCOME_CASES))
def test_a_started_call_with_no_outcome_is_a_start_no_call_or_osint_query_names(case):
    # Failing first: audit had open_starts alone, which also keeps an unstopped call open and closes a start at a halt,
    # so nothing named the starts whose outcome no entry records.
    steps, want = NO_OUTCOME_CASES[case]
    assert [e["seq"] for e in audit.no_outcome_starts(no_outcome_chain(steps))] == want


def test_a_started_call_with_no_outcome_is_read_at_the_head_given():
    # The entries handed in are the chain at the head: the start is listed until its outcome is among them.
    entries = no_outcome_chain([("call_started", {}), ("plan", {}), ("call", {"start_entry": 0})])
    assert [e["seq"] for e in audit.no_outcome_starts(entries[:2])] == [0]
    assert audit.no_outcome_starts(entries) == []
    # An unstopped call is an outcome here, though open_starts keeps its start open for the next halt.
    unstopped = no_outcome_chain([("call_started", {}), ("call", {"start_entry": 0, "unstopped": True})])
    assert [e["seq"] for e in audit.open_starts(unstopped)] == [0] and audit.no_outcome_starts(unstopped) == []


@pytest.mark.parametrize("step", ["running", "failure"])
def test_the_halts_docker_ps_kill_and_exec_reach_the_command_line_with_their_time_limit(monkeypatch, step):
    # A pin: the halt's docker ps, kill and exec went through subprocess.run with PS_SECONDS at first, and go through
    # the bounded reader now, where no test read the limit; one that dropped it left each sweep thread stuck.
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
    """The fake docker command line, with each docker exec taking `delay` seconds, and each one at a guard in `stalled`
    held until the first docker kill is sent (30 seconds at most, a guard against a hang only).

    Returns the Popen stand in and what it saw: the moments the first docker kill and the last docker exec were sent,
    `stalled_at`, the moment the first stalled exec arrived, and `held_at_kill`, how many stalled execs were still
    unanswered when that kill was sent.
    """
    real, seen = docker.popen, {}
    inside: list[list[str]] = []
    lock, released = threading.Lock(), threading.Event()

    def popen(cmd, **kwargs):
        sub = dockerargv.sub(cmd)
        if sub == "exec":
            if dockerargv.args(cmd)[1] in stalled:
                with lock:
                    seen.setdefault("stalled_at", time.monotonic())
                    inside.append(cmd)
                released.wait(30)
                with lock:
                    inside.remove(cmd)
            else:
                time.sleep(delay)
            seen["exec"] = time.monotonic()
        if sub == "kill" and "kill" not in seen:
            with lock:
                seen["held_at_kill"] = len(inside)
            seen["kill"] = time.monotonic()
            released.set()
        return real(cmd, **kwargs)

    return popen, seen


def test_a_halt_starts_its_kill_within_the_drops_time_however_many_guards_there_are(home, real_stop_containers, real_drop_all, real_identity, monkeypatch, either_host):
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
    monkeypatch.setattr(subprocess, "run", on_the_port(docker.run, []))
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
    doc = audit.halt("lab-001", "drill", "tester")
    # The kill went while both stalled drops were still unanswered: an order, not a wall clock a loaded disk outruns
    # (cause a; it was the first kill within 1.5 s of the halt's start).
    assert seen["held_at_kill"] == 2, f"{seen['held_at_kill']} stalled drops were still unanswered when the first docker kill went"
    # And within the drops' own time of the first stalled drop being sent, with a slack of 3 s for the box: a halt that
    # held its kill back behind stalled drops past DROP_SECONDS fails here. The halt
    # file's write and the sweep's listing come before that moment, so a slow disk does not.
    held = seen["kill"] - seen["stalled_at"]
    assert held < guard.DROP_SECONDS + 3.0, f"the first docker kill came {held:.1f} seconds after the first stalled drop was sent"
    assert sorted(doc["guards_dropped"]) == sorted(guards[2:]) and engine.running == {} and sorted(engine.killed) == sorted(guards + tools)
    (row,) = doc["daemons"]
    assert row["reached"] is False and "did not answer the drop of 2 guards within 0.5 seconds" in row["error"]


def test_a_slow_halt_file_write_never_holds_the_kill_back_from_the_stalled_drops(home, real_stop_containers, real_drop_all, real_identity, monkeypatch):
    # The test above once timed the first kill against a 1.5 s literal, so a loaded disk's slow flush of
    # the halt file failed it, the kill's order unchanged (3.5 s in a whole suite). The halt file's write
    # made 1.1 s slower here, as such a flush: the kill still goes while both stalled drops are unanswered.
    from knight import paths

    real = paths.replace_private

    def slow(path, data):
        time.sleep(1.1)
        return real(path, data)

    monkeypatch.setattr(paths, "replace_private", slow)
    test_guards_whose_drop_stalls_never_hold_the_kill_back(home, real_stop_containers, real_drop_all, real_identity, monkeypatch)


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
    # The chain held no signer_pair entry, so the repair writes one just ahead of its own entry.
    assert audit.verify(chain) == 6
    marker, entry = audit.entries("lab-001")[-2:]
    data = entry["data"]
    assert marker["kind"] == audit.SIGNER_PAIR and marker["sync"] == "full" and marker["prev"] == head["hash"]
    assert entry["kind"] == "chain_repair" and entry["sync"] == "full" and entry["prev"] == marker["hash"]
    assert data["head"] == {"seq": 3, "hash": head["hash"]} and data["operator"] == "operator-1"
    assert data["length"] == len(TORN) and data["sha256"] == hashlib.sha256(TORN).hexdigest()
    assert data["signer"]["kind"] == "pair" and len(data["signer"]["signature_sha256"]) == 64 and "passkey" not in data
    # The statement the operator signed, with the pair, names this engagement, the head the fragment hung from and the fragment.
    signer.verify("repair", data["statement"].encode(), data["signature"], scope.public_pair(keys[1]))
    said = json.loads(data["statement"])
    assert said["engagement"] == "lab-001" and said["repair"] == "torn_tail" and said["head"] == data["head"]
    assert said["fragment"] == {"length": len(TORN), "sha256": hashlib.sha256(TORN).hexdigest()}
    # The chain takes writes again.
    audit.append("lab-001", "call", {"n": 5})
    assert audit.verify(chain) == 7


def test_repair_takes_a_chain_whose_older_entries_carry_no_marker(home, keys, tmp_path):
    # A chain an older Knight began and this one writes on: every entry from the first marked one on is marked.
    path = audit.chain_path("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    hand_chain(path, [False, False, True, True])
    tear(path)
    entry = audit.repair("lab-001", "operator-1", keys[0], keys[1], verified_scope=scope.verify(signed_lab(tmp_path, keys), keys[1]))
    # The signer_pair entry takes seq 4, just ahead of the repair.
    assert entry["seq"] == 5 and audit.verify(path) == 6
    assert audit.entries("lab-001")[4]["kind"] == audit.SIGNER_PAIR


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
    # The repair writes the chain's signer_pair entry just ahead of its own.
    assert not sidecar(home).exists() and audit.verify(chain) == 7
    assert [e["kind"] for e in audit.read("lab-001")[-2:]] == [audit.SIGNER_PAIR, "chain_repair"]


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


def test_sweep_leaves_out_knight_net_when_its_socket_cannot_be_read(home, real_stop_containers, monkeypatch):
    # audit.py 701: a knight-net instance volume that cannot be read is left out, and the other daemons are still swept.
    two_daemons(monkeypatch)

    def boom():
        raise OSError("the knight-net instance volume cannot be read")

    monkeypatch.setattr(daemons, "knight_net", boom)
    rows = audit.sweep("lab-001", entries=[])
    assert {r["name"] for r in rows} == {"desktop-linux", "knight-re"}


# --- marker_there and halt_there ---------------------------------------------
# Each helper is tested alone. Each looks at its file with os.lstat and never follows it, so
# only the file's absence reads as not there; a link to nowhere, a link loop, a folder at the path and a file that
# cannot be looked at all read as there. Each failed first: neither helper existed before A5.

THERE = {"marker_there": audit.closed_path, "halt_there": audit.halt_path}


@pytest.fixture(params=sorted(THERE))
def there(request, home):
    """The helper under test and the path it looks at, with that path's folder made."""
    path = THERE[request.param]("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    return getattr(audit, request.param), path


def test_a_helper_reads_no_file_as_not_there(there):
    helper, path = there
    assert not os.path.lexists(path)
    assert helper("lab-001") is False


def test_a_helper_reads_an_ordinary_file_as_there(there):
    helper, path = there
    path.write_text("{}")
    assert helper("lab-001") is True


@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop", "folder"])
def test_a_helper_reads_a_file_it_cannot_follow_as_there(there, shape):
    helper, path = there
    if shape == "folder":
        path.mkdir()
    else:
        os.symlink(path if shape == "link_loop" else path.parent / "nowhere", path)
        assert path.is_symlink() and not path.exists()
    assert helper("lab-001") is True


def test_a_helper_reads_a_file_it_may_not_look_at_as_there(there, monkeypatch):
    helper, path = there
    looked: list[str] = []
    real = os.lstat

    def lstat(name, *args, **kwargs):
        if os.fspath(name) == os.fspath(path):
            looked.append(os.fspath(name))
            raise PermissionError(errno.EACCES, "stand-in: may not look", os.fspath(name))
        return real(name, *args, **kwargs)

    monkeypatch.setattr(audit.os, "lstat", lstat)
    assert helper("lab-001") is True
    assert looked == [os.fspath(path)]


# --- marker_look and halt_look -------------------------------------------------
# A5, reads 16 and 17 (knight data status): each look gives the helper's answer and, with it, why when no look gave
# the answer, so a page that shows the state can say it saw no file. marker_there and halt_there are their first
# values. Each failed first: neither look existed before this commit.

LOOK = {"marker_look": audit.closed_path, "halt_look": audit.halt_path}


@pytest.fixture(params=sorted(LOOK))
def look(request, home):
    """The look under test and the path it looks at, with that path's folder made."""
    path = LOOK[request.param]("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    return getattr(audit, request.param), path


@pytest.mark.parametrize("shape", ["absent", "file", "link_to_nowhere", "link_loop", "folder"])
def test_a_look_that_lstat_answered_gives_no_reason(look, shape):
    asked, path = look
    if shape == "file":
        path.write_text("{}")
    elif shape == "folder":
        path.mkdir()
    elif shape != "absent":
        os.symlink(path if shape == "link_loop" else path.parent / "nowhere", path)
    assert asked("lab-001") == (shape != "absent", None)


@pytest.mark.parametrize("error, words", [
    (PermissionError(errno.EACCES, "stand-in: may not look"), "stand-in: may not look"),
    (OSError(), "OSError"),
])
def test_a_look_that_may_not_look_reads_there_and_gives_the_errors_own_words(look, monkeypatch, error, words):
    asked, path = look
    real = os.lstat

    def lstat(name, *args, **kwargs):
        if os.fspath(name) == os.fspath(path):
            raise error
        return real(name, *args, **kwargs)

    monkeypatch.setattr(audit.os, "lstat", lstat)
    assert asked("lab-001") == (True, words)
    name = asked.__name__.replace("_look", "_there")
    assert getattr(audit, name)("lab-001") is True


def test_a_look_opens_nothing(look, monkeypatch):
    # The dispatcher's first condition on reads 16 and 17: knight data status promises it opens nothing it counts, so
    # the look is lstat alone. Every way to open a file raises here, and the look still answers.
    asked, path = look
    path.write_text("{}")

    def refuse(*args, **kwargs):
        raise AssertionError(f"the look opened a file: {args!r}")

    # The patches end with the look: left in place, the patched os.open is still there when pytest removes the
    # passed test's folder at teardown, and that removal errors.
    with monkeypatch.context() as patched:
        patched.setattr(audit.os, "open", refuse)
        patched.setattr("builtins.open", refuse)
        patched.setattr(Path, "open", refuse)
        patched.setattr(Path, "read_bytes", refuse)
        patched.setattr(Path, "read_text", refuse)
        assert asked("lab-001") == (True, None)


def test_both_marker_refusals_take_the_helper_answer(home, monkeypatch):
    # The rule lives in one place: audit.marker_refusal and keystore._marker_refusal each ask audit.marker_there, so
    # its answer, either way, is theirs. Their words stay as E2 wrote them.
    from knight import keystore

    marker = audit.closed_path("lab-001")
    monkeypatch.setattr(audit, "marker_there", lambda engagement: True)
    assert not os.path.lexists(marker)
    assert audit.marker_refusal("lab-001") == (f"engagement lab-001 is closed ({marker}): it takes no call, no claim and "
                                               "no new key, whatever its audit chain holds; reopening it needs a new "
                                               "engagement id")
    assert keystore._marker_refusal("lab-001") == (f"engagement lab-001 is closed ({marker}): a closed engagement gets "
                                                   "no new key and none is read for it, whatever its audit chain holds, "
                                                   "and reopening it needs a new engagement id")
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("")
    monkeypatch.setattr(audit, "marker_there", lambda engagement: False)
    assert audit.marker_refusal("lab-001") is None and keystore._marker_refusal("lab-001") is None


# --- A5: the closed marker's readers look at it and never follow it ------------------------------------------------
# T1 and T2 of the plan. Each failed first: halted and resume asked closed_path(...).exists(), which follows a link,
# so a marker that is a link to nowhere or a link loop read as no marker.


def link_to_nowhere(path: Path, shape: str = "link_to_nowhere") -> Path:
    """Put a symbolic link at `path` that cannot be followed: to a name that is not there, or to itself."""
    path.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(path if shape == "link_loop" else path.parent / "nowhere", path)
    assert path.is_symlink() and not path.exists()
    return path


@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop"])
def test_halted_reads_a_closed_marker_it_cannot_follow_as_halted(home, shape):
    assert audit.halted("lab-001") is False
    link_to_nowhere(audit.closed_path("lab-001"), shape)
    assert not os.path.lexists(audit.halt_path("lab-001"))
    assert audit.halted("lab-001") is True


def test_resume_refuses_an_engagement_whose_closed_marker_is_a_link_to_nowhere(home, keys, tmp_path, idle_daemons):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    held, chain = halt.read_bytes(), audit.chain_path("lab-001").read_bytes()
    marker = link_to_nowhere(audit.closed_path("lab-001"))
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == f"engagement lab-001 is closed ({marker}); reopening it needs a new engagement id"
    # The halt stays, the chain takes no resume entry, and the marker is left as it was.
    assert halt.read_bytes() == held and audit.chain_path("lab-001").read_bytes() == chain
    assert marker.is_symlink() and audit.halted("lab-001")


# --- A5: the halt file's readers look at it and never follow it ------------------------------------------------------
# T15 and T16 of the plan. Each failed first: halted asked halt_path(...).exists(), which follows a link, so a halt file
# that is a link to nowhere or a link loop read as no halt; and resume read the halt file with read_bytes, which
# follows a link, so a halt file that is a link to a real file was lifted through it.


@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop"])
def test_halted_reads_a_halt_file_it_cannot_follow_as_halted(home, shape):
    assert audit.halted("lab-001") is False
    link_to_nowhere(audit.halt_path("lab-001"), shape)
    assert not os.path.lexists(audit.closed_path("lab-001"))
    assert audit.halted("lab-001") is True


HALT_LINKS = ["link_to_a_file", "link_to_nowhere"]


def halt_for_a_link(halt: Path, kind: str, tmp_path: Path) -> Path:
    """Put a link at the halt file's name in place of the file: to a real file that holds the same bytes, or to nowhere.
    Returns where the link leads."""
    held = halt.read_bytes()
    target = tmp_path / "held.json" if kind == "link_to_a_file" else halt.parent / "nowhere"
    if kind == "link_to_a_file":
        target.write_bytes(held)
    halt.unlink()
    os.symlink(target, halt)
    assert halt.is_symlink() and halt.exists() is (kind == "link_to_a_file")
    return target


def halt_unread(halt: Path) -> str:
    return (f"the halt file of engagement lab-001 ({halt}) is a link or cannot be read as a file: the halt is not lifted "
            "and the file is left as it is; knight halt lab-001 writes it again as a file, then knight resume lifts it")


def halt_a_folder(halt: Path) -> str:
    return (f"the halt file of engagement lab-001 ({halt}) is a folder: the halt is not lifted and the folder is left as "
            "it is; knight halt cannot write the file over a folder, so remove the folder and what it holds by hand, "
            "run knight halt lab-001, then knight resume lifts it")


def signing_watched(monkeypatch) -> list[str]:
    """The private key files resume loads to sign with, so a test sees whether it got past its first read of the halt file.
    Resume loads the operator's signer pair through scope.private_pair."""
    from knight import scope as scope_module

    loaded: list[str] = []
    real = scope_module.private_pair
    monkeypatch.setattr(scope_module, "private_pair", lambda path: loaded.append(os.fspath(path)) or real(path))
    return loaded


@pytest.mark.parametrize("kind", HALT_LINKS)
def test_resume_refuses_a_halt_file_that_is_a_link(home, keys, tmp_path, idle_daemons, monkeypatch, kind):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    chain = audit.chain_path("lab-001").read_bytes()
    target = halt_for_a_link(halt, kind, tmp_path)
    loaded = signing_watched(monkeypatch)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == halt_unread(halt)
    # Refused at the first read, before the key is loaded to sign: the read under the chain's lock is never reached.
    assert loaded == []
    # The link stays as it was, the chain takes no resume entry, and the engagement is still halted.
    assert halt.is_symlink() and Path(os.readlink(halt)) == target
    assert audit.chain_path("lab-001").read_bytes() == chain and audit.halted("lab-001")
    # The way out the words name: a halt writes its file by rename, over the link, and that halt is lifted.
    audit.halt("lab-001", "drill", "tester")
    assert not halt.is_symlink()
    assert audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)["kind"] == "resume"
    assert not os.path.lexists(halt) and not audit.halted("lab-001")


# How long a read of a halt file may take in a test before the test gives up; the read itself takes no time.
BLOCK_SECONDS = 20


class Blocked(AssertionError):
    """A read that should answer at once was still waiting. No OSError: the reader under test turns an OSError into its
    own refusal, which would hide the wait as the very refusal the test expects."""


@contextlib.contextmanager
def never_blocks(what):
    """Fail the test, by name, when the body is still running after BLOCK_SECONDS. A pipe at a file's name blocks whoever
    opens it for reading until a writer comes, so a reader that lost its guard would otherwise hang its test, and a
    mutation slot with it, for as long as the tool's own clock allows. The body must run in the main thread."""

    def give_up(*args):
        raise Blocked(f"{what} was still waiting after {BLOCK_SECONDS} seconds")

    before = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(BLOCK_SECONDS)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


@pytest.mark.parametrize("shape", ["folder", "fifo"])
def test_resume_refuses_a_halt_file_that_is_not_an_ordinary_file(home, keys, tmp_path, idle_daemons, monkeypatch, shape):
    # Read through O_NOFOLLOW and O_NONBLOCK, a pipe at the halt file's name opens and reads empty: only the check that
    # the descriptor is an ordinary file refuses it.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    chain = audit.chain_path("lab-001").read_bytes()
    halt.unlink()
    loaded = signing_watched(monkeypatch)
    if shape == "folder":
        halt.mkdir()
    else:
        os.mkfifo(halt, 0o600)
    with never_blocks("resume's read of the halt file"), pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    # A rename cannot replace a folder, so its words say to remove it by hand first (failed
    # first: the folder had the words for a link, whose way out, knight halt, fails on a folder).
    assert str(refused.value) == (halt_a_folder(halt) if shape == "folder" else halt_unread(halt)) and loaded == []
    assert (halt.is_dir() if shape == "folder" else stat.S_ISFIFO(os.lstat(halt).st_mode))
    assert audit.chain_path("lab-001").read_bytes() == chain and audit.halted("lab-001")


@pytest.mark.parametrize("kind", HALT_LINKS)
def test_resume_refuses_a_halt_file_swapped_for_a_link_while_it_was_signed(home, keys, tmp_path, idle_daemons, monkeypatch,
                                                                          kind):
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    chain = audit.chain_path("lab-001").read_bytes()
    swapped: list[Path] = []
    real = passkey.note_counter

    def swap(signer):
        # After the first read and the signature, before the resume entry's check under the chain's write lock.
        swapped.append(halt_for_a_link(halt, kind, tmp_path))
        return real(signer)

    monkeypatch.setattr(passkey, "note_counter", swap)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == halt_unread(halt)
    assert len(swapped) == 1 and halt.is_symlink() and Path(os.readlink(halt)) == swapped[0]
    # The policy record resume writes before its entry may land; the resume entry does not, and the halt stands.
    assert all(e["kind"] != "resume" for e in audit.read("lab-001")) and audit.halted("lab-001")
    assert audit.chain_path("lab-001").read_bytes().startswith(chain)


def test_resume_refuses_a_halt_file_swapped_for_a_pipe_while_it_was_signed(home, keys, tmp_path, idle_daemons, monkeypatch):
    # Resume's second read of the halt file runs under the chain's write lock, so a pipe
    # put at that name after the signature must be refused at once in the fixed words, and the lock let go. Opened
    # without O_NONBLOCK, the pipe waits for a writer that never comes while the lock is held. Failed first with
    # O_NONBLOCK dropped from _halt_bytes by hand: the alarm fired at that second read.
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    chain = audit.chain_path("lab-001").read_bytes()
    swapped: list[bool] = []
    real = passkey.note_counter

    def swap(signer):
        # After the first read and the signature, before the resume entry's check under the chain's write lock.
        halt.unlink()
        os.mkfifo(halt, 0o600)
        swapped.append(True)
        return real(signer)

    monkeypatch.setattr(passkey, "note_counter", swap)
    with never_blocks("resume's second read of the halt file"), pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == halt_unread(halt)
    assert swapped == [True] and stat.S_ISFIFO(os.lstat(halt).st_mode)
    # The policy record resume writes before its entry may land; the resume entry does not, and the halt stands.
    assert all(e["kind"] != "resume" for e in audit.read("lab-001")) and audit.halted("lab-001")
    assert audit.chain_path("lab-001").read_bytes().startswith(chain)
    # The chain's write lock was let go: the next writer gets in at once.
    with never_blocks("an append after the refused resume"):
        after = audit.append("lab-001", "call", {"n": 1})
    assert audit.read("lab-001")[-1] == after


@pytest.mark.parametrize("folder", ["audit", "halt", None])
def test_resume_refuses_a_halt_file_it_cannot_find_while_it_was_signed(home, keys, tmp_path, idle_daemons, monkeypatch,
                                                                       folder):
    # halt_path raises OSError when it cannot list the halt or audit folder (_one_case). Before the fix resume's second
    # read caught it and refused. Failed first: _halt_bytes built the path outside its own try, so
    # that PermissionError left the chain's check and resume untranslated. The words name the folder
    # that could not be listed and the error, since it can be the audit folder (failed first: they said "its folder").
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    held = halt.read_bytes()
    real_path, real_counter = audit.halt_path, passkey.note_counter
    unlisted: list[bool] = []
    unlisted_folder = os.fspath(home / folder) if folder else None

    def halt_path(engagement, *args, **kwargs):
        if unlisted:
            raise PermissionError(errno.EACCES, "stand-in: may not list", *([] if folder is None else [unlisted_folder]))
        return real_path(engagement, *args, **kwargs)

    def after_signing(signer):
        # After the first read and the signature, before the resume entry's check under the chain's write lock.
        unlisted.append(True)
        return real_counter(signer)

    monkeypatch.setattr(audit, "halt_path", halt_path)
    monkeypatch.setattr(passkey, "note_counter", after_signing)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    where = unlisted_folder or "the halt or audit folder"
    assert str(refused.value) == (f"the halt file of engagement lab-001 cannot be looked up: {where} cannot be listed "
                                  "(stand-in: may not list): the halt is not lifted and the file is left as it is; once "
                                  "that folder can be read, knight resume lifts it")
    assert unlisted == [True]
    unlisted.clear()
    assert all(e["kind"] != "resume" for e in audit.read("lab-001"))
    assert halt.read_bytes() == held and audit.halted("lab-001")


def halt_unsearched(halt: Path, strerror: str) -> str:
    return (f"the halt file of engagement lab-001 ({halt}) cannot be looked at ({strerror}): the halt is not lifted and "
            "the file is left as it is; knight halt cannot write the file in a folder it cannot search, so put the halt "
            "folder right by hand, run knight halt lab-001, then knight resume lifts it")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads through any mode")
@pytest.mark.parametrize("shape", ["unsearchable_folder", "unreadable_file"])
@pytest.mark.parametrize("when", ["first_read", "second_read"])
def test_resume_refuses_a_halt_file_in_a_folder_it_cannot_search(home, keys, tmp_path, idle_daemons, monkeypatch, shape,
                                                                when):
    # A halt folder that can be listed but not searched hides the halt file, which reads as
    # halted (audit._there), and knight halt cannot write in it either, so resume names the error and says to put the
    # folder right by hand. Failed first: it gave the words for a link, whose way out, knight halt, fails there. A
    # halt file that cannot be read in a folder that can be searched keeps those words, since knight halt writes it
    # again by rename.
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    held, chain = halt.read_bytes(), audit.chain_path("lab-001").read_bytes()
    shut = halt.parent if shape == "unsearchable_folder" else halt
    mode = stat.S_IMODE(os.stat(shut).st_mode)
    loaded = signing_watched(monkeypatch)
    real_counter = passkey.note_counter

    def close_up() -> None:
        # The folder can be listed but not searched; the file can be neither read nor written.
        os.chmod(shut, 0o600 if shape == "unsearchable_folder" else 0o000)

    def after_signing(signer):
        # After the first read and the signature, before the resume entry's check under the chain's write lock.
        close_up()
        return real_counter(signer)

    if when == "first_read":
        close_up()
    else:
        monkeypatch.setattr(passkey, "note_counter", after_signing)
    try:
        with pytest.raises(audit.AuditError) as refused:
            audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
        assert audit.halted("lab-001")
    finally:
        os.chmod(shut, mode)
    assert str(refused.value) == (halt_unsearched(halt, os.strerror(errno.EACCES)) if shape == "unsearchable_folder"
                                  else halt_unread(halt))
    assert (loaded == []) is (when == "first_read")
    assert halt.read_bytes() == held and all(e["kind"] != "resume" for e in audit.read("lab-001"))
    assert audit.chain_path("lab-001").read_bytes().startswith(chain)
    # The way out the words name: once the folder is right, a halt writes its file again and that halt is lifted.
    monkeypatch.setattr(passkey, "note_counter", real_counter)
    audit.halt("lab-001", "drill", "tester")
    assert audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)["kind"] == "resume"
    assert not os.path.lexists(halt) and not audit.halted("lab-001")


def test_resume_refuses_a_halt_file_removed_while_it_was_signed(home, keys, tmp_path, idle_daemons, monkeypatch):
    # A halt file that is gone at the second read is no folder that cannot be searched, so it
    # keeps the words for a file that cannot be read, whose way out, knight halt, works.
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    real_counter = passkey.note_counter

    def after_signing(signer):
        halt.unlink()
        return real_counter(signer)

    monkeypatch.setattr(passkey, "note_counter", after_signing)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == halt_unread(halt)
    assert all(e["kind"] != "resume" for e in audit.read("lab-001")) and not os.path.lexists(halt)


@pytest.mark.parametrize("call", ["read", "fstat"])
@pytest.mark.parametrize("when", ["first_read", "second_read"])
def test_resume_refuses_a_halt_file_it_cannot_read(home, keys, tmp_path, idle_daemons, monkeypatch, call, when):
    # A halt file that opens but cannot be read, or whose descriptor cannot be looked at, is
    # refused in the same fixed words as a link, at either read; no other test reaches that arm of _halt_bytes, so
    # with it removed an EIO left resume as an OSError. Shown to fail on that hand mutant.
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    held = halt.read_bytes()
    opened: set[int] = set()
    failed: list[int] = []
    armed = [when == "first_read"]
    real = {name: getattr(audit.os, name) for name in ("open", "close", call)}

    def opening(path, *args, **kwargs):
        fd = real["open"](path, *args, **kwargs)
        if os.fspath(path) == os.fspath(halt):
            opened.add(fd)
        return fd

    def closing(fd):
        opened.discard(fd)
        return real["close"](fd)

    def failing(fd, *args, **kwargs):
        # Only the halt file's own descriptor, and only once armed; every other descriptor reads as it does.
        if armed[0] and fd in opened:
            failed.append(fd)
            raise OSError(errno.EIO, "stand-in: input/output error")
        return real[call](fd, *args, **kwargs)

    real_counter = passkey.note_counter

    def after_signing(signer):
        armed[0] = True
        return real_counter(signer)

    monkeypatch.setattr(audit.os, "open", opening)
    monkeypatch.setattr(audit.os, "close", closing)
    monkeypatch.setattr(audit.os, call, failing)
    monkeypatch.setattr(passkey, "note_counter", after_signing)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == halt_unread(halt)
    assert len(failed) == 1 and opened == set()
    armed[0] = False
    assert all(e["kind"] != "resume" for e in audit.read("lab-001"))
    assert halt.read_bytes() == held and audit.halted("lab-001")


# --- A5: who may call closed_path and halt_path -----------------------------------------------------------------------
# An allow-list of callers, and not a search for method names. A reader
# that binds the path to a name first (p = closed_path(e); p.exists()), or reads it by stat, os.access or open, slips
# past a search for `.exists()`; here it is a caller the list does not hold. Every reference to either builder under
# src/knight counts: a call, a bare name, an attribute, a name imported from audit, and the builder's name as a string
# (getattr). Only the builder's own call, alone in the braces of an f-string (f"closed ({closed_path(e)})"), names the
# path in words, and only when that f-string holds text of its own and is returned or given to an error or a Refusal;
# any other reference gives the path to its function, a read of it inside the braces included, and so does an
# f-string bound to a name, cut, or handed to any other call, so a caller listed for its words alone may neither bind
# the path nor read it. The guard reads one function at a time: what a caller does with words it returns is its own
# caller's business, which is why each caller is listed by name with its reason. Failed first on E2's head, where the
# thirteen reads of the marker and the two of the halt file by `.exists()`, resume's two reads of the halt file by
# `read_bytes` and keystore._marker_refusal's own lstat were references the list does not allow.

BUILDERS = frozenset({"closed_path", "halt_path"})

# (file under src/knight, the enclosing function's qualified name, builder, "words" inside an f-string or "path"):
# (how many such references, why it may).
ALLOWED_BUILDER_CALLERS: dict[tuple[str, str, str, str], tuple[int, str]] = {
    ("audit.py", "marker_look", "closed_path", "path"): (1, "the helper: looks at the marker by lstat, never follows it; "
                                                            "marker_there is its first value"),
    ("audit.py", "halt_look", "halt_path", "path"): (1, "the helper: looks at the halt file by lstat, never follows it; "
                                                        "halt_there is its first value"),
    ("close.py", "_mark", "closed_path", "path"): (1, "the writer: makes the marker by rename (replace_private)"),
    ("audit.py", "halt", "halt_path", "path"): (1, "the writer: makes the halt file by rename (replace_private)"),
    ("audit.py", "_halt_file_seen", "halt_path", "path"): (1, "the halt's stopped pass, before it takes a dead call's lease: the path the halt wrote (strict=False, as "
                                                               "the writer), looked at by lstat through _there and never followed; any doubt reads as not there"),
    ("close.py", "_not_halted", "halt_path", "path"): (1, "close's precondition: an ordinary halt file by lstat, never followed"),
    ("audit.py", "_halt_bytes", "halt_path", "path"): (1, "resume's read of the halt file: O_NOFOLLOW, an ordinary file alone"),
    ("audit.py", "_lift_file", "halt_path", "path"): (1, "renames the halt file aside under the chain's lock, and removes it only when it is the resumed halt's"),
    ("audit.py", "resume", "closed_path", "words"): (1, "names the marker in its refusal"),
    ("audit.py", "marker_refusal", "closed_path", "words"): (1, "names the marker in its refusal"),
    ("keystore.py", "_marker_refusal", "closed_path", "words"): (1, "names the marker in its refusal"),
    ("records.py", "_closed", "closed_path", "words"): (1, "names the marker in its refusal"),
}


def builder_references(source: str, name: str) -> collections.Counter[tuple[str, str, str, str]]:
    """Every reference to closed_path or halt_path in one file's source, counted by (file, enclosing function, builder,
    "words" when it is the called builder of a call that is the whole of the braces of an f-string that is words, and
    "path" when not).

    The enclosing function is its qualified name (Class.method, outer.inner), or <module> outside any function."""
    found: collections.Counter[tuple[str, str, str, str]] = collections.Counter()
    scope: list[str] = []
    tree = ast.parse(source)
    parents = {id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

    def said(text: ast.AST) -> bool:
        """Whether an f-string is words: it holds text of its own, and it is returned, or given to an error or a
        Refusal, as it is or as a branch of a conditional. Bound to a name, cut, or handed to any other call, it can
        be read as a path, so it is not."""
        if not isinstance(text, ast.JoinedStr) or not any(isinstance(part, ast.Constant) for part in text.values):
            return False
        node, parent = text, parents.get(id(text))
        while isinstance(parent, ast.keyword) or (isinstance(parent, ast.IfExp) and node is not parent.test):
            node, parent = parent, parents.get(id(parent))
        if isinstance(parent, ast.Return):
            return True
        if isinstance(parent, ast.Call) and node is not parent.func:
            callee = parent.func.id if isinstance(parent.func, ast.Name) else getattr(parent.func, "attr", "")
            return callee.endswith("Error") or callee == "Refusal"
        return False

    # The builder named by a call that is the whole value of an f-string's braces, f"closed ({audit.closed_path(e)})",
    # in an f-string that is words (`said`). Its arguments, and anything wrapped around the call, are not words.
    in_words = {id(node.value.func) for node in ast.walk(tree)
                if isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name | ast.Attribute) and said(parents.get(id(node)))}

    def visit(node: ast.AST) -> None:
        builder = None
        if isinstance(node, ast.Name):
            builder = node.id
        elif isinstance(node, ast.Attribute):
            builder = node.attr
        elif isinstance(node, ast.alias):
            builder = node.name.rsplit(".", 1)[-1]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            builder = node.value
        if builder in BUILDERS:
            found[(name, ".".join(scope) or "<module>", str(builder), "words" if id(node) in in_words else "path")] += 1
        named = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            scope.append(node.name)
        for child in ast.iter_child_nodes(node):
            visit(child)
        if named:
            scope.pop()

    visit(tree)
    return found


def test_the_guard_finds_a_builder_however_it_is_reached():
    # The shapes a reader could take past a search for `.exists()`, each found at its enclosing function, and a path
    # bound to a name before it is put in words counted as a path.
    source = (
        "import os\n"
        "from knight import audit\n"
        "from knight.audit import halt_path as hp\n"
        "def bound(engagement):\n"
        "    p = audit.closed_path(engagement)\n"
        "    return p.exists()\n"
        "def by_stat(engagement):\n"
        "    return os.stat(closed_path(engagement))\n"
        "class Holder:\n"
        "    def check(self, engagement):\n"
        "        def inner():\n"
        "            build = audit.halt_path\n"
        "            return os.access(build(engagement), os.F_OK)\n"
        "        return inner()\n"
        "def said(engagement):\n"
        "    return f'closed ({audit.closed_path(engagement)})'\n"
        "def bound_then_said(engagement):\n"
        "    p = audit.closed_path(engagement)\n"
        "    return f'closed ({p})' if os.path.lexists(p) else None\n"
        "opened = open(getattr(audit, 'closed_path')('lab-001'))\n"
        "def read_in_words(engagement):\n"
        "    return f'{audit.closed_path(engagement).exists()}'\n"
        "def opened_in_words(engagement):\n"
        "    return f'{open(audit.halt_path(engagement)).read()}'\n"
        "def handed_over_in_words(engagement):\n"
        "    return f'{audit.closed_path}'\n"
        "def read_through_a_string(engagement):\n"
        "    return Path(f'{audit.closed_path(engagement)}').exists()\n"
        "def stat_through_a_string(engagement):\n"
        "    return os.stat(f'{audit.halt_path(engagement)}')\n"
        "def lexists_through_a_string(engagement):\n"
        "    return os.path.lexists(f'{audit.closed_path(engagement)}')\n"
        "def opened_through_a_string(engagement):\n"
        "    return open(f'{audit.closed_path(engagement)}').read()\n"
        "def returned_alone(engagement):\n"
        "    return f'{audit.halt_path(engagement)}'\n"
        "def text_handed_to_a_reader(engagement):\n"
        "    return os.access(f'//{audit.closed_path(engagement)}', os.F_OK)\n"
        "def text_cut_then_read(engagement):\n"
        "    return open(f'x{audit.halt_path(engagement)}'[1:])\n"
        "def text_bound_first(engagement):\n"
        "    said = f'closed ({audit.closed_path(engagement)})'\n"
        "    return os.path.exists(said[8:-1])\n"
        "def raised_in_words(engagement, shut):\n"
        "    raise AuditError(None if shut else f'closed ({audit.closed_path(engagement)})')\n"
        "def refused_in_words(engagement):\n"
        "    return Refusal(code='closed', reason=f'closed ({audit.halt_path(engagement)})')\n"
    )
    assert builder_references(source, "x.py") == collections.Counter({
        ("x.py", "<module>", "halt_path", "path"): 1,
        ("x.py", "bound", "closed_path", "path"): 1,
        ("x.py", "by_stat", "closed_path", "path"): 1,
        ("x.py", "Holder.check.inner", "halt_path", "path"): 1,
        ("x.py", "said", "closed_path", "words"): 1,
        ("x.py", "bound_then_said", "closed_path", "path"): 1,
        ("x.py", "<module>", "closed_path", "path"): 1,
        # Inside an f-string only the builder's own call, alone in its braces, names the path in words; a read of it
        # there, or the builder itself handed over, is a path (failed first: each read as words).
        ("x.py", "read_in_words", "closed_path", "path"): 1,
        ("x.py", "opened_in_words", "halt_path", "path"): 1,
        ("x.py", "handed_over_in_words", "closed_path", "path"): 1,
        # Words are an f-string with text of its own that is returned, or given to an error or a Refusal; the builder's
        # call alone in an f-string, or an f-string handed to anything else, is a path (failed
        # first: each of these eight read as words).
        ("x.py", "read_through_a_string", "closed_path", "path"): 1,
        ("x.py", "stat_through_a_string", "halt_path", "path"): 1,
        ("x.py", "lexists_through_a_string", "closed_path", "path"): 1,
        ("x.py", "opened_through_a_string", "closed_path", "path"): 1,
        ("x.py", "returned_alone", "halt_path", "path"): 1,
        ("x.py", "text_handed_to_a_reader", "closed_path", "path"): 1,
        ("x.py", "text_cut_then_read", "halt_path", "path"): 1,
        ("x.py", "text_bound_first", "closed_path", "path"): 1,
        ("x.py", "raised_in_words", "closed_path", "words"): 1,
        ("x.py", "refused_in_words", "halt_path", "words"): 1,
    })


def test_only_the_listed_callers_reach_the_closed_marker_or_the_halt_file():
    src = ROOT / "src" / "knight"
    found: collections.Counter[tuple[str, str, str, str]] = collections.Counter()
    for path in sorted(src.rglob("*.py")):
        found += builder_references(path.read_text(encoding="utf-8"), path.relative_to(src).as_posix())
    allowed = {key: count for key, (count, _) in ALLOWED_BUILDER_CALLERS.items()}
    unlisted = sorted(f"{' '.join(key)} x{n}" for key, n in found.items() if key not in allowed)
    miscounted = sorted(f"{' '.join(key)}: {found[key]}, listed {n}" for key, n in allowed.items() if found[key] != n)
    # A new caller reads the marker or the halt file through audit.marker_there or audit.halt_there; one that must
    # name the path joins the list with its reason. A listed caller that no longer calls leaves the list.
    assert unlisted == [] and miscounted == [], "\n".join(["not on the list:", *unlisted, "listed, a count differs:", *miscounted])


def test_resume_reads_the_whole_halt_file_it_compares(home, idle_daemons):
    # A mutation run's survivors: audit.py 660@422f0420 (the read loop's condition negated),
    # 661@53ebd37a (its append deleted) and 666@140575ee (its return deleted): with any of them _halt_bytes gave the
    # same b"" or None for every halt file, so resume's two reads always matched and no test saw it. Failed first on
    # each. The second file is three reads and a bit long. Each read closes its descriptor (665, os.close).
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    held = halt.read_bytes()
    longer = bytes(range(256)) * (3 * 65536 // 256) + b"tail"
    before = len(os.listdir("/dev/fd"))
    assert held and audit._halt_bytes("lab-001") == held
    halt.write_bytes(longer)
    assert audit._halt_bytes("lab-001") == longer
    assert len(os.listdir("/dev/fd")) == before


@pytest.mark.parametrize("shape", ["folder", "fifo"])
def test_a_halt_file_read_that_refuses_closes_its_descriptor(home, idle_daemons, shape):
    # The read that refuses a folder or a pipe at the halt file's name closes what it opened, as the good read does
    # (os.close in the finally of _halt_bytes).
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    halt.unlink()
    if shape == "folder":
        halt.mkdir(mode=0o700)
    else:
        os.mkfifo(halt, 0o600)
    before = len(os.listdir("/dev/fd"))
    with never_blocks("the refused read of the halt file"), pytest.raises(audit.AuditError):
        audit._halt_bytes("lab-001")
    assert len(os.listdir("/dev/fd")) == before


def test_resume_refuses_a_halt_file_that_changed_while_it_was_signed(home, keys, tmp_path, idle_daemons, monkeypatch):
    # A halt writes its file before its chain entry, so a halt file that changed between resume's two reads is a newer
    # halt the chain does not show yet: resume refuses, writes no resume entry and leaves the new file (same_halt).
    # Failed first on 660@422f0420 and 661@53ebd37a, which made both reads b"": the resume went through and lifted
    # the newer halt. No other test reached this refusal.
    from knight import passkey

    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    halt = audit.halt_path("lab-001")
    newer = halt.read_bytes() + b"a newer halt\n"
    real_counter = passkey.note_counter
    changed: list[bool] = []

    def after_signing(signer):
        # After the first read and the signature, before the resume entry's check under the chain's write lock; the
        # new file lands by rename, as knight halt writes it.
        fresh = halt.with_name(halt.name + ".newer")
        fresh.write_bytes(newer)
        os.chmod(fresh, 0o600)
        os.replace(fresh, halt)
        changed.append(True)
        return real_counter(signer)

    monkeypatch.setattr(passkey, "note_counter", after_signing)
    with pytest.raises(audit.AuditError) as refused:
        audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)
    assert str(refused.value) == ("a newer halt landed while this resume was signed: the halt file changed; run knight "
                                  "resume again to lift it")
    assert changed == [True]
    assert all(e["kind"] != "resume" for e in audit.read("lab-001"))
    assert halt.read_bytes() == newer and audit.halted("lab-001")


# --- A resume never erases a halt it does not name ---------------------------------------------
# resume wrote its entry, let the chain's lock go and only then removed the halt file by its name, so a halt that landed
# between the two was erased: the engagement ran on beside a halt nobody had lifted. And a resume run while a halt was
# still sweeping, its file written and its entry not, lifted that halt under the name of an older one.


def halt_lands(reason="a newer halt"):
    """What `knight halt` does first, whatever anybody holds: its file, by rename. Its bytes; its entry comes later."""
    doc = {"engagement": "lab-001", "halted": True, "reason": reason, "by": "someone else", "time": audit._now()}
    raw = json.dumps(doc).encode()
    paths.private_dir(audit.halt_path("lab-001").parent)
    paths.replace_private(audit.halt_path("lab-001"), raw)
    return raw


def lift(keys, verified):
    return audit.resume("lab-001", "operator-1", keys[0], keys[1], verified_scope=verified)


@pytest.mark.parametrize("moment", ["when the entry is written", "when the lock is let go", "after the file is taken aside"])
def test_a_halt_that_lands_beside_a_resume_stands(home, keys, tmp_path, idle_daemons, monkeypatch, moment):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    landed: list[bytes] = []

    def land():
        if not landed:
            landed.append(halt_lands())

    if moment == "when the entry is written":
        real_write = audit._write_entry

        def write(fd, line, *args):
            real_write(fd, line, *args)
            if b'"kind": "resume"' in line:
                land()

        monkeypatch.setattr(audit, "_write_entry", write)
    elif moment == "when the lock is let go":
        real_append = audit.append

        def append(engagement, kind, *args, **kwargs):
            entry = real_append(engagement, kind, *args, **kwargs)
            if kind == "resume":
                land()
            return entry

        monkeypatch.setattr(audit, "append", append)
    else:
        real_rename = os.rename

        def rename(src, dst, **kwargs):
            real_rename(src, dst, **kwargs)
            if os.fspath(src) == os.fspath(audit.halt_path("lab-001")):
                land()

        monkeypatch.setattr(audit.os, "rename", rename)
    entry = lift(keys, verified)
    assert entry["kind"] == "resume" and entry["data"]["halt_entry"]["seq"] == 0
    assert len(landed) == 1, "the halt never landed, so this shows nothing"
    # The newer halt's own file, byte for byte, and nothing left beside it.
    assert audit.halted("lab-001") and audit.halt_path("lab-001").read_bytes() == landed[0]
    assert os.listdir(audit.halt_path("lab-001").parent) == ["lab-001.json"]


def test_every_look_reads_halted_while_a_newer_halts_file_is_taken_aside_and_put_back(home, keys, tmp_path, idle_daemons, monkeypatch):
    # The file is renamed aside to be compared, so for a moment nothing stands at its name. No reader may take that for
    # a lifted halt: every step of it is stopped at here, and the kill switch asked.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    seen: list[tuple[str, bool]] = []
    real_write = audit._write_entry

    def write(fd, line, *args):
        real_write(fd, line, *args)
        if b'"kind": "resume"' in line:
            halt_lands()

    def watched(name):
        real = getattr(os, name)

        def step(*args, **kwargs):
            mine = any(os.fspath(a).startswith(os.fspath(audit.halt_path("lab-001").parent)) for a in args if isinstance(a, (str, os.PathLike)))
            if mine:
                seen.append((f"before {name}", audit.halted("lab-001")))
            done = real(*args, **kwargs)
            if mine:
                seen.append((f"after {name}", audit.halted("lab-001")))
            return done

        return step

    monkeypatch.setattr(audit, "_write_entry", write)
    for name in ("rename", "link", "unlink"):
        monkeypatch.setattr(audit.os, name, watched(name))
    lift(keys, verified)
    assert [name for name, _ in seen] == ["before rename", "after rename", "before link", "after link", "before unlink", "after unlink"]
    assert all(halted for _, halted in seen), seen


def test_a_still_newer_halt_is_not_replaced_by_the_one_put_back(home, keys, tmp_path, idle_daemons, monkeypatch):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    real_write, real_link = audit._write_entry, os.link
    landed: list[bytes] = []

    def write(fd, line, *args):
        real_write(fd, line, *args)
        if b'"kind": "resume"' in line:
            landed.append(halt_lands("the second halt"))

    def link(src, dst, **kwargs):
        landed.append(halt_lands("the third halt"))
        return real_link(src, dst, **kwargs)

    monkeypatch.setattr(audit, "_write_entry", write)
    monkeypatch.setattr(audit.os, "link", link)
    lift(keys, verified)
    assert len(landed) == 2 and audit.halt_path("lab-001").read_bytes() == landed[1] and audit.halted("lab-001")
    assert os.listdir(audit.halt_path("lab-001").parent) == ["lab-001.json"]


@pytest.mark.parametrize("fails", ["rename", "link", "unlink"])
def test_a_step_that_fails_while_the_file_is_lifted_leaves_the_engagement_halted_and_a_way_out(home, keys, tmp_path, idle_daemons, monkeypatch, fails):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    real_write = audit._write_entry

    def write(fd, line, *args):
        real_write(fd, line, *args)
        if fails == "link" and b'"kind": "resume"' in line:
            halt_lands()

    def failing(*args, **kwargs):
        raise PermissionError(errno.EACCES, "stand-in: may not")

    with monkeypatch.context() as broken:
        broken.setattr(audit, "_write_entry", write)
        broken.setattr(audit.os, fails, failing)
        with pytest.raises(OSError, match="stand-in: may not"):
            lift(keys, verified)
        assert audit.halted("lab-001")
    assert audit.halted("lab-001") and audit.read("lab-001")[-1]["kind"] == "resume"
    # The way out is the one every refusal of a halt file names: halt again, then resume.
    audit.halt("lab-001", "again", "tester")
    lift(keys, verified)
    assert not audit.halted("lab-001") and os.listdir(audit.halt_path("lab-001").parent) == []


@pytest.mark.parametrize("older", [False, True])
def test_a_resume_run_while_a_halt_is_still_at_work_is_refused_and_lifts_nothing(home, keys, tmp_path, idle_daemons, older):
    # halt writes its file first and its entry last, up to three minutes later. The chain shows no halt left to lift, or
    # an older one: a resume that signed for that one took the newer halt's file with it.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    if older:
        audit.halt("lab-001", "drill", "tester")
    else:
        audit.append("lab-001", "call", {"n": 1})
    raw = halt_lands("still sweeping")
    before = audit.chain_path("lab-001").read_bytes()
    with pytest.raises(audit.AuditError) as refused:
        lift(keys, verified)
    assert "does not record the halt its halt file is of" in str(refused.value) and "run knight halt lab-001 again" in str(refused.value)
    assert audit.halted("lab-001") and audit.halt_path("lab-001").read_bytes() == raw and audit.chain_path("lab-001").read_bytes() == before
    # Once its entry is in, that halt is the one lifted, by name.
    recorded = audit.append("lab-001", "halt", {**json.loads(raw), "daemons": []})
    entry = lift(keys, verified)
    assert entry["data"]["halt_entry"] == {"seq": recorded["seq"], "hash": recorded["hash"]} and not audit.halted("lab-001")


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b"{}", b'{"engagement": "lab-001", "by": "tester", "time": null}', b"[" * 200000])
def test_a_halt_file_that_is_no_halt_document_is_recorded_by_nothing(home, keys, tmp_path, idle_daemons, raw):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    audit.halt_path("lab-001").write_bytes(raw)
    with pytest.raises(audit.AuditError, match="does not record the halt its halt file is of"):
        lift(keys, verified)
    assert audit.halted("lab-001") and all(e["kind"] != "resume" for e in audit.read("lab-001"))


def test_the_next_resume_removes_the_file_a_resume_left_that_died_right_after_its_entry(home, keys, tmp_path, idle_daemons):
    # A resume that ended between its entry and the file's removal, by an older Knight or a kill, leaves the file of a
    # halt the chain has lifted. The chain records that halt, so the next resume removes the file and names no halt.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    held = audit.halt_path("lab-001").read_bytes()
    lift(keys, verified)
    paths.replace_private(audit.halt_path("lab-001"), held)
    assert audit.halted("lab-001")
    assert lift(keys, verified)["data"]["halt_entry"] is None
    assert not audit.halted("lab-001")


def beside_a_halt_at_work(monkeypatch, does):
    """Run `does` once, in the middle of the next halt: its file is written, its entry is not."""
    real, ran = audit.sweep, []

    def sweep(*args, **kwargs):
        if not ran:
            ran.append(True)
            does()
        return real(*args, **kwargs)

    monkeypatch.setattr(audit, "sweep", sweep)
    return ran


def test_a_halt_whose_file_another_halt_and_a_resume_took_away_stands_once_it_ends(home, keys, tmp_path, idle_daemons, monkeypatch):
    # Two people press stop. The second halt's file takes the first one's place, it ends first, and a resume lifts it by
    # every rule. The first halt then ended with its entry in the chain, "halted" on its screen and no file at all.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])

    def second_halt_and_its_resume():
        audit.halt("lab-001", "the second halt", "someone else")
        lift(keys, verified)
        assert not audit.halted("lab-001")

    ran = beside_a_halt_at_work(monkeypatch, second_halt_and_its_resume)
    said = audit.halt("lab-001", "the first halt", "tester")
    assert ran and [e["kind"] for e in audit.read("lab-001") if e["kind"] in ("halt", "resume")] == ["halt", "resume", "halt"]
    assert audit.halted("lab-001") and said["halt_file"] is True
    # A call may have started between that resume and now, and this halt's sweeps are over: it does not say all is stopped.
    assert any("calls may have started since" in why and "run knight halt lab-001 again" in why for why in said["incomplete"])
    note = audit.read("lab-001")[-1]
    assert note["kind"] == audit.HALT_INCOMPLETE and "calls may have started since" in note["data"]["reason"]
    assert json.loads(audit.halt_path("lab-001").read_bytes()) == {k: said[k] for k in ("engagement", "halted", "reason", "by", "time")}
    # One more resume lifts it, by its own entry.
    last = [e for e in audit.read("lab-001") if e["kind"] == "halt"][-1]
    assert lift(keys, verified)["data"]["halt_entry"]["seq"] == last["seq"] and not audit.halted("lab-001")


def test_a_halt_the_chain_took_no_entry_of_writes_its_file_again_and_no_resume_lifts_it(home, keys, tmp_path, idle_daemons, monkeypatch):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    real_append = audit.append

    def second_halt_and_its_resume():
        audit.halt("lab-001", "the second halt", "someone else")
        lift(keys, verified)

        def append(engagement, kind, data, *args, **kwargs):
            if kind == "halt":
                raise audit.AuditError("stand-in: the chain takes nothing")
            return real_append(engagement, kind, data, *args, **kwargs)

        monkeypatch.setattr(audit, "append", append)

    beside_a_halt_at_work(monkeypatch, second_halt_and_its_resume)
    said = audit.halt("lab-001", "the first halt", "tester")
    assert audit.halted("lab-001") and said["halt_file"] is True
    assert any("could not be recorded" in why and why.endswith("the halt file stands") for why in said["incomplete"])
    with pytest.raises(audit.AuditError, match="does not record the halt its halt file is of"):
        lift(keys, verified)
    assert audit.halted("lab-001")


def test_a_halt_that_cannot_write_its_file_again_says_new_calls_may_not_be_refused(home, keys, tmp_path, idle_daemons, monkeypatch):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])

    def second_halt_and_its_resume():
        audit.halt("lab-001", "the second halt", "someone else")
        lift(keys, verified)

        def full(*args, **kwargs):
            raise OSError(errno.ENOSPC, "stand-in: no space")

        monkeypatch.setattr(audit.paths, "replace_private", full)

    beside_a_halt_at_work(monkeypatch, second_halt_and_its_resume)
    said = audit.halt("lab-001", "the first halt", "tester")
    assert said["halt_file"] is False and any("could not be written again" in why for why in said["incomplete"])
    chain = audit.read("lab-001")
    assert [e["kind"] for e in chain[-2:]] == ["halt", audit.HALT_INCOMPLETE]
    assert chain[-1]["data"]["halt_entry"] == chain[-2]["seq"] and "could not be written again" in chain[-1]["data"]["reason"]


class Died(BaseException):
    """An actor of Turns is gone at this step, as a killed process is: no `except Exception` of Knight's catches it."""


class Turns:
    """Runs actors one step at a time, in the order it is given. Each is a thread that stops just before every step that
    touches the halt folder or takes the chain's lock, and moves only when it is told to: no sleep, no timing. An actor
    that wants the lock while another holds it cannot be told to move, as the lock itself would have it. At any stop an
    actor can be told to die instead; its lock goes with its file, as the system has it."""

    def __init__(self, monkeypatch):
        self.actors, self.holder = {}, None
        path, real_write, real_wait, real_append = audit.halt_path("lab-001"), audit.paths.replace_private, audit._wait_chain, audit.append

        def write(name, data):
            if name == path:
                self.stop("writes its file")
            return real_write(name, data)

        def wait(fd, operation, *args, **kwargs):
            if operation & fcntl.LOCK_EX:
                self.stop("takes the lock")
            elif self.holder is not None:
                self.stop("reads the chain")
            real_wait(fd, operation, *args, **kwargs)
            if operation & fcntl.LOCK_EX and threading.get_ident() in self.actors:
                self.holder = threading.get_ident()

        def append(*args, **kwargs):
            try:
                return real_append(*args, **kwargs)
            finally:
                if self.holder == threading.get_ident():
                    self.holder = None

        def watched(name):
            real = getattr(os, name)

            def step(*args, **kwargs):
                if any(isinstance(a, (str, os.PathLike)) and Path(a).parent == path.parent for a in args):
                    self.stop(f"{name}s")
                return real(*args, **kwargs)

            return step

        # What reaches the drive before a power loss has tests of its own. It is most of the time here, and no order hangs on it.
        monkeypatch.setattr(audit.paths, "flush", lambda fd: None)
        monkeypatch.setattr(audit.paths, "fsync_dir", lambda path: None)
        places = audit.paths.machine_places()
        monkeypatch.setattr(audit.paths, "machine_places", lambda: places)
        monkeypatch.setattr(audit.paths, "replace_private", write)
        monkeypatch.setattr(audit, "_wait_chain", wait)
        monkeypatch.setattr(audit, "append", append)
        for name in ("rename", "link", "unlink"):
            monkeypatch.setattr(os, name, watched(name))

    def stop(self, step):
        actor = self.actors.get(threading.get_ident())
        if actor is not None:
            actor["step"] = step
            actor["stopped"].release()
            assert actor["go"].acquire(timeout=60), "never told to go on"
            if actor["dies"]:
                raise Died

    def start(self, name, does):
        actor = {"name": name, "step": None, "error": None, "said": None, "dies": False, "go": threading.Semaphore(0), "stopped": threading.Semaphore(0)}

        def run():
            self.actors[threading.get_ident()] = actor
            try:
                self.stop("starts")
                actor["said"] = does()
            except Died:
                pass
            except Exception as exc:  # noqa: BLE001 - kept, and judged by the test
                actor["error"] = exc
            del self.actors[threading.get_ident()]
            actor["step"] = None
            actor["stopped"].release()

        actor["thread"] = threading.Thread(target=run, daemon=True)
        actor["thread"].start()
        assert actor["stopped"].acquire(timeout=60), "never came to its first step"
        return actor

    def seen(self):
        """What the halt folder and the chain hold: every file by the halt it is of, and the kinds of the chain's entries."""
        files = {}
        for path in audit.halt_path("lab-001").parent.glob(".lab-001.json.lifting"), audit.halt_path("lab-001").parent.glob("lab-001.json"):
            for each in path:
                files[each.name] = json.loads(each.read_bytes())["reason"]
        text = audit.chain_path("lab-001").read_text()
        return tuple(sorted(files.items())), tuple((e["kind"], e["data"].get("reason")) for e in map(json.loads, text.splitlines()))

    def play(self, actors, choices, known, mortal=None):
        """One whole order: at each point the actor `choices` names among those that can move, then the first one. Returns
        what was chosen from how many, and the order in words. The actor named `mortal` can also die at each of its steps
        but the first, whoever holds the lock, so an order with a death in it is one more order.

        `known` holds every state an order has come to: what the disk holds, and what each actor saw at each of its steps,
        which is all it can act on. From a state another order came to first, every way on has been or will be walked by
        that one, so this order is played to its end and opens no way of its own."""
        taken, said, old = [], [], False
        history = {actor["name"]: () for actor in actors}
        while any(actor["step"] for actor in actors):
            disk = self.seen()
            state = (disk, self.holder and self.actors[self.holder]["name"], tuple((a["step"], history[a["name"]]) for a in actors))
            if len(taken) >= len(choices) and not old:
                # Kept only by an order that opens every way on from here, so no way is ever left to nobody.
                old = state in known
                known.add(state)
            free = [a for a in actors if a["step"] and (self.holder is None or a["step"] not in ("takes the lock", "reads the chain"))]
            assert free, f"nobody can move after {said}"
            ways = [(a, False) for a in free] + [(a, True) for a in actors if a["name"] == mortal and a["step"] not in (None, "starts")]
            at = choices[len(taken)] if len(taken) < len(choices) else 0
            taken.append((at, 1 if old else len(ways)))
            actor, dies = ways[at]
            actor["dies"] = dies
            words = f"dies before it {actor['step']}" if actor["dies"] else actor["step"]
            history[actor["name"]] += ((words, disk),)
            said.append(f"{actor['name']} {words}")
            actor["go"].release()
            assert actor["stopped"].acquire(timeout=60), f"stuck after {said}"
        for actor in actors:
            actor["thread"].join(60)
        return taken, said


def every_order(home, keys, verified, monkeypatch, judge, mortal=None):
    """Plays every order of two halts and one resume, by the real functions, from the home as it stands, and hands each to
    `judge`: the actors by name, the order in words, the chain's halts and resumes, and what the disk holds at the end, by
    whose file and whose entry it is (Turns.seen). Returns how many orders there were, and what `judge` found wrong, each
    with its order."""
    clean = {path: path.read_bytes() for path in home.rglob("*") if path.is_file()}
    turns = Turns(monkeypatch)
    choices, orders, wrong, known = [], 0, [], set()
    while True:
        for path in [path for path in home.rglob("*") if path.is_file()]:
            if path not in clean:
                path.unlink()
        for path, raw in clean.items():
            path.write_bytes(raw)
        actors = [turns.start("the first halt", lambda: audit.halt("lab-001", "first", "tester")),
                  turns.start("the second halt", lambda: audit.halt("lab-001", "second", "someone else")),
                  turns.start("the resume", lambda: lift(keys, verified))]
        taken, said = turns.play(actors, choices, known, mortal)
        orders += 1
        assert [a["error"] for a in actors[:2]] == [None, None] and isinstance(actors[2]["error"], (audit.AuditError, type(None))), said
        found = judge({a["name"]: a for a in actors}, said, [e for e in audit.read("lab-001") if e["kind"] in ("halt", "resume")], turns.seen())
        if found:
            wrong.append((found, said))
        while taken and taken[-1][0] + 1 == taken[-1][1]:
            taken.pop()
        if not taken:
            return orders, wrong
        choices = [at for at, _ in taken[:-1]] + [taken[-1][0] + 1]


def begin(before):
    audit.append("lab-001", "call", {"n": 1})
    if before != "nothing halted":
        audit.halt("lab-001", "drill", "tester")
    if before == "only the chain says halted":
        audit.halt_path("lab-001").unlink()


def left_in_the_folder():
    return os.listdir(audit.halt_path("lab-001").parent)


@pytest.mark.parametrize("before", ["nothing halted", "a halt stands already", "only the chain says halted"])
def test_no_order_of_two_halts_and_a_resume_hides_a_halt(home, keys, tmp_path, idle_daemons, monkeypatch, before):
    # In every order, once all three have ended: the engagement is halted exactly when the chain's last
    # word is a halt, a halt that had to write its file again says it is incomplete, on its screen and in the chain, and
    # what stands can be lifted by one more resume, which leaves nothing in the halt folder.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    begin(before)
    words, ends = set(), set()

    def judge(actors, said, chain, end):
        last, stands = tuple(e["kind"] for e in chain), audit.halted("lab-001")
        words.add(last)
        if stands != (last[-1] == "halt"):
            return f"halted is {stands} after {last}"
        notes = [e["data"]["halt_entry"] for e in audit.read("lab-001") if e["kind"] == audit.HALT_INCOMPLETE]
        for name in ("the first halt", "the second halt"):
            again = said.count(f"{name} writes its file") == 2
            entry = next(e["seq"] for e in chain if e["data"].get("time") == actors[name]["said"]["time"])
            if again != any("calls may have started since" in why for why in actors[name]["said"]["incomplete"]) or again != (entry in notes):
                return f"{name} wrote its file again: {again}, and does not say so"
        if end not in ends:
            ends.add(end)
            if stands:
                lift(keys, verified)
            if audit.halted("lab-001") or left_in_the_folder():
                return "what stands cannot be lifted"
        return None

    orders, wrong = every_order(home, keys, verified, monkeypatch, judge)
    assert not wrong, f"{len(wrong)} of {orders} orders go wrong, the first: {wrong[0]}"
    # The orders this is about were among them: a resume between the two halts' entries, and one that is refused.
    start = () if before == "nothing halted" else ("halt",)
    assert orders > 100 and {(*start, "halt", "resume", "halt"), (*start, "halt", "halt")} <= words, (orders, words)


@pytest.mark.parametrize("mortal", ["the first halt", "the resume"])
def test_no_death_at_any_step_of_a_halt_or_a_resume_hides_a_halt(home, keys, tmp_path, idle_daemons, monkeypatch, mortal):
    # A process killed at any step, in every order with the other two. A halt whose file was the last one written, or whose
    # entry is the chain's last word, still counts: by the file, or by the chain, which every start asks.
    # The way out is always the same: knight halt, then knight resume.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    begin("nothing halted")
    deaths, ends = set(), set()

    def judge(actors, said, chain, end):
        died = [step for step in said if " dies before it " in step]
        deaths.update(died)
        if died and any(step == f"{mortal} writes its file" for step in said):
            # The crash the chain alone shows: after its entry, before the file it has to write again.
            deaths.update(f"{step} again" for step in died if step.endswith("writes its file"))
        stands, last = audit.halted("lab-001"), chain[-1]["kind"] if chain else None
        files = [step for step in said if step.endswith(" writes its file") and " dies " not in step]
        recorded = {e["data"].get("reason") for e in chain}
        if last == "halt" and not stands:
            # One halt alone may stand by the chain and no file: the dead one itself, cut off between its entry and its file.
            if not (died and mortal == "the first halt" and chain[-1]["data"].get("reason") == "first"):
                return "a halt that ended is hidden"
            if audit.standing(audit.entries("lab-001")) is None:
                return "neither a file nor the chain shows the dead halt"
        if died and mortal == "the first halt" and files and files[-1].startswith(mortal) and "first" not in recorded and not stands:
            return "the file of a halt cut off before its entry is gone"
        if end not in ends:
            ends.add(end)
            audit.halt("lab-001", "the way out", "tester")
            lift(keys, verified)
            if audit.halted("lab-001") or left_in_the_folder():
                return "knight halt, then knight resume, does not lead out"
        return None

    orders, wrong = every_order(home, keys, verified, monkeypatch, judge, mortal)
    assert not wrong, f"{len(wrong)} of {orders} orders go wrong, the first: {wrong[0]}"
    steps = ("takes the lock", "writes its file", "writes its file again") if mortal == "the first halt" else ("takes the lock", "renames", "unlinks")
    assert {f"{mortal} dies before it {step}" for step in steps} <= deaths, deaths


def test_a_halt_whose_entry_is_in_never_comes_back_over_a_resume_when_its_note_fails(home, keys, tmp_path, idle_daemons, monkeypatch):
    # The note that says why a halt is incomplete is a second entry. A resume that lands between the two lifts the halt by
    # its entry, so a note that then fails must neither bring the file back nor say the halt is not in the chain.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    real_append = audit.append

    def second_halt_and_its_resume():
        audit.halt("lab-001", "the second halt", "someone else")
        lift(keys, verified)

        def append(engagement, kind, data, *args, **kwargs):
            if kind == audit.HALT_INCOMPLETE:
                lift(keys, verified)
                raise audit.AuditError("stand-in: the chain takes nothing")
            return real_append(engagement, kind, data, *args, **kwargs)

        monkeypatch.setattr(audit, "append", append)

    beside_a_halt_at_work(monkeypatch, second_halt_and_its_resume)
    said = audit.halt("lab-001", "the first halt", "tester")
    assert any("the halt is in the audit chain, but why it is incomplete could not be recorded" in why for why in said["incomplete"])
    assert not any("the halt could not be recorded" in why for why in said["incomplete"])
    assert audit.read("lab-001")[-1]["kind"] == "resume" and not audit.halted("lab-001")


def test_a_halt_that_ends_leaves_a_newer_halts_file_as_it_is(home, keys, tmp_path, idle_daemons, monkeypatch):
    landed: list[bytes] = []
    beside_a_halt_at_work(monkeypatch, lambda: landed.append(halt_lands("still at work")))
    said = audit.halt("lab-001", "the first halt", "tester")
    assert said["halt_file"] is True and audit.halt_path("lab-001").read_bytes() == landed[0]
    # The file is of a halt still at work, so no resume lifts it, though the chain records the one that ended.
    with pytest.raises(audit.AuditError, match="does not record the halt its halt file is of"):
        lift(keys, scope.verify(signed_lab(tmp_path, keys), keys[1]))


def test_a_second_name_left_on_the_halt_file_does_not_keep_a_resume_from_lifting_it(home, keys, tmp_path, idle_daemons):
    # A resume that died between putting a newer halt's file back and letting its name aside go leaves one file under
    # two names. A rename of the one onto the other does nothing and reports success.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    path = audit.halt_path("lab-001")
    os.link(path, audit._aside(path))
    lift(keys, verified)
    assert not audit.halted("lab-001") and os.listdir(path.parent) == []


def test_a_halt_file_a_dead_resume_left_aside_keeps_the_engagement_halted_and_says_why(home, keys, tmp_path, idle_daemons):
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    path = audit.halt_path("lab-001")
    os.rename(path, audit._aside(path))
    assert audit.halted("lab-001")
    with pytest.raises(audit.AuditError, match="lies aside: an earlier knight resume ended before it was done"):
        lift(keys, verified)
    assert "lies aside: a knight resume ended before it was done" in close._not_halted("lab-001")
    assert audit.halted("lab-001")
    audit.halt("lab-001", "again", "tester")
    lift(keys, verified)
    assert not audit.halted("lab-001") and os.listdir(path.parent) == []


def test_a_file_put_back_between_two_looks_is_still_seen(home, monkeypatch):
    # The first look comes while a newer halt's file lies aside, the second after it went back: the third finds it.
    halt_lands()
    path = audit.halt_path("lab-001")
    os.rename(path, audit._aside(path))
    real, looks = audit._there, []

    def there(each):
        answer = real(each)
        looks.append(each)
        if len(looks) == 1:
            os.link(audit._aside(path), path)
            os.unlink(audit._aside(path))
        return answer

    monkeypatch.setattr(audit, "_there", there)
    assert audit.halt_there("lab-001") and looks == [path, audit._aside(path), path]


def test_a_halt_that_lands_while_a_halt_without_a_file_is_resumed_stands(home, keys, tmp_path, idle_daemons, monkeypatch):
    # The resume has no file to take away, so it touches none.
    verified = scope.verify(signed_lab(tmp_path, keys), keys[1])
    audit.halt("lab-001", "drill", "tester")
    audit.halt_path("lab-001").unlink()
    real_write, landed = audit._write_entry, []

    def write(fd, line, *args):
        real_write(fd, line, *args)
        if b'"kind": "resume"' in line:
            landed.append(halt_lands())

    monkeypatch.setattr(audit, "_write_entry", write)
    assert lift(keys, verified)["data"]["halt_entry"]["seq"] == 0
    assert len(landed) == 1 and audit.halt_path("lab-001").read_bytes() == landed[0]


@pytest.mark.parametrize("folder", ["halt", "audit"])
def test_a_folder_that_cannot_be_listed_never_stops_the_kill(home, idle_daemons, monkeypatch, capsys, folder):
    # The halt file's name is built by listing both folders, outside any net, so one that cannot be
    # listed, as a single run under sudo leaves it, ended knight halt in a traceback before a container was killed.
    audit.append("lab-001", "call", {"n": 1})
    audit.halt_path("lab-001").parent.mkdir(mode=0o700, exist_ok=True)
    real, swept = audit.sweep, []

    def sweep(engagement, *args, **kwargs):
        swept.append(engagement)
        return real(engagement, *args, **kwargs)

    monkeypatch.setattr(audit, "sweep", sweep)
    (home / folder).chmod(0)
    try:
        assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 1
    finally:
        (home / folder).chmod(0o700)
    said = capsys.readouterr().err
    assert swept and set(swept) == {"lab-001"}
    assert "INCOMPLETE: the halt file could not be written" in said and "New calls are NOT refused" in said and "Traceback" not in said


def test_a_name_knight_never_worked_for_is_halted_and_says_so(home, idle_daemons, capsys):
    # A name typed wrongly in a hurry was halted with a good word and exit 0, and the engagement that
    # was meant ran on. It is still halted, never refused, and the screen says what is so, the second time too.
    audit.append("lab-001", "call", {"n": 1})
    for _ in range(2):
        assert cli.main(["halt", "lab-01", "--reason", "drill"]) == 1
        said = capsys.readouterr().err
        assert "INCOMPLETE: Knight knows no engagement of the name lab-01" in said and said.rstrip().endswith("run knight halt with its name now: lab-001")
        assert audit.halted("lab-01") and not audit.halted("lab-001")
    # A name Knight has worked for, with nothing running, still ends well.
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert "INCOMPLETE" not in capsys.readouterr().err and audit.halted("lab-001")


def test_a_pipe_among_the_chains_never_holds_the_halts_answer_back(home, idle_daemons, capsys):
    audit.append("lab-001", "call", {"n": 1})
    os.mkfifo(home / "audit" / "lab-002.jsonl")
    ended, value, _ = in_thread(lambda: cli.main(["halt", "lab-01", "--reason", "drill"]))
    assert ended and value == 1, "the halt's answer waits on a pipe"
    assert "Knight knows no engagement of the name lab-01" in capsys.readouterr().err


def test_a_dead_link_among_the_chains_makes_no_wrong_name_a_known_one(home, idle_daemons, capsys):
    audit.append("lab-001", "call", {"n": 1})
    os.symlink(home / "nowhere", home / "audit" / "lab-003.jsonl")
    assert cli.main(["halt", "lab-01", "--reason", "drill"]) == 1
    said = capsys.readouterr().err
    assert "Knight knows no engagement of the name lab-01" in said and said.rstrip().endswith("run knight halt with its name now: lab-001")


def test_a_halt_in_a_home_that_holds_no_engagement_says_that(home, idle_daemons, capsys):
    assert cli.main(["halt", "lab-01", "--reason", "drill"]) == 1
    assert "This Knight home holds no other engagement" in capsys.readouterr().err and audit.halted("lab-01")


def test_a_user_the_system_does_not_know_never_stops_the_kill(home, idle_daemons, monkeypatch):
    def nobody():
        raise KeyError("getpwuid(): uid not found")

    audit.append("lab-001", "call", {"n": 1})
    monkeypatch.setattr(cli.getpass, "getuser", nobody)
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert audit.halted("lab-001") and audit.read("lab-001")[-1]["data"]["by"] == cli.HALTED_BY


def test_a_name_whose_containers_were_killed_is_known_whatever_its_chain_holds(home, idle_daemons, monkeypatch, capsys):
    real = audit.halt
    monkeypatch.setattr(audit, "halt", lambda *args, **more: {**real(*args, **more), "containers_killed": ["c1"]})
    assert cli.main(["halt", "lab-001", "--reason", "drill"]) == 0
    assert "Knight knows no engagement" not in capsys.readouterr().err


def test_knight_resume_says_so_and_exits_1_when_a_newer_halt_stands(home, keys, tmp_path, idle_daemons, monkeypatch, capsys):
    lab = signed_lab(tmp_path, keys)
    audit.halt("lab-001", "drill", "tester")
    real_write = audit._write_entry
    armed = [True]

    def write(fd, line, *args):
        real_write(fd, line, *args)
        if armed[0] and b'"kind": "resume"' in line:
            armed[0] = False
            halt_lands()

    monkeypatch.setattr(audit, "_write_entry", write)
    args = ["resume", "lab-001", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1])]
    assert cli.main(args) == 1
    said = capsys.readouterr()
    assert said.out.startswith("not resumed lab-001: lifted the halt at audit chain entry 0") and "is still halted: a newer halt landed" in said.err
    assert audit.halted("lab-001")
    # Lifted in its turn, once its entry is in.
    audit.append("lab-001", "halt", {**json.loads(audit.halt_path("lab-001").read_bytes()), "daemons": []})
    assert cli.main(args) == 0
    assert capsys.readouterr().out.startswith("resumed lab-001: lifted the halt at audit chain entry") and not audit.halted("lab-001")


# --- append's after step runs once its write is on disk, under the same lock ------
# A token's file was removed inside the check of the write that names it removed, so a failure between the check and
# the write left the file gone and the chain naming the token live. append now takes an `after` step, which runs under
# the chain's write lock once the lead entries and the entry are written and flushed, and never when the check refuses
# or the write fails. Each test failed before the step existed: append took no `after`.


def test_append_runs_its_after_step_once_under_the_lock_with_its_entries_on_disk(chain):
    seen: list[tuple[list[int], bool]] = []

    def after():
        on_disk = [json.loads(line)["seq"] for line in chain.read_text().splitlines()]
        other = os.open(chain, os.O_RDWR)
        try:
            # Another writer's lock, asked without waiting, is refused while the step runs: the append still holds it.
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = False
        except BlockingIOError:
            held = True
        finally:
            os.close(other)
        seen.append((on_disk, held))

    lead: list[tuple[str, dict]] = []

    def check(entries):
        lead.append(("note", {"n": "lead"}))
        return None

    entry = audit.append("lab-001", "call", {"n": 4}, check=check, lead=lead, after=after)
    assert entry["seq"] == 5 and seen == [([0, 1, 2, 3, 4, 5], True)]
    assert audit.verify(chain) == 6


def test_append_runs_no_after_step_when_its_check_refuses_or_its_write_fails(chain, monkeypatch):
    ran: list[bool] = []
    before = chain.read_bytes()
    with pytest.raises(audit.AuditError, match="the stand-in check refused"):
        audit.append("lab-001", "call", {"n": 4}, check=lambda entries: "the stand-in check refused", after=lambda: ran.append(True))
    inode, real_write = chain.stat().st_ino, os.write

    def full(fd, data):
        if os.fstat(fd).st_ino != inode:
            return real_write(fd, data)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "write", full)
    with pytest.raises(OSError) as refused:
        audit.append("lab-001", "call", {"n": 4}, check=lambda entries: None, after=lambda: ran.append(True))
    monkeypatch.setattr(os, "write", real_write)
    assert refused.value.errno == errno.ENOSPC
    assert ran == [] and chain.read_bytes() == before


# Every string under a reason key of an entry, at any depth, is written with this machine's
# places as fixed words; no other key is touched, so a daemon's socket in the home folder stays dialable, and an
# entry that holds a signature is written as it was given. Failed before: the entry held the places as written.
def test_an_entry_writes_this_machines_places_in_its_reasons_as_fixed_words(home, monkeypatch):
    from knight import paths

    root = str(Path(__file__).resolve().parents[1])
    folder = str(Path.home())
    data = {"reasons": [f"cannot read {home}/knight.toml", f"{root}/profiles/web/zap.yaml"], "daemon": {"host": f"unix://{folder}/x.sock"},
            "rows": [{"why": f"socket unix://{folder}/x.sock", "error": f"{home}/halt"}], "reason": f"{folder}/other", "note": f"{home}/kept"}
    entry = audit.append("lab-001", "call", data)
    got = entry["data"]
    assert got["reasons"] == [f"cannot read {paths.KNIGHT_HOME_WORDS}/knight.toml", f"{paths.REPOSITORY_WORDS}/profiles/web/zap.yaml"]
    assert got["rows"] == [{"why": "socket unix://~/x.sock", "error": f"{paths.KNIGHT_HOME_WORDS}/halt"}] and got["reason"] == "~/other"
    assert got["daemon"] == data["daemon"] and got["note"] == data["note"]
    assert audit.entries("lab-001")[-1]["data"] == got and audit.verify(audit.chain_path("lab-001"))
    signed = audit.append("lab-001", "rejection", {"reason": f"{home}/signed words", "signature": "s"})
    assert signed["data"]["reason"] == f"{home}/signed words"


# Every reason key, at any depth and through a tuple,
# is written with the places as fixed words; a signed document inside an entry is kept whole; data nested past the
# interpreter's limit is an AuditError and nothing is written.
def test_every_reason_key_at_any_depth_is_written_with_fixed_words_and_a_signed_document_inside_is_kept(home):
    from knight import paths

    assert audit.REASON_KEYS == {"reason", "reasons", "kill_error", "stopped_error", "cleanup", "error", "why", "left_why",
                                 "gate_no_answer", "unavailable"}
    raw = f"{home}/x"
    data = {key: raw for key in sorted(audit.REASON_KEYS)}
    data["nested"] = {"reasons": {"inner": [raw, (raw,)]}, "rows": ({"left_why": raw},)}
    data["held"] = {"statement": f"{home}/signed", "signature": "s", "reason": f"{home}/signed"}
    got = audit.append("lab-001", "call", data)["data"]
    fixed = paths.KNIGHT_HOME_WORDS + "/x"
    assert all(got[key] == fixed for key in audit.REASON_KEYS), got
    assert got["nested"] == {"reasons": {"inner": [fixed, [fixed]]}, "rows": [{"left_why": fixed}]}
    assert got["held"] == data["held"]
    deep: dict = {"reason": raw}
    for _ in range(5000):
        deep = {"reasons": deep}
    before = len(audit.entries("lab-001"))
    with pytest.raises(audit.AuditError, match="nested too deep"):
        audit.append("lab-001", "call", deep)
    assert len(audit.entries("lab-001")) == before


def test_a_halt_sweeps_while_the_relay_port_is_read_never_after_it(home, idle_daemons, monkeypatch):
    # Every halt on a Mac waited for lsof before it killed anything, up to
    # 20 s a read. The relays the chain names are ended first, and the port's first read runs beside the sweep.
    events: list[str] = []
    real_sweep = audit.sweep

    def sweep(*args, **kwargs):
        events.append("sweep")
        return real_sweep(*args, **kwargs)

    def port_relays():
        if "port read" not in events:
            time.sleep(1.0)
        events.append("port read")
        return [], None

    monkeypatch.setattr(audit, "sweep", sweep)
    monkeypatch.setattr(audit, "port_relays", port_relays)
    doc = audit.halt("lab-001", "drill", "tester")
    assert events.index("sweep") < events.index("port read"), events
    assert events.count("port read") == 2 and audit.halted("lab-001") and not doc["incomplete"], (events, doc["incomplete"])


def test_a_port_read_that_raises_beside_the_sweep_is_said_never_raised(home, idle_daemons, monkeypatch):
    calls: list[int] = []

    def first_raises(done):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("lsof vanished")
        return []

    monkeypatch.setattr(audit, "close_port_relays", first_raises)
    doc = audit.halt("lab-001", "drill", "tester")
    assert any("lsof vanished" in (r["reason"] or "") for r in doc["relays"]) and audit.halted("lab-001")


def test_the_catch_up_sweep_never_waits_for_the_relay_ports_first_read(home, idle_daemons, monkeypatch):
    # The halt waited for the port's first read (lsof, up to its limit
    # twice over) before its catch-up sweep, so a container that only the catch-up sweep finds was killed that much
    # later. The read is waited for only after both sweeps.
    events: list[str] = []
    real_sweep = audit.sweep

    def sweep(*args, **kwargs):
        events.append("catch-up sweep" if kwargs.get("guards") is False else "sweep")
        return real_sweep(*args, **kwargs)

    def port_relays():
        if "port read" not in events:
            time.sleep(2.0)
        events.append("port read")
        return [], None

    monkeypatch.setattr(audit, "sweep", sweep)
    monkeypatch.setattr(audit, "port_relays", port_relays)
    audit.halt("lab-001", "drill", "tester")
    assert events.index("sweep") < events.index("catch-up sweep") < events.index("port read"), events
    assert events.count("port read") == 2 and audit.halted("lab-001")


def test_with_no_thread_the_relay_port_is_read_after_both_sweeps(home, idle_daemons, monkeypatch):
    # When no thread could start, _beside read the port at once, before either sweep, so
    # every kill waited for the whole read. It reads when it is asked, after both sweeps.
    events: list[str] = []
    real_sweep = audit.sweep

    def sweep(*args, **kwargs):
        events.append("catch-up sweep" if kwargs.get("guards") is False else "sweep")
        return real_sweep(*args, **kwargs)

    def port_relays():
        events.append("port read")
        return [], None

    def no_thread(self):
        if self.name == "halt-relay-port":
            raise RuntimeError("can't start new thread")
        return real_start(self)

    real_start = threading.Thread.start
    monkeypatch.setattr(audit, "sweep", sweep)
    monkeypatch.setattr(audit, "port_relays", port_relays)
    monkeypatch.setattr(threading.Thread, "start", no_thread)
    audit.halt("lab-001", "drill", "tester")
    assert events.index("sweep") < events.index("catch-up sweep") < events.index("port read"), events


def test_a_late_relay_is_signalled_before_the_port_read_is_waited_for(home, idle_daemons, monkeypatch):
    # A relay whose start appears only in the second chain read is proved by its pid and
    # start time and needs no port read, yet its signal waited for the port's first read to end.
    proc, started = _sleeper()
    events: list[str] = []
    real_sweep, real_close, real_entries = audit.sweep, audit.close_relays, audit._sweep_entries
    first_read = threading.Event()

    def sweep_entries(engagement):
        try:
            return real_entries(engagement)
        finally:
            first_read.set()

    def sweep(*args, **kwargs):
        if kwargs.get("twice"):
            # Written while the first sweep ran and after the first chain read, which goes on beside it: only the second read names it.
            first_read.wait(10)
            _relay_start(proc.pid, started)
        return real_sweep(*args, **kwargs)

    def close_relays(entries, *args, **kwargs):
        rows = real_close(entries, *args, **kwargs)
        events.extend("late relay signalled" for row in rows if row["pid"] == proc.pid)
        return rows

    def port_relays():
        if "port read" not in events:
            time.sleep(2.0)
        events.append("port read")
        return [], None

    try:
        monkeypatch.setattr(audit, "_sweep_entries", sweep_entries)
        monkeypatch.setattr(audit, "sweep", sweep)
        monkeypatch.setattr(audit, "close_relays", close_relays)
        monkeypatch.setattr(audit, "port_relays", port_relays)
        doc = audit.halt("lab-001", "drill", "tester")
        assert events.index("late relay signalled") < events.index("port read"), events
        assert [r["pid"] for r in doc["relays"]] == [proc.pid] and proc.wait(timeout=10) == -signal.SIGTERM
    finally:
        proc.kill()
