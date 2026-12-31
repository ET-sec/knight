"""One knightd per Knight home: the lock, the epoch, the clean environment and the daemon's life.

knightd takes `flock` on `$KNIGHT_HOME/run/knightd.pid` for the whole of its life and writes its pid and its start
time there, so a second one refuses naming the first. Its commit service takes a new epoch at start, and the first
entry knightd writes to an engagement in an epoch is `knightd_start`. It refuses a run folder other users can write,
checks the edition before anything else, exits once idle, and stops on a signal. The environment it is started with
is built from nothing the caller's environment holds but nothing (`clean_env`).

Every test runs knightd in this process, on the test's own home, and returns only once it has stopped: no process,
socket or file is left behind. The queue's Time Machine exclusion is pointed at None, as in tests/test_queuestore.py.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import faulthandler
import json
import os
import pwd
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import childenv
import knight
import knightd_fixtures as kf
import queue_rows
from knight import audit, commitsvc, deadman, eventlog, events, knightd, observe, paths, queuestore
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
CLIENT = {"kind": "operator", "pid": 4242}


@pytest.fixture(autouse=True)
def _short_home(short_home):
    """knightd binds its sockets in the home's run folder, and pytest's own folders can pass the 103 bytes a socket
    path takes; short_home also points the queue's Time Machine exclusion at None."""
    return short_home


def epoch_stored() -> str:
    db = sqlite3.connect(queuestore.queue_path().absolute().as_uri() + "?mode=ro", uri=True)
    try:
        return str(db.execute("SELECT value FROM meta WHERE key = 'epoch'").fetchone()[0])
    finally:
        db.close()


def written_by_this_process(path: Path) -> dict[str, Any]:
    """What knightd's lock file holds once this process takes the lock: its pid and start time, on Linux its start
    time in clock ticks after boot (/proc/<pid>/stat field 22, read here and not by Knight), and the device and inode
    numbers of the file itself, which a client on Linux compares with the file it opened (intake.py `Client.holder`)."""
    ticks = None
    if sys.platform.startswith("linux"):
        text = Path(f"/proc/{os.getpid()}/stat").read_text()
        ticks = int(text[text.rindex(")") + 2:].split()[19])
    found = path.stat()
    return {"pid": os.getpid(), "started": knightd.process_started(os.getpid()), "ticks": ticks, "dev": found.st_dev,
            "ino": found.st_ino}


def test_a_second_knightd_refuses_on_the_lock(capsys):
    folder = knightd.run_dir()
    held = knightd.lock(folder)
    try:
        written = json.loads((folder / "knightd.pid").read_text())
        assert written == written_by_this_process(folder / "knightd.pid")
        assert written["started"] is not None and time.time() - 86_400 * 30 < written["started"] <= time.time()
        assert stat.S_IMODE((folder / "knightd.pid").stat().st_mode) == 0o600
        assert knightd.main([]) == 2
        err = capsys.readouterr().err
        assert f"pid {os.getpid()}" in err and "knightd already runs" in err
        # The second one stopped at the lock: it took no epoch and opened no queue.
        assert not queuestore.queue_path().exists()
        assert json.loads((folder / "knightd.pid").read_text()) == written
    finally:
        held.release()
    # Released, the lock is free again.
    knightd.lock(folder).release()


def test_a_lock_that_fails_after_its_pid_is_written_leaves_the_file_empty(monkeypatch):
    """A client takes a lock file that names a live process with its start time as that process's lock (intake.py
    `Client.holder`), so a lock that fails once its pid is written empties the file under the lock before it closes."""
    folder = knightd.run_dir()
    flushed: list[bytes] = []

    def no_flush(fd: int) -> None:
        flushed.append(os.pread(fd, 4096, 0))
        raise OSError(errno.EIO, "the flush failed")

    with monkeypatch.context() as m:
        m.setattr(knightd.os, "fsync", no_flush)
        with pytest.raises(OSError, match="the flush failed"):
            knightd.lock(folder)
    # The pid was written before the flush failed, and is gone once the lock is.
    assert json.loads(flushed[0]) == written_by_this_process(folder / knightd.PID_FILE)
    assert (folder / knightd.PID_FILE).read_bytes() == b""
    knightd.lock(folder).release()


def test_start_takes_a_new_epoch_and_records_it_once_per_engagement():
    first = knightd.start()
    try:
        assert first.epoch == 1
        for engagement in ("eng-a", "eng-a", "eng-b"):
            first.commit.record(engagement, {"op": "pause", "client": CLIENT, "reason": "drill"})
    finally:
        first.close()
    second = knightd.start()
    try:
        assert second.epoch == 2
        second.commit.record("eng-a", {"op": "continue", "client": CLIENT, "presence": "terminal"})
    finally:
        second.close()
    assert epoch_stored() == "2"
    a = audit.entries("eng-a")
    assert [e["kind"] for e in a] == ["knightd_start", "sched", "sched", "knightd_start", "sched"]
    assert a[0]["data"] == {"epoch": 1, "pid": os.getpid()} and a[3]["data"] == {"epoch": 2, "pid": os.getpid()}
    b = audit.entries("eng-b")
    assert [e["kind"] for e in b] == ["knightd_start", "sched"] and b[0]["data"] == {"epoch": 1, "pid": os.getpid()}
    # Each start held the lock until it closed.
    knightd.lock(knightd.run_dir()).release()


PLANTED = {
    "DOCKER_HOST": "tcp://192.0.2.10:2375",
    "KNIGHT_ADMIN_MODE": "1",
    "DIRENV_DIR": "-/planted/project",
    "DIRENV_DIFF": "planted-diff",
    "DYLD_INSERT_LIBRARIES": "/planted/lib.dylib",
    "LD_PRELOAD": "/planted/lib.so",
    "PYTHONSTARTUP": "/planted/startup.py",
}


def test_knightd_gets_only_its_own_environment(monkeypatch, tmp_path):
    planted_path = str(tmp_path / "planted-python-path")
    for name, value in {**PLANTED, "PYTHONPATH": planted_path, "HOME": str(tmp_path / "planted-home"),
                        "TMPDIR": str(tmp_path / "planted-tmp"), "PATH": f"{tmp_path}/planted-bin:/usr/bin"}.items():
        monkeypatch.setenv(name, value)
    home = paths.home()
    env = knightd.clean_env(home)
    assert set(env) == {"HOME", "PATH", "TMPDIR", "LANG", "KNIGHT_HOME", "PYTHONPATH"}
    assert env["HOME"] == pwd.getpwuid(os.geteuid()).pw_dir
    assert env["PATH"] == f"/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin:{Path(sys.executable).parent}"
    assert env["LANG"] == "C.UTF-8"
    assert env["KNIGHT_HOME"] == str(home.absolute()) and Path(env["KNIGHT_HOME"]).is_absolute()
    # This session runs Knight from this tree, so PYTHONPATH is its src folder, never the caller's.
    assert env["PYTHONPATH"] == str(ROOT / "src")
    tmp = Path(env["TMPDIR"])
    assert tmp.is_dir() and tmp.stat().st_uid == os.geteuid() and "planted" not in env["TMPDIR"]
    assert not any("planted" in value for value in env.values())
    # A child started with it holds none of the parent's variables. macOS adds __CF_USER_TEXT_ENCODING to every
    # process and Python its locale coercion; neither comes from the parent.
    shown = subprocess.run([sys.executable, "-I", "-c", "import json, os; print(json.dumps(dict(os.environ)))"], env=env,
                           capture_output=True, text=True, timeout=60, check=True)
    child = json.loads(shown.stdout)
    assert {name: child.get(name) for name in env} == env
    assert set(child) - set(env) <= {"__CF_USER_TEXT_ENCODING", "LC_CTYPE"}
    assert not set(child) & set(PLANTED)


def test_pythonpath_passes_only_from_a_source_tree(tmp_path):
    home = paths.home()
    tree = tmp_path / "tree" / "src" / "knight"
    tree.mkdir(parents=True)
    assert knightd.clean_env(home, package=tree)["PYTHONPATH"] == str(tree.parent.resolve())
    installed = tmp_path / "venv" / "lib" / "python3.12" / "site-packages" / "knight"
    installed.mkdir(parents=True)
    assert "PYTHONPATH" not in knightd.clean_env(home, package=installed)
    # The default is where the running knight package sits.
    assert knightd.clean_env(home)["PYTHONPATH"] == str(Path(knight.__file__).resolve().parent.parent)


def test_a_shared_run_folder_refuses_to_start(capsys, monkeypatch, tmp_path):
    folder = paths.private_dir(paths.home() / "run")
    folder.chmod(0o770)
    assert knightd.main([]) == 2
    err = capsys.readouterr().err
    assert str(folder) in err and "other users can write" in err
    assert not (folder / "knightd.pid").exists() and not queuestore.queue_path().exists()
    folder.chmod(0o700)
    # A run folder another user owns, or a link in its place, refuses too.
    with monkeypatch.context() as other:
        other.setattr(knightd.os, "geteuid", lambda: os.getuid() + 1)
        with pytest.raises(knightd.KnightdError, match="owned by"):
            knightd.run_dir()
    folder.rmdir()
    elsewhere = paths.private_dir(tmp_path / "elsewhere")
    folder.symlink_to(elsewhere)
    with pytest.raises(knightd.KnightdError, match="not a folder"):
        knightd.run_dir()
    assert list(elsewhere.iterdir()) == []


@pytest.mark.parametrize("folder", ["usr/local/bin", "opt/homebrew/bin"])
def test_the_clean_path_finds_docker_where_its_installers_put_it(monkeypatch, tmp_path, folder):
    """Docker Desktop links docker into /usr/local/bin, Homebrew into /opt/homebrew/bin. The test's own root stands in
    for /, and which reads the clean PATH under it."""
    monkeypatch.setenv("PATH", "/nowhere")
    root = tmp_path / "root"
    docker = root / folder / "docker"
    docker.parent.mkdir(parents=True)
    docker.write_text("#!/bin/sh\n", encoding="ascii")
    docker.chmod(0o755)
    path = knightd.clean_env(paths.home())["PATH"]
    rooted = os.pathsep.join(f"{root}{entry}" for entry in path.split(os.pathsep))
    assert shutil.which("docker", path=rooted) == str(docker)


def test_an_idle_knightd_exits_and_releases_its_lock(monkeypatch, capsys):
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    began = time.monotonic()
    assert knightd.main([]) == 0
    assert 0.3 <= time.monotonic() - began < 20
    assert "idle" in capsys.readouterr().err
    assert epoch_stored() == "1"
    # The lock is free, and no thread of the daemon is left.
    knightd.lock(knightd.run_dir()).release()
    assert not [t for t in threading.enumerate() if t.name == commitsvc.THREAD]


def test_knightd_checks_the_edition_at_start(capsys):
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('mode = "team"\n')
    assert knightd.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refuse: ") and "mode 'team' is not built" in err
    assert not (home / "run").exists() and not queuestore.queue_path().exists()


def unfinished_row() -> None:
    """One queued row in the queue, so knightd is never idle."""
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        sub = queuestore.Submission(sub_id="s1", engagement="eng-a", run_ids=("r1",), scope_path="/s.yaml", pub_path="/s.pub",
                                    batch_path=None, workers=1, per_target=1, client_kind="operator", payload_sha256="0" * 64,
                                    admitted_at="2026-11-03T00:00:00+00:00")
        row = queuestore.Row(call_id="a" * 32, sub_id="s1", idx=0, engagement="eng-a", run_id="r1", lane="recon",
                             tool="nmap", rank=1, payload=queue_rows.document("eng-a", "a" * 32, {}))
        assert store.enqueue(sub, [row], cap=10) == 1
    finally:
        store.close()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_signal_stops_knightd_with_0_and_keeps_its_queue(monkeypatch, capsys, tmp_path, signum):
    """A queued row keeps knightd from idling, so only the signal ends it. The test's own handler stands in for
    pytest's while knightd runs, so a signal that came after knightd had put it back would land there."""
    unfinished_row()
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.05)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    exits: list[int] = []
    monkeypatch.setattr(knightd, "_exit_now", exits.append)
    late: list[int] = []
    sent: list[int] = []
    # The signal goes on an event, not after a fixed wait: serve() beats once a poll, before that poll's idle check, so
    # by the third beat two idle checks have run past IDLE_SECONDS and a knightd that idles out never gets there. A
    # fixed 0.5 s raced the loop: under load a knightd that idled out could still be signalled first, or one that
    # did not could find the signal after knightd put the handler back (flakes.md).
    beats: list[float] = []
    third = threading.Event()
    real_beat = knightd.Daemon.beat

    def beat(self: knightd.Daemon, healthy: bool, now: float) -> None:
        beats.append(now)
        if len(beats) >= 3:
            third.set()
        real_beat(self, healthy, now)

    monkeypatch.setattr(knightd.Daemon, "beat", beat)
    # Set once knightd.main returns, so a knightd that idled out fails at once, not after the sender's 30 s.
    over = threading.Event()

    def send() -> None:
        deadline = time.monotonic() + 30
        while not over.is_set() and time.monotonic() < deadline:
            if third.wait(0.05):
                sent.append(signum)
                os.kill(os.getpid(), signum)
                return

    def mine(n: int, _frame: object) -> None:
        late.append(n)

    previous = signal.signal(signum, mine)
    try:
        sender = threading.Thread(target=send, name="signal-sender")
        # A knightd that never stops would hang the run, and an outer timeout's SIGTERM meets knightd's own handler,
        # so a bound ends the process after 120 s. It writes every thread's stack to stacks.txt in this test's tmp_path
        # (under --basetemp), which outlives the process: pytest's capture would drop anything sent to fd 2.
        stacks = (tmp_path / "stacks.txt").open("w")
        sender.start()
        try:
            print(f"{signum!r}: any stacks below mean the 120 s bound fired while knightd.main ran", file=stacks, flush=True)
            faulthandler.dump_traceback_later(120, exit=True, file=stacks)
            assert knightd.main([]) == 0
        finally:
            faulthandler.cancel_dump_traceback_later()
            stacks.close()
            over.set()
            sender.join(30)
        assert sent == [signum], f"knightd ended after {len(beats)} beats without the signal: it idled out"
        assert exits == [] and late == []
        # The signal could land while a knightd that ignored the queue was closing after it idled out, so the way out
        # is read from what knightd said, not only from when the signal came.
        err = capsys.readouterr().err
        assert "a signal asked it to stop" in err and "idle for" not in err, err
        assert signal.getsignal(signum) is mine
    finally:
        signal.signal(signum, previous)
    knightd.lock(knightd.run_dir()).release()
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        assert reader.counts("eng-a")["queued"] == 1
    finally:
        reader.close()


def test_a_signal_that_lands_while_the_stop_events_lock_is_held_is_not_waited_for():
    """The handler runs in the main thread, which holds the event's lock at each turn of its wait. It set the event, so a
    signal landing there waited for a lock its own thread held, for ever, and knightd outlived its stop. The lock is held
    here by the thread that then runs the handler, as the main thread would."""
    stop = knightd.Stop()

    def landed() -> None:
        with stop.event._cond:
            stop.signalled(signal.SIGTERM, None)

    thread = threading.Thread(target=landed, name="signal-in-the-lock", daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive(), "the handler waits for a lock its own thread holds"
    assert stop.count == 1


def test_a_signal_during_the_wait_is_followed_by_no_further_pass(monkeypatch):
    """The mark was first asked before the wait, so a knightd told to stop during it read its queue once more, and told the dead
    man's switch that all was well."""
    daemon = knightd.start()
    try:
        passes: list[int] = []
        with monkeypatch.context() as here:
            here.setattr(daemon, "poll", lambda: passes.append(1))
            here.setattr(daemon.stopping, "wait", lambda timeout: daemon.signalled(signal.SIGTERM, None) and False)
            assert daemon.serve() == 0 and passes == [] and daemon.stopping.is_set()
    finally:
        daemon.close()


# What each file hands to signal.signal: a handler of its own, by name; the one that stood there before, put back; or the system's.
# re-identify's identify.py hands its alarm signal to _deadline, which only raises Deadline: it takes no lock and calls nothing, so
# the read it cuts short ends where it stands, and main turns the exception into the tool's own exit. knight_jwt.py's _alarm does the
# same with Stop, an exception that keeps one word.
HANDED = {"relay.py": {"stop"}, "cli.py": {"_interrupt", "handler"}, "knightd.py": {"stop.signalled", "handler"},
          "netrelay.py": {"on_signal(box)"}, "osint.py": {"signal.SIG_IGN", "signal.SIG_DFL"}, "identify.py": {"_deadline"},
          "knight_jwt.py": {"_alarm"}}
HANDLERS = {"relay.py": ["stop"], "cli.py": ["_interrupt"], "knightd.py": ["signalled", "signalled"], "netrelay.py": ["stop"], "osint.py": [],
            "identify.py": ["_deadline"], "knight_jwt.py": ["_alarm"]}
# What a handler may call: the way out of the process, the exception it raises, and knightd's own mark.
MAY_CALL = {"_exit_now", "signal.Signals", "KeyboardInterrupt", "self.stop.signalled"}
# And the exception one file makes: Stop is another class in knightd.py, so its name is allowed in this file alone.
MAKES = {"knight_jwt.py": {"Stop"}}


def test_no_signal_handler_of_knight_takes_a_lock():
    """The same fault stood in the net relay, in knightd and in the recording relay, one after the other: the thread a handler
    interrupts may hold the lock it asks for. So a handler leaves a plain mark, raises or exits, and calls nothing else, a helper
    of its own included. A file that hands another function to signal.signal has to be named here first."""
    handed: dict[str, set[str]] = {}
    held: dict[str, list[str]] = {}
    wrong = []
    for path in sorted(p for top in ("src", "sandbox", "containers", "lab", "scripts") for p in (ROOT / top).rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "signal.signal(" not in text and "import signal as" not in text and "from signal import" not in text:
            continue
        tree = ast.parse(text)
        to = {ast.unparse(n.args[1]) for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("signal.signal")}
        names = {word.partition("(")[0].rpartition(".")[2] for word in to}
        made = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in names]
        # One made by a call (netrelay.on_signal) is the function inside. A handler takes two things, the signal and the frame, so
        # a method of the same name that takes none, as the relay's own stop, is not one.
        own = [m for n in made for m in ([m for m in ast.walk(n) if isinstance(m, ast.FunctionDef) and m is not n] or [n])
               if len([a for a in m.args.args if a.arg != "self"]) == 2]
        handed[path.name], held[path.name] = to, [n.name for n in own]
        for body in own:
            wrong += [f"{path.name}:{n.lineno}: {ast.unparse(n)[:60]}" for n in ast.walk(body)
                      if isinstance(n, (ast.With, ast.Await)) or isinstance(n, ast.Call) and ast.unparse(n.func) not in MAY_CALL | MAKES.get(path.name, set())]
    assert handed == HANDED and held == HANDLERS
    assert wrong == []


def test_a_second_signal_exits_at_once(monkeypatch):
    exits: list[int] = []
    monkeypatch.setattr(knightd, "_exit_now", exits.append)
    daemon = knightd.start()
    try:
        daemon.signalled(signal.SIGTERM, None)
        assert daemon.stop.count == 1 and exits == []
        daemon.signalled(signal.SIGHUP, None)
        assert exits == [knightd.EXIT_AT_ONCE]
        # Stopping, it no longer waits to be idle, and the intake takes nothing more.
        assert daemon.serve() == 0 and daemon.stopping.is_set()
    finally:
        daemon.close()


def test_knightd_reads_no_variable_from_its_environment():
    """knightd takes KNIGHT_HOME through paths.home and reads nothing else from its environment (decision B10)."""
    for name in ("knightd.py", "commitsvc.py", "tokens.py", "intake.py", "admission.py", "control.py", "pump.py"):
        tree = ast.parse((ROOT / "src" / "knight" / name).read_text(encoding="utf-8"))
        reads = [node.lineno for node in ast.walk(tree)
                 if (isinstance(node, ast.Attribute) and node.attr in ("environ", "environb", "getenv", "getenvb", "putenv"))
                 or (isinstance(node, ast.Name) and node.id in ("environ", "getenv"))]
        assert reads == [], f"{name} reads its environment at lines {reads}"


def test_the_process_start_time_of_a_process_that_is_gone_is_none():
    child = subprocess.Popen([sys.executable, "-c", "pass"], env=childenv.child_env(paths.home()))
    child.wait(timeout=60)
    assert knightd.process_started(child.pid) is None
    assert knightd.process_started(os.getpid()) == knightd.process_started(os.getpid())


def test_a_connection_between_two_polls_keeps_knightd_from_idling_out(monkeypatch, capsys):
    """A client served whole between two polls leaves no open connection at either; its accept alone counts. The
    clock is the test's, so the order is fixed: the request lands past the idle time, and knightd stays."""
    clock = [0.0]
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 10)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.01)
    daemon = knightd.start()
    try:
        monkeypatch.setattr(knightd, "time", type("Clock", (), {"monotonic": staticmethod(lambda: clock[0])}))
        ticks: list[float] = []

        def poll() -> bool:
            ticks.append(clock[0])
            if len(ticks) == 1:
                clock[0] = 12.0
                found = kf.ask({"verb": "status", "token": kf.operator_token()}, kf.control_path())
                assert found["refused"] == []
                deadline = time.perf_counter() + 10
                while daemon.connections:
                    assert time.perf_counter() < deadline
                    time.sleep(0.01)
            elif len(ticks) == 2:
                clock[0] = 21.0
            else:
                daemon.stopping.set()
            # The read answered, so only the accept keeps knightd from idling out; a read that did not would too.
            return True

        monkeypatch.setattr(daemon, "poll", poll)
        assert daemon.serve() == 0
    finally:
        daemon.close()
    assert len(ticks) == 3
    err = capsys.readouterr().err
    assert "idle" not in err and "a signal asked it to stop" in err


def test_a_connection_held_open_past_the_idle_time_keeps_knightd_up_until_it_closes(monkeypatch, capsys):
    """The open connection half of serve's idle check. A client connects to the intake before the loop
    starts and sends nothing, so no pass sees a new accept, only a connection still open. The clock is the test's: the
    connection stays open across two passes, each past the idle time from the one before, and knightd stays. Then the
    client closes, and knightd exits idle once the idle time has passed since the last pass that saw the connection,
    and not a pass sooner. Hooks on the connection's thread mark when it opened and when it ended, so nothing waits on
    a sleep, and a fifth pass stops the loop, so a loop that never idles out cannot hang the test.

    Failed first with `self.connections` taken out of the idle check: knightd exited idle at the first pass, with the
    connection open."""
    clock = [0.0]
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 10)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.01)
    daemon = knightd.start()
    try:
        opened, ended = threading.Event(), threading.Event()
        serve_one = daemon.intake._serve

        def watched(conn: Any) -> None:
            opened.set()
            try:
                serve_one(conn)
            finally:
                ended.set()

        monkeypatch.setattr(daemon.intake, "_serve", watched)
        ticks: list[tuple[float, int, int]] = []
        with kf.connected() as client:
            assert opened.wait(600), "the intake never took the connection"
            monkeypatch.setattr(knightd, "time", type("Clock", (), {"monotonic": staticmethod(lambda: clock[0])}))
            real_poll = daemon.poll

            def poll() -> bool:
                answered = real_poll()
                # The read answered, so only the open connection keeps knightd from idling out.
                assert answered is True
                if len(ticks) == 0:
                    clock[0] = 12.0
                elif len(ticks) == 1:
                    clock[0] = 24.0
                elif len(ticks) == 2:
                    client.close()
                    assert ended.wait(600), "the intake never saw the connection close"
                    clock[0] = 33.9
                elif len(ticks) == 3:
                    clock[0] = 34.0
                else:
                    daemon.stopping.set()
                ticks.append((clock[0], daemon.connections, daemon.accepted))
                return answered

            monkeypatch.setattr(daemon, "poll", poll)
            assert daemon.serve() == 0
    finally:
        daemon.close()
    # One accept, before the loop began; open across the first two passes, closed for the last two.
    assert ticks == [(12.0, 1, 1), (24.0, 1, 1), (33.9, 0, 1), (34.0, 0, 1)]
    err = capsys.readouterr().err
    assert "knightd: idle for 10 seconds" in err and "a signal asked it to stop" not in err


@pytest.mark.parametrize("checked", ["before", "after"])
def test_a_submission_in_the_idle_exit_window_is_admitted_and_kept_queued_or_refused_stopping(
        monkeypatch, capsys, tmp_path, checked):
    """The idle exit window: a submission whose connection is accepted after the idle pass has read the accepted
    count and before that pass sets the stop event. The pass looks at neither the count nor the queue again, so
    knightd exits idle whatever the submission meets. Two hooks fix the order, with no clock: the stop event's set
    lands the submission before it sets the event, and the intake's take waits until the test lets it on, so the
    intake's `stopping` check runs before the set or after it. The engagement is paused first, as kf.died_holding
    does, so the pump takes none of it.

    Checked before the set, the submission is admitted and answered, the chain holds its admit entry, and its calls
    stay queued past the exit, where the next knightd's restart finds them. Checked after the set, it is refused
    `stopping` by name and nothing of it is stored. In neither order is it taken and then lost unanswered."""
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    signed = kf.signed_scope(tmp_path)
    answers: list[dict[str, Any]] = []
    landed: list[tuple[int, int, bool]] = []
    fired: list[bool] = []
    with kf.running() as daemon:
        paused = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": kf.ENGAGEMENT}, kf.control_path())
        assert paused["refused"] == []
        request = kf.submit(signed, kf.calls(2), kf.operator_token(), workers=1)
        entered, go = threading.Event(), threading.Event()
        take = daemon.intake.take

        def gated(kind: str, pid: int, asked: dict[str, Any]) -> dict[str, Any]:
            entered.set()
            go.wait(600)
            return take(kind, pid, asked)

        def client() -> None:
            answers.append(kf.ask(request, timeout=600))

        sender = threading.Thread(target=client, name="window-client")
        set_stop = daemon.stopping.set

        def land_then_set() -> None:
            if fired:
                # close sets the event again; only the idle pass's set lands the submission.
                set_stop()
                return
            fired.append(True)
            seen = daemon.accepted
            sender.start()
            assert entered.wait(600), "the submission never reached the intake's take"
            if checked == "before":
                go.set()
                sender.join(600)
                landed.append((seen, daemon.accepted, daemon.stopping.is_set()))
                set_stop()
            else:
                set_stop()
                go.set()
                sender.join(600)
                landed.append((seen, daemon.accepted, daemon.stopping.is_set()))

        monkeypatch.setattr(daemon.intake, "take", gated)
        monkeypatch.setattr(daemon.stopping, "set", land_then_set)
        assert daemon.serve() == 0
    # The connection was accepted after the idle pass read the count, and the event stood as the test placed it.
    [(seen, accepted, stopped)] = landed
    assert accepted == seen + 1 and stopped is (checked == "after")
    assert "knightd: idle for 0.3 seconds" in capsys.readouterr().err
    [found] = answers
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        rows = reader.rows(kf.ENGAGEMENT)
    finally:
        reader.close()
    admits = [e["data"]["sub_id"] for e in audit.entries(kf.ENGAGEMENT)
              if e["kind"] == commitsvc.SCHED and e["data"].get("op") == "admit"]
    if checked == "before":
        assert found["refused"] == [] and len(found["admitted"]) == 2
        assert sorted(r.call_id for r in rows) == sorted(found["admitted"]) and {r.state for r in rows} == {"queued"}
        assert admits == [found["sub_id"]]
    else:
        assert [r["reason_code"] for r in found["refused"]] == ["stopping"]
        assert found["admitted"] == [] and found["sub_id"] is None
        assert rows == [] and admits == []


def test_knightd_warns_naming_both_paths_when_neither_tmutil_nor_the_attribute_excludes_them(monkeypatch, capsys, tmp_path):
    """What Time Machine could not be told to leave out reaches knightd's log by name."""
    # A tmutil that cannot run, and an attribute the file system refuses: nothing reaches Time Machine.
    monkeypatch.setattr(queuestore, "TMUTIL", str(tmp_path / "no-tmutil"))

    def refused(path: str, name: str, value: bytes) -> None:
        raise OSError(1, "the drill's attribute is refused")

    monkeypatch.setattr(queuestore, "_setxattr", refused)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    assert knightd.main([]) == 0
    warned = [line for line in capsys.readouterr().err.splitlines() if line.startswith("warning: ")]
    queue = queuestore.queue_path()
    # The scheduler's journal beside queue.db is excluded by the same call, and named too.
    assert [line.split(": tmutil: ", 1)[0] for line in warned] == [f"warning: {queue.parent}", f"warning: {queue}",
                                                                    f"warning: {queue.parent / 'sched'}"]
    assert all("the drill's attribute is refused" in line for line in warned)


def test_a_start_that_fails_on_anything_exits_2_with_one_refuse_line(monkeypatch, capsys):
    # An error main did not name (a chain byte that is not UTF-8 raised one) left a traceback.
    def start(stop=None):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    monkeypatch.setattr(knightd, "start", start)
    assert knightd.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refuse: knightd could not start") and "UnicodeDecodeError" in err
    assert "Traceback" not in err


# --- Calls an older knightd queued in plaintext are withdrawn at start ----------

OLD = ("eng-old-a", "eng-old-b", "eng-old-shut")


def older_queue(canary: dict[str, str]) -> dict[str, bytes]:
    """A version 2 queue file as an older knightd left it, written by hand as tests/test_queuestore.py writes one: two
    queued calls and a finished one of eng-old-a, one queued call of eng-old-b and one of eng-old-shut, each queued
    document in plaintext naming its engagement's canary. Return each queued document by call id."""
    from test_queuestore import V2_COLUMNS, VERSION_2

    layout = [("eng-old-a", "queued"), ("eng-old-a", "queued"), ("eng-old-a", "done"), ("eng-old-b", "queued"),
              ("eng-old-shut", "queued")]
    path = queuestore.queue_path()
    paths.private_dir(path.parent)
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode = WAL")
    docs: dict[str, bytes] = {}
    with raw:
        for sql in VERSION_2:
            raw.execute(sql)
        raw.execute("UPDATE meta SET value = '4' WHERE key = 'epoch'")
        for n, engagement in enumerate(OLD):
            raw.execute("INSERT INTO submissions VALUES (?, ?, '[\"r1\"]', '/scope.yaml', '/scope.pub', NULL, 1, 1, "
                        "'operator', ?, '2026-11-01T00:00:00+00:00', ?)", (f"sub-{engagement}", engagement, "0" * 64, n))
        for n, (engagement, state) in enumerate(layout):
            call_id, final = f"{n:032x}", state in queuestore.FINAL
            doc = json.dumps({"engagement": engagement, "run_id": "r1", "lane": "scout", "tool": "nmap",
                              "target": f"{canary[engagement]}.lab.test"}, sort_keys=True).encode()
            if not final:
                docs[call_id] = doc
            raw.execute(f"INSERT INTO calls ({', '.join(V2_COLUMNS)}) VALUES ({', '.join('?' * len(V2_COLUMNS))})",
                        (call_id, f"sub-{engagement}", n, engagement, "r1", "scout", "nmap", n + 1, None if final else doc,
                         state, None if final else "behind_submission", 3 if final else None, 1 if final else 0,
                         40 if final else None, "2026-11-01T00:00:00+00:00", "P3", 300))
    raw.close()
    path.chmod(0o600)
    return docs


def test_queued_calls_an_older_knightd_left_in_plaintext_are_withdrawn_at_start_and_never_run(monkeypatch, capsys):
    """Failed before its change: knightd started with the plaintext rows still queued and their documents in the file.
    Each open engagement takes one withdraw entry for its queued calls, which end refused waiting `payload_unsealed`
    with no document; a continue runs none of them. A closed engagement's rows and chain are left as they were."""
    from knight import run

    canary = {e: f"plain-{e}-{os.urandom(8).hex()}" for e in OLD}
    docs = older_queue(canary)
    shut = audit.closed_path("eng-old-shut")
    paths.private_dir(shut.parent)
    shut.write_text("", encoding="utf-8")
    ran: list[object] = []
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: ran.append(c))
    with kf.running() as daemon:
        for engagement in OLD[:2]:
            answer = kf.ask({"verb": "continue", "token": kf.operator_token(), "engagement": engagement,
                             "presence": "terminal"}, kf.control_path())
            assert answer["refused"] == []
        time.sleep(0.5)
        found = {r.call_id: r for r in daemon.commit.rows()}
    assert ran == []
    ids = sorted(found)
    for call_id in (ids[0], ids[1], ids[3]):
        row = found[call_id]
        assert (row.state, row.wait_reason, row.payload) == ("refused", "payload_unsealed", None)
    assert found[ids[2]].state == "done"
    assert (found[ids[4]].state, found[ids[4]].payload) == ("queued", docs[ids[4]])
    pid = os.getpid()
    for engagement, count in (("eng-old-a", 2), ("eng-old-b", 1)):
        withdrawn = [e["data"] for e in audit.entries(engagement)
                     if e["kind"] == commitsvc.SCHED and e["data"]["op"] == "withdraw"]
        assert withdrawn == [{"op": "withdraw", "reason": "payload_unsealed", "count": count,
                              "client": {"kind": commitsvc.KNIGHTD, "pid": pid}}]
        assert canary[engagement].encode() not in audit.chain_path(engagement).read_bytes()
    assert audit.entries("eng-old-shut") == []
    warned = [line for line in capsys.readouterr().err.splitlines() if "submit them again" in line]
    assert len(warned) == 2
    assert "2 calls of eng-old-a" in warned[0] and "1 call of eng-old-b" in warned[1]
    path = queuestore.queue_path()
    held = b"".join((path.parent / n).read_bytes() for n in (path.name, path.name + "-wal", path.name + "-shm")
                    if (path.parent / n).exists())
    assert canary["eng-old-a"].encode() not in held and canary["eng-old-b"].encode() not in held
    # The closed engagement's rows are left where they are: the engagement stays held as halted.
    assert canary["eng-old-shut"].encode() in held


# --- knightd purges a closed engagement's queue rows ----------------------------

SHUT = "eng-shut"


def dead_queue(engagement: str, states: tuple[str, ...]) -> list[queuestore.Row]:
    """One submission of `engagement` with a row in each of `states`, as a knightd of epoch 1 that died left it,
    written by the test with no knightd running. Return the rows as admitted, each with its sealed document."""
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        epoch = store.bump_epoch()
        sub = queuestore.Submission(sub_id=f"sub-{engagement}", engagement=engagement, run_ids=("r1",),
                                    scope_path="/s.yaml", pub_path="/s.pub", batch_path=None, workers=1, per_target=1,
                                    client_kind="operator", payload_sha256="0" * 64,
                                    admitted_at="2026-11-03T00:00:00+00:00")
        made = []
        for n in range(len(states)):
            call_id = os.urandom(16).hex()
            made.append(queuestore.Row(call_id=call_id, sub_id=sub.sub_id, idx=n, engagement=engagement, run_id="r1",
                                       lane="recon", tool="nmap", rank=n + 1,
                                       payload=queue_rows.document(engagement, call_id, {"target": f"h{n}.lab.test"})))
        assert store.enqueue(sub, made, cap=100) == len(made)
        for row, state in zip(made, states, strict=True):
            if state != "queued":
                assert store.lease(row.call_id, epoch)
            if state in queuestore.FINAL or state == "started":
                assert store.transition(row.call_id, state)
        assert store.admit_seq(sub.sub_id, 1) is not False
    finally:
        store.close()
    return made


def shut(engagement: str, layers: tuple[str, ...] = ("marker", "entry")) -> bytes:
    """Close `engagement` as knight close leaves it, or with only the layers named; return its chain's bytes."""
    if "entry" in layers:
        audit.append(engagement, audit.CLOSED, {"shred": {"status": "complete"}})
    if "marker" in layers:
        marker = audit.closed_path(engagement)
        paths.private_dir(marker.parent)
        marker.write_text("", encoding="utf-8")
    return audit.chain_path(engagement).read_bytes()


def queue_bytes() -> bytes:
    path = queuestore.queue_path()
    return b"".join((path.parent / n).read_bytes() for n in (path.name, path.name + "-wal", path.name + "-shm")
                    if (path.parent / n).exists())


@pytest.mark.parametrize("layers", [("entry",), ("marker", "entry")])
def test_a_restart_purges_a_closed_engagements_rows_and_then_exits_idle(monkeypatch, capsys, layers):
    """Failed before its change: the restart held the closed engagement with its rows as they were, so knightd never
    went idle. Its verified chain holds engagement_closed, so its rows go, it stays held as halted, its chain takes
    nothing, and with no unfinished call left knightd exits idle."""
    made = dead_queue(SHUT, ("queued", "queued", "done"))
    chain = shut(SHUT, layers)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    daemon = knightd.start()
    try:
        assert daemon.commit.rows(SHUT) == []
        assert daemon.holds.reason(SHUT) == "halted"
        assert daemon.serve() == 0
    finally:
        daemon.close()
    err = capsys.readouterr().err
    assert "idle" in err
    assert [line for line in err.splitlines() if SHUT in line and "purged" in line and "3 queue rows" in line]
    assert audit.chain_path(SHUT).read_bytes() == chain
    held = queue_bytes()
    assert not [r.call_id for r in made[:2] if (r.payload or b"") in held]



def test_a_restart_purges_the_rows_a_dead_knightd_leased_or_started_in_a_closed_engagement(monkeypatch, capsys):
    """Failed before its change: the restart's purge kept a closed engagement's leased and started
    rows though the knightd that took them was dead, so they stayed for good and knightd never went idle. Rows of an
    epoch older than the restart's are no worker's, so every row goes, nothing is named as kept, the chain takes
    nothing, and knightd exits idle."""
    made = dead_queue(SHUT, ("queued", "leased", "started", "done"))
    chain = shut(SHUT)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    daemon = knightd.start()
    try:
        assert daemon.commit.rows(SHUT) == []
        assert daemon.holds.reason(SHUT) == "halted"
        assert daemon.serve() == 0
    finally:
        daemon.close()
    err = capsys.readouterr().err
    assert [line for line in err.splitlines() if SHUT in line and "purged" in line and "4 queue rows" in line]
    assert not [line for line in err.splitlines() if SHUT in line and "stay" in line]
    assert audit.chain_path(SHUT).read_bytes() == chain
    assert not [r for r in made if (r.payload or b"") in queue_bytes()]

def test_purge_closed_engagement_takes_the_lock_when_knightd_is_down(monkeypatch):
    """With no knightd, the rows are purged under the daemon lock, taken for the purge alone: every row of the
    engagement goes, the ones a dead knightd leased and started as well, since under the lock no knightd holds
    them, so no step is left; another engagement's rows stay. An engagement whose chain holds no
    engagement_closed keeps its rows, and with no queue file there is nothing to purge and none is made."""
    shut("eng-none")
    assert knightd.purge_closed_engagement("eng-none") is None
    assert not queuestore.queue_path().exists()
    made = dead_queue(SHUT, ("queued", "leased", "done", "started"))
    other = dead_queue("eng-open", ("queued",))
    shut(SHUT)
    real = commitsvc.purge_offline
    seen: list[str] = []

    def under_the_lock(engagement: str) -> tuple[int, list[str]]:
        with pytest.raises(knightd.Locked, match=f"pid {os.getpid()}"):
            knightd.lock(knightd.run_dir())
        seen.append(engagement)
        return real(engagement)

    monkeypatch.setattr(commitsvc, "purge_offline", under_the_lock)
    step = knightd.purge_closed_engagement(SHUT)
    assert seen == [SHUT]
    assert step is None
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        assert reader.rows(SHUT) == []
        assert [r.call_id for r in reader.rows("eng-open")] == [other[0].call_id]
    finally:
        reader.close()
    # The lock went with the purge.
    knightd.lock(knightd.run_dir()).release()
    assert not [r for r in made if (r.payload or b"") in queue_bytes()]
    with pytest.raises(knightd.KnightdError, match="not_closed"):
        knightd.purge_closed_engagement("eng-open")
    knightd.lock(knightd.run_dir()).release()
    # A knightd that took the lock between the two reads is asked once, and one that cannot be reached is named.
    monkeypatch.setattr(knightd, "lock", lambda folder: (_ for _ in ()).throw(knightd.Locked(4242)))
    with pytest.raises(knightd.KnightdError, match="pid 4242"):
        knightd.purge_closed_engagement(SHUT)


def test_purge_closed_engagement_names_a_hung_knightd(monkeypatch):
    """A knightd that holds its lock and never answers on its control socket fails the purge, naming its pid and what
    to do; every row stays."""
    from knight import intake, tokens

    made = dead_queue(SHUT, ("queued", "queued"))
    shut(SHUT)
    monkeypatch.setattr(knightd, "PURGE_SECONDS", 0.5)
    folder = knightd.run_dir()
    held = knightd.lock(folder)
    places = [folder / intake.INTAKE_SOCKET, folder / intake.CONTROL_SOCKET]
    # Listening and never accepting, with this epoch's operator token written: a knightd that hung.
    bound = list(zip(intake.bind_sockets(places), places, strict=True))
    tokens.Tokens(1, folder)
    try:
        began = time.monotonic()
        with pytest.raises(knightd.KnightdError) as found:
            knightd.purge_closed_engagement(SHUT)
        assert time.monotonic() - began < 10
    finally:
        intake.close_sockets(bound)
        held.release()
    why = str(found.value)
    assert f"pid {os.getpid()}" in why and "stop it, then run knight engagement close again" in why
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        assert [r.call_id for r in reader.rows(SHUT, ("queued",))] == [r.call_id for r in made]
    finally:
        reader.close()


# --- A withdraw leases and refuses each row in one transaction ---------------------------------------

WITHDRAWN = "eng-withdrawn"


def test_a_withdraw_cut_short_leaves_its_row_queued_and_the_restart_writes_no_crash_entry():
    """Failed before its change: a withdraw leased each row in one transaction and moved it to refused
    in a second, so a withdraw cut short between the two left the row leased under that knightd's epoch, and the next
    restart counted it as a call the dead knightd had taken and wrote a crash entry. The lease and the move are one
    transaction now: a move that fails takes the lease back with it, the row stays queued with its document, and the
    restart writes no crash entry."""
    made = dead_queue(WITHDRAWN, ("queued",))
    svc = commitsvc.CommitService()
    svc.start()
    try:
        store = svc._store
        real = store._db

        class Failing:
            def execute(self, sql, *args):
                if sql.startswith("UPDATE calls") and ("'refused'" in sql or (args and "refused" in args[0])):
                    raise sqlite3.OperationalError("disk I/O error")
                return real.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(real, name)

        store._db = Failing()
        try:
            with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
                svc.withdraw(WITHDRAWN, [made[0].call_id], knightd.PAYLOAD_UNSEALED)
        finally:
            store._db = real
    finally:
        svc.stop()
    daemon = knightd.start()
    try:
        ops = [e["data"]["op"] for e in audit.entries(WITHDRAWN) if e["kind"] == commitsvc.SCHED]
        assert "crash" not in ops and ops[0] == "withdraw"
        rows = daemon.commit.rows(WITHDRAWN)
        assert [(r.call_id, r.state, r.payload) for r in rows] == [(made[0].call_id, "queued", made[0].payload)]
        assert daemon.holds.reason(WITHDRAWN) == commitsvc.RESTART
    finally:
        daemon.close()


# --- the heartbeat and knightd's health events ----------------------------------------

RECEIVER_URL = "https://receiver.example.com/ping/canary-token-7f3a"


@contextlib.contextmanager
def serving(daemon: knightd.Daemon) -> Iterator[None]:
    """Run `daemon.serve` on a thread of the test's, named test-serve, until the block ends."""
    failed: list[BaseException] = []

    def run() -> None:
        try:
            daemon.serve()
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            failed.append(exc)

    thread = threading.Thread(target=run, name="test-serve")
    thread.start()
    try:
        yield
    finally:
        daemon.stopping.set()
        thread.join(30)
    assert not failed, failed


def wait_for(done: Callable[[], bool], seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, "waited too long"
        time.sleep(0.01)


def fast(monkeypatch, heartbeat: float = 0.02) -> None:
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 600)
    monkeypatch.setattr(knightd, "HEARTBEAT_SECONDS", heartbeat)


def counted_polls(monkeypatch, daemon: knightd.Daemon, failing: threading.Event | None = None) -> dict[str, int]:
    """Count the loop's polls, each once it has returned. A pass reads the queue once, in its poll. While `failing`
    is set every queue read raises CommitError; poll catches it and the pass counts as unanswered, so the loop runs
    on and never idles out. A read anywhere else in serve that let the error out would end the loop."""
    polls = {"n": 0}
    real_poll, real_read = daemon.poll, daemon.commit.unfinished_engagements

    def poll() -> bool:
        try:
            return real_poll()
        finally:
            polls["n"] += 1

    def read() -> list[str]:
        if failing is not None and failing.is_set():
            raise commitsvc.CommitError("the drill's queue cannot be read")
        return real_read()

    monkeypatch.setattr(daemon, "poll", poll)
    monkeypatch.setattr(daemon.commit, "unfinished_engagements", read)
    return polls


def logged(kind: str) -> list[dict[str, object]]:
    """The events of `kind` in knightd's own event log, each checked against the schema and its kind's row."""
    path = paths.home() / "events" / "knightd.jsonl"
    found = [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []
    for event in found:
        events.validate(event)
    return [event for event in found if event["kind"] == kind]


def test_the_loop_writes_the_heartbeat_only_while_its_queue_read_and_pump_answer(monkeypatch):
    """Failed before its change: knightd kept no heartbeat, so nothing outside it could tell a loop that runs from
    one that is wedged. The loop writes run/heartbeat.json with its pid and start time on its own thread, on a pass
    whose queue read answered and whose pump thread is alive, at most once every HEARTBEAT_SECONDS."""
    fast(monkeypatch)
    beats: list[str] = []
    real = observe.heartbeat

    def heartbeat() -> None:
        beats.append(threading.current_thread().name)
        real()

    monkeypatch.setattr(observe, "heartbeat", heartbeat)
    with kf.running() as daemon:
        assert observe.read_heartbeat() is None
        with serving(daemon):
            wait_for(lambda: len(beats) >= 3)
        record = observe.read_heartbeat()
        assert observe.STARTED is not None
        assert record == {"v": 1, "pid": os.getpid(), "started": observe.STARTED, "time": record["time"]}
        assert set(beats) == {"test-serve"}
        # The pacing by an injected clock, from no write yet.
        beats.clear()
        daemon.beat_at = None
        monkeypatch.setattr(knightd, "HEARTBEAT_SECONDS", 5)
        for now in (100.0, 104.9, 105.0, 109.0, 110.0):
            daemon.beat(True, now)
        assert len(beats) == 3
        daemon.beat(False, 200.0)
        assert len(beats) == 3
        daemon.beat(True, 200.0)
        assert len(beats) == 4


def test_a_failed_queue_read_or_a_dead_pump_leaves_the_heartbeat_old(monkeypatch, capsys):
    fast(monkeypatch)
    failing = threading.Event()
    with kf.running() as daemon:
        polls = counted_polls(monkeypatch, daemon, failing)

        def unchanged_for(passes: int) -> None:
            # Two polls on, every pass that began before the change has written what it was going to.
            start = polls["n"]
            wait_for(lambda: polls["n"] >= start + 2)
            before = observe.read_heartbeat()
            later = polls["n"]
            wait_for(lambda: polls["n"] >= later + passes)
            assert observe.read_heartbeat() == before

        with serving(daemon):
            wait_for(lambda: observe.read_heartbeat() is not None)
            failing.set()
            unchanged_for(10)
            old = observe.read_heartbeat()
            failing.clear()
            wait_for(lambda: observe.read_heartbeat() != old)
            assert daemon.pump.alive
            daemon.pump.stop()
            assert not daemon.pump.alive
            unchanged_for(10)
    assert "the drill's queue cannot be read" in capsys.readouterr().err


def test_the_heartbeat_event_goes_to_the_daemon_file_at_most_once_a_minute(monkeypatch):
    """The heartbeat and capacity events go to events/knightd.jsonl from the loop's own pass, on a healthy one, at
    most once every HEARTBEAT_EVENT_SECONDS (60), however often the file is written; capacity carries the slots and
    how many engagements have unfinished rows, and neither carries an engagement or a call."""
    assert knightd.HEARTBEAT_SECONDS == 5 and knightd.HEARTBEAT_EVENT_SECONDS == 60
    with kf.running() as daemon:
        daemon.unfinished = ["eng-a", "eng-b"]
        for now, healthy in ((100.0, True), (159.9, True), (160.0, False), (160.0, True), (200.0, True),
                             (219.9, True), (220.0, True)):
            daemon.beat(healthy, now)
        beats, sizes = logged("heartbeat"), logged("capacity")
        assert len(beats) == 3 and len(sizes) == 3
        for event in beats + sizes:
            assert (event["category"], event["severity"]) == ("health", events.INFORMATIONAL)
            assert event["engagement"] is None and event["call_id"] is None
        assert [event["data"] for event in beats] == [{}] * 3
        assert [event["data"] for event in sizes] == [{"slots": daemon.pump.slots, "engagements": 2}] * 3
        assert not (paths.home() / "events" / "engagements").exists()
    fast(monkeypatch)
    emitted: list[tuple[str, str]] = []
    real = eventlog.emit

    def emit(kind: str, *args: Any, **kwargs: Any) -> bool:
        emitted.append((kind, threading.current_thread().name))
        return real(kind, *args, **kwargs)

    monkeypatch.setattr(eventlog, "emit", emit)
    with kf.running() as daemon:
        polls = counted_polls(monkeypatch, daemon)
        with serving(daemon):
            wait_for(lambda: polls["n"] >= 20)
    assert len(logged("heartbeat")) == 4 and len(logged("capacity")) == 4
    assert [entry for entry in emitted if entry[0] in ("heartbeat", "capacity")] == [
        ("heartbeat", "test-serve"), ("capacity", "test-serve")]


def test_the_deadman_state_event_carries_a_state_code_and_never_the_address(monkeypatch):
    """Each start logs the switch's state as a deadman_state health event once the pump runs: a code from a closed
    list, at severity 6, or 4 when the switch is off by a fault. The receiver's address and the fault's words never
    enter the log."""

    def sender(cafile: Path | None = None) -> Callable[[str, bytes], None]:
        def send(url: str, body: bytes) -> None:
            raise AssertionError("a start with no unfinished call sent a ping")

        return send

    monkeypatch.setattr(deadman, "https_sender", sender)
    alerts = paths.private_dir(paths.home()) / deadman.FILE
    with kf.running() as daemon:
        assert daemon.watch.state == deadman.NO_RECEIVER
    alerts.write_text(f'[deadman]\nurl = "{RECEIVER_URL}"\n', encoding="utf-8")
    os.chmod(alerts, 0o600)
    with kf.running() as daemon:
        assert daemon.watch.state == deadman.ON
    os.chmod(alerts, 0o640)
    with kf.running() as daemon:
        fault = daemon.watch.state
        assert fault.startswith("off: ") and fault not in (deadman.NO_RECEIVER, deadman.STOPPING)
    found = logged("deadman_state")
    assert [(event["data"], event["severity"]) for event in found] == [
        ({"state": "off_no_receiver"}, events.INFORMATIONAL), ({"state": "on"}, events.INFORMATIONAL),
        ({"state": "off_fault"}, events.WARNING)]
    assert all(event["category"] == "health" and event["engagement"] is None for event in found)
    raw = (paths.home() / "events" / "knightd.jsonl").read_bytes()
    for secret in ("receiver.example.com", "canary-token-7f3a", deadman.FILE, fault.removeprefix("off: ")):
        assert secret.encode() not in raw
    assert [knightd._switch_code(state) for state in (deadman.ON, deadman.NO_RECEIVER, deadman.STOPPING, fault)] == [
        "on", "off_no_receiver", "stopping", "off_fault"]


def test_the_heartbeat_file_is_removed_at_start_and_close(monkeypatch):
    """A heartbeat a dead knightd left goes once the next one holds the lock, and a knightd's own goes under the lock
    as it closes, so a heartbeat never outlives the knightd that kept it."""
    path = paths.home() / "run" / observe.HEARTBEAT_FILE
    monkeypatch.setattr(observe, "STARTED", 5.0)
    observe.heartbeat()
    assert path.exists()
    with kf.running() as daemon:
        assert not path.exists()
        daemon.beat(True, 0.0)
        assert observe.read_heartbeat()["pid"] == os.getpid()
        present: list[bool] = []
        real_release = daemon.held.release

        def release() -> None:
            present.append(path.exists())
            real_release()

        monkeypatch.setattr(daemon.held, "release", release)
    assert present == [False] and not path.exists()


# --- The loop exports the chains of the engagements it read -------------------------------


def test_poll_exports_the_chains_of_the_engagements_it_read_at_most_every_export_seconds(monkeypatch):
    """Failed before its change: knightd exported no chain entry. Each poll that comes EXPORT_SECONDS (5) or more
    after the last export exports the chain of each engagement it read with unfinished rows and of each read since
    the last export, so an engagement whose last call just ended is exported once more; the rest export nothing."""
    assert knightd.EXPORT_SECONDS == 5
    exported: list[list[str]] = []

    def export_chain(engagement: str) -> eventlog.Export:
        exported[-1].append(engagement)
        return eventlog.Export(0, 0)

    monkeypatch.setattr(eventlog, "export_chain", export_chain)
    with kf.running() as daemon:
        for now, unfinished in ((100.0, ["eng-b", "eng-a"]), (102.0, ["eng-c"]), (104.9, []), (105.0, []),
                                (109.9, ["eng-d"]), (110.0, []), (115.0, []), (120.0, [])):
            exported.append([])
            daemon.unfinished = unfinished
            daemon.export(now)
    assert exported == [["eng-a", "eng-b"], [], [], ["eng-a", "eng-b", "eng-c"], [], ["eng-d"], [], []]


def test_the_loop_exports_an_engagements_chain_on_its_own_thread_and_never_writes_the_chain(monkeypatch):
    """On the loop's own pass, the chain of an engagement with unfinished rows reaches its event log as chain_entry
    events, from the loop's thread alone, and the chain's bytes are left as they were."""
    fast(monkeypatch)
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    entry = audit.append("eng-1", "scope_approved", {"scope": "lab"})
    chain = audit.chain_path("eng-1").read_bytes()
    threads: list[str] = []
    real = eventlog.export_chain

    def export_chain(engagement: str) -> eventlog.Export:
        threads.append(threading.current_thread().name)
        return real(engagement)

    monkeypatch.setattr(eventlog, "export_chain", export_chain)
    log = paths.home() / "events" / "engagements" / "eng-1" / "audit.jsonl"
    with kf.running() as daemon:
        monkeypatch.setattr(daemon.commit, "unfinished_engagements", lambda: ["eng-1"])
        with serving(daemon):
            wait_for(lambda: log.exists())
    found = [json.loads(line) for line in log.read_bytes().splitlines()]
    assert [(e["kind"], e["category"], e["data"]) for e in found] == [
        ("chain_entry", "audit", {"seq": 0, "hash": entry["hash"], "entry_kind": "scope_approved"})]
    assert threads and set(threads) == {"test-serve"}
    assert audit.chain_path("eng-1").read_bytes() == chain


def test_an_engagement_whose_chain_is_behind_is_exported_again_until_it_is_caught_up(monkeypatch):
    """Failed before its change: the export read a chain whole in one pass of the loop, so a long
    chain held the loop, its heartbeat and its dead man's switch until every entry was written. A pass now exports at
    most eventlog.EXPORT_LINES entries of each chain, and an engagement whose chain has more is exported again on the
    next export even once it has no unfinished row, until it is caught up."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    chain = audit.chain_path("eng-1")
    paths.private_dir(chain.parent)
    chain.write_bytes(b"".join((json.dumps({"seq": seq, "hash": f"{seq:064x}", "kind": "scope_approved",
                                            "time": "2026-11-05T12:00:00.123456Z"}) + "\n").encode()
                               for seq in range(2500)))
    chain.chmod(0o600)
    log = paths.home() / "events" / "engagements" / "eng-1" / "audit.jsonl"
    counts: list[int] = []
    with kf.running() as daemon:
        for now, unfinished in ((100.0, ["eng-1"]), (105.0, []), (110.0, []), (115.0, []), (120.0, [])):
            daemon.unfinished = unfinished
            daemon.export(now)
            counts.append(len(log.read_bytes().splitlines()))
    assert counts == [1000, 2000, 2500, 2500, 2500]
    assert not daemon.to_export




def _long_chain(engagement: str, count: int) -> None:
    chain = audit.chain_path(engagement)
    paths.private_dir(chain.parent)
    chain.write_bytes(b"".join((json.dumps({"seq": seq, "hash": f"{seq:064x}", "kind": "scope_approved",
                                            "time": "2026-01-01T00:00:00.000000Z"}) + "\n").encode()
                               for seq in range(count)))
    chain.chmod(0o600)


def test_an_export_pass_that_fails_partway_is_tried_again_until_the_chain_is_caught_up(monkeypatch):
    """Failed before its change: a pass whose write failed partway said the chain had no more, so
    an engagement with no unfinished row was dropped from the export with 399 of its 800 entries mirrored, and nothing
    took it up again. A pass that fails once the chain is open now says it may have more, and the next export goes on
    from the cursor."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(eventlog, "_warned", set())
    log = paths.home() / "events" / "engagements" / "eng-1" / "audit.jsonl"
    real = eventlog._append
    written: list[str] = []

    def append(folder: int, name: str, line: bytes) -> None:
        if name == log.name:
            written.append(name)
            if len(written) == 400:
                raise OSError(28, "No space left on device")
        real(folder, name, line)

    monkeypatch.setattr(eventlog, "_append", append)
    counts: list[int] = []
    with kf.running() as daemon:
        # The engagement's last row has finished by the second export, which is its once more; that pass fails at
        # its 400th entry.
        for now, unfinished in ((100.0, ["eng-1"]), (105.0, []), (110.0, []), (115.0, [])):
            if now == 105.0:
                _long_chain("eng-1", 800)
            daemon.unfinished = unfinished
            daemon.export(now)
            counts.append(len(log.read_bytes().splitlines()) if log.exists() else 0)
    assert counts == [0, 399, 800, 800]
    assert [json.loads(line)["data"]["seq"] for line in log.read_bytes().splitlines()] == list(range(800))
    assert not daemon.to_export


def test_a_chain_still_behind_when_knightd_exits_is_exported_by_the_next_knightd(monkeypatch):
    """Failed before its change: the engagements whose chains were behind lived in one knightd's
    memory alone, so a knightd that exited idle or on a signal left the rest of a long chain until that engagement's
    next call, which a closed engagement never has. A knightd now starts with each engagement whose cursor stops short
    of its chain's size to export; one caught up, and a folder of the log with no chain, are left out."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    _long_chain("eng-1", 2500)
    _long_chain("eng-2", 3)
    assert eventlog.export_chain("eng-1").more and not eventlog.export_chain("eng-2").more
    assert eventlog.emit("run_started", engagement="eng-3", calls=1)
    log = paths.home() / "events" / "engagements" / "eng-1" / "audit.jsonl"
    assert len(log.read_bytes().splitlines()) == 1000
    with kf.running() as daemon:
        assert daemon.to_export == {"eng-1"}
        for now in (100.0, 105.0, 110.0):
            daemon.unfinished = []
            daemon.export(now)
    assert [json.loads(line)["data"]["seq"] for line in log.read_bytes().splitlines()] == list(range(2500))
    assert not daemon.to_export


# --- the queue's file ---------------------------------------------------------------


def test_a_pass_exports_a_bounded_number_of_lines_however_many_engagements_are_behind(monkeypatch):
    """Failed before its change: the bound was per engagement, so a knightd that started with 30 chains behind wrote
    30 times EXPORT_LINES lines in one pass of its loop before the dead man's switch was ticked. A pass now takes no
    further engagement once it has exported EXPORT_LINES lines, so it writes fewer than twice that, and the next pass
    starts at the first engagement this one did not reach, so every one is taken up in turn and none waits on the rest."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(eventlog, "EXPORT_LINES", 10)
    names = [f"eng-{index:02d}" for index in range(30)]
    for name in names:
        _long_chain(name, 25)
        # An older knightd exported the first part of each chain and left the rest.
        assert eventlog.export_chain(name) == (10, 0, True, 10)
    folder = paths.home() / "events" / "engagements"

    def mirrored() -> dict[str, int]:
        return {name: len((folder / name / "audit.jsonl").read_bytes().splitlines()) for name in names}

    passes: list[int] = []
    reached: list[set[str]] = []
    with kf.running() as daemon:
        assert daemon.to_export == set(names)
        before = mirrored()
        for index in range(100):
            daemon.unfinished = []
            daemon.export(100.0 + index * knightd.EXPORT_SECONDS)
            after = mirrored()
            passes.append(sum(after.values()) - sum(before.values()))
            reached.append({name for name in names if after[name] > before[name]})
            before = after
    assert max(passes) < 2 * 10, passes
    # The first 30 passes reach every engagement once, in order, each taking it up where the last pass stopped.
    assert [sorted(found) for found in reached[:30]] == [[name] for name in names]
    assert mirrored() == dict.fromkeys(names, 25)
    assert sum(passes) == 30 * 15 and not daemon.to_export


# --- A pass is charged for the lines it read ------------------------------------


def _passes(daemon: knightd.Daemon, monkeypatch, count: int, export: Callable[[str], eventlog.Export]) -> list[list[str]]:
    """Run `count` export passes EXPORT_SECONDS apart with no unfinished engagement, through `export` in place of
    eventlog.export_chain, and give the engagements each pass took, in order."""
    taken: list[list[str]] = []

    def counted(engagement: str) -> eventlog.Export:
        taken[-1].append(engagement)
        return export(engagement)

    monkeypatch.setattr(eventlog, "export_chain", counted)
    for index in range(count):
        taken.append([])
        daemon.unfinished = []
        daemon.export(100.0 + index * knightd.EXPORT_SECONDS)
    return taken


def test_a_pass_whose_exports_land_nothing_still_takes_a_bounded_number_of_engagements(monkeypatch):
    """Failed before its change: a pass was charged only for the lines it exported or skipped, so with
    every export failing before it counted a line, as on a full volume, each pass took every engagement behind and
    read up to EXPORT_BYTES of each on the loop thread. Each engagement a pass takes now costs at least one line of
    the pass's EXPORT_LINES, so a pass takes a bounded number of them and the next starts where it stopped."""
    monkeypatch.setattr(eventlog, "EXPORT_LINES", 10)
    names = [f"eng-{index:02d}" for index in range(30)]
    with kf.running() as daemon:
        daemon.to_export = set(names)
        taken = _passes(daemon, monkeypatch, 6, lambda engagement: eventlog.Export(0, 0, True))
    assert taken == [names[0:10], names[10:20], names[20:30]] * 2
    assert daemon.to_export == set(names)


def test_a_pass_whose_appends_fail_is_charged_for_the_lines_it_read(monkeypatch):
    """Failed before its change: with every append to the mirror refused (ENOSPC), export_chain read
    EXPORT_LINES lines of each chain, wrote none and returned Export(0, 0, True), so the pass went on to every
    engagement behind. export_chain now says how many lines it read, and the pass is charged for them, so it takes
    one such engagement and the next pass the one after it."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(eventlog, "EXPORT_LINES", 10)
    monkeypatch.setattr(eventlog, "_warned", set())
    names = [f"eng-{index:02d}" for index in range(5)]
    for name in names:
        _long_chain(name, 25)
    real = eventlog.export_chain
    found: list[eventlog.Export] = []

    def full(folder: int, name: str, line: bytes) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    def export(engagement: str) -> eventlog.Export:
        found.append(real(engagement))
        return found[-1]

    monkeypatch.setattr(eventlog, "_append", full)
    with kf.running() as daemon:
        daemon.to_export = set(names)
        taken = _passes(daemon, monkeypatch, 10, export)
    assert taken == [[name] for name in names] * 2
    assert all(result == (0, 0, True, 10) for result in found), found


def test_a_pass_is_charged_for_the_lines_it_skipped(monkeypatch):
    """Lines that are no chain entry, such as a torn or foreign line, are read and skipped, and count
    against a pass's EXPORT_LINES as an exported entry does: 30 chains whose pending part is all such lines are read
    one engagement a pass, in turn, and never 30 times EXPORT_LINES lines in one pass of the loop."""
    monkeypatch.setattr(eventlog, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(eventlog, "EXPORT_LINES", 10)
    names = [f"eng-{index:02d}" for index in range(30)]
    for name in names:
        _long_chain(name, 10)
        assert eventlog.export_chain(name) == (10, 0, False, 10)
        with audit.chain_path(name).open("ab") as chain:
            chain.write(b"".join(json.dumps({"note": n}).encode() + b"\n" for n in range(15)))
    real = eventlog.export_chain
    found: list[eventlog.Export] = []

    def export(engagement: str) -> eventlog.Export:
        found.append(real(engagement))
        return found[-1]

    with kf.running() as daemon:
        assert daemon.to_export == set(names)
        taken = _passes(daemon, monkeypatch, 60, export)
    assert all(result.exported == 0 for result in found)
    # The lines each pass read, by the cursor's advance: every one of them skipped.
    ends = iter(found)
    read = [sum(next(ends).skipped for _ in engagements) for engagements in taken]
    assert max(read) < 2 * 10, read
    assert taken[:30] == [[name] for name in names]
    assert sum(read) == 30 * 15 and not daemon.to_export
    assert all(eventlog.export_chain(name) == (0, 0, False, 0) for name in names)


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# T9 and T10 of the plan. Each failed first: the restart and withdraw_unsealed_of asked closed_path(...).exists(),
# which follows a link, so a marker that is a link to nowhere read as an open engagement.


def marker_to_nowhere(engagement: str) -> Path:
    marker = audit.closed_path(engagement)
    paths.private_dir(marker.parent)
    os.symlink(marker.parent / "nowhere", marker)
    assert marker.is_symlink() and not marker.exists()
    return marker


def rows_as_stored(engagement: str) -> list[tuple[str, str, bytes | None]]:
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        return sorted((r.call_id, r.state, r.payload) for r in reader.rows(engagement))
    finally:
        reader.close()


def test_a_restart_holds_an_engagement_whose_closed_marker_is_a_link_to_nowhere_halted_and_keeps_every_row(capsys):
    """The marker alone purges nothing: the verified chain holds no engagement_closed, so every row stays as the dead
    knightd left it, the leased and started ones as well, and the engagement is held halted with nothing written."""
    dead_queue(SHUT, ("queued", "leased", "started", "done"))
    audit.append(SHUT, "note", {"text": "the chain before its close"})
    marker = marker_to_nowhere(SHUT)
    chain, rows = audit.chain_path(SHUT).read_bytes(), rows_as_stored(SHUT)
    daemon = knightd.start()
    try:
        assert daemon.holds.reason(SHUT) == "halted"
    finally:
        daemon.close()
    assert rows_as_stored(SHUT) == rows and len(rows) == 4
    assert audit.chain_path(SHUT).read_bytes() == chain and marker.is_symlink()
    assert not [line for line in capsys.readouterr().err.splitlines() if SHUT in line and "purged" in line]


def test_withdraw_unsealed_of_moves_no_row_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere(monkeypatch):
    canary = {e: f"plain-{e}-{os.urandom(8).hex()}" for e in OLD}
    docs = older_queue(canary)
    marker = marker_to_nowhere("eng-old-shut")
    commit = commitsvc.CommitService()
    commit.start()
    try:
        asked: list[tuple[Any, ...]] = []
        real = commit.withdraw
        monkeypatch.setattr(commit, "withdraw", lambda *args: asked.append(args) or real(*args))
        assert commit.unsealed()["eng-old-shut"] == [f"{4:032x}"]
        knightd.withdraw_unsealed_of(commit, "eng-old-shut")
    finally:
        commit.stop()
    assert asked == []
    assert rows_as_stored("eng-old-shut") == [(f"{4:032x}", "queued", docs[f"{4:032x}"])]
    assert not audit.chain_path("eng-old-shut").exists() and marker.is_symlink()
