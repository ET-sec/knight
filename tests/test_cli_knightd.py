"""The knightd commands: `knight run --detach`, `knight status`, `knight pause` and `knight continue`.

`knight run --detach` sends a calls file to knightd's intake socket and returns once the submission is admitted or
refused; with no knightd holding the home's lock it starts one first, as `python -P -s -m knight.knightd` in the clean
environment `knightd.clean_env` builds. Before it sends anything it checks that the socket's server is the process
that holds the lock, and it says knightd hung when the lock is held and the socket stays silent. `knight status` reads
queue.db read only, with the lock file and the pause flags, and opens no socket, so it works with knightd down. `knight pause` writes the pause flag itself and then tells knightd
when one answers; `knight continue` needs a person at a terminal.

The exit clause "`--detach` then `knight status` shows the queue" runs against a knightd in this process. No test here
starts a knightd as a process of its own: `subprocess.Popen` fails every test but the one that captures what the
knight command would start, and that one starts the knightd in this process instead. Every knightd here is stopped in
its test, and every socket it or the test opens is closed.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import knightd_fixtures as kf
from knight import cli, control, intake, knightd, paths, queuestore
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT


@pytest.fixture(autouse=True)
def no_knightd_process(monkeypatch):
    """No test here starts a knightd process; the one that captures the start replaces this."""

    def refused(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"the test started a process: {args!r}")

    monkeypatch.setattr(subprocess, "Popen", refused)


@pytest.fixture
def signed(tmp_path):
    return kf.signed_scope(tmp_path)


def calls_file(folder: Path, count: int) -> Path:
    path = folder / "calls.json"
    path.write_text(json.dumps(kf.calls(count)))
    return path


def detach(signed: tuple[Path, Path], path: Path, *more: str) -> int:
    return cli.main(["run", "--detach", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), *more])


def stored() -> list[queuestore.Row]:
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        return reader.rows(ENG)
    finally:
        reader.close()


def wait_for(done, seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, "waited too long"
        time.sleep(0.01)


def lock_held() -> bool:
    return intake.Client(paths.home() / "run").holder() is not None


def test_detach_then_status_shows_the_queue(signed, tmp_path, capsys):
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        capsys.readouterr()
        assert detach(signed, calls_file(tmp_path, 20)) == 0
        out = capsys.readouterr().out
        rows = stored()
        assert len(rows) == 20 and {r.state for r in rows} == {"queued"}
        (sub_id,) = {r.sub_id for r in rows}
        assert sub_id in out and "r1" in out and "20" in out
        assert cli.main(["status"]) == 0
        shown = capsys.readouterr().out
        assert f"knightd: running, pid {os.getpid()}, epoch {daemon.epoch}" in shown
        assert f"{ENG}: paused (operator)" in shown
        assert "20 queued" in shown
        listed = [line.split() for line in shown.splitlines() if line.startswith("  ") and line.split()[-2:-1] == ["queued"]]
        assert sorted(line[0] for line in listed) == sorted(r.call_id[:8] for r in rows)
        assert all(line[2:4] == ["scout", "nmap"] for line in listed)
        assert cli.main(["status", ENG]) == 0
        assert "20 queued" in capsys.readouterr().out


def test_detach_starts_knightd_in_a_clean_environment_when_none_runs(signed, tmp_path, monkeypatch, capsys):
    for name, value in {"DOCKER_HOST": "unix:///tmp/planted.sock", "KNIGHT_ADMIN_MODE": "1",
                        "PYTHONPATH": str(tmp_path / "planted"), "DIRENV_DIR": "-/planted"}.items():
        monkeypatch.setenv(name, value)
    # Paused first, so the knightd started below runs none of the calls.
    control.write_pause(ENG, "operator", "operator", os.getpid())
    started: list[tuple[list[str], dict[str, Any], os.stat_result]] = []
    daemons: list[knightd.Daemon] = []

    class Started:
        def __init__(self, argv: list[str], **kwargs: Any) -> None:
            started.append((list(argv), kwargs, os.fstat(kwargs["stdout"])))
            daemons.append(knightd.start())
            self.pid = os.getpid()
            self.returncode = None

        def poll(self) -> int | None:
            return None

    monkeypatch.setattr(subprocess, "Popen", Started)
    try:
        assert not lock_held()
        assert detach(signed, calls_file(tmp_path, 3)) == 0
    finally:
        for daemon in daemons:
            daemon.close()
    assert len(started) == 1
    argv, kwargs, log = started[0]
    folder = paths.home() / "run"
    # -P: no folder of the caller's, the run folder it starts in least of all, goes on sys.path; -s: no user site.
    assert argv == [sys.executable, "-P", "-s", "-m", "knight.knightd"]
    assert kwargs["env"] == knightd.clean_env(paths.home())
    assert not {"DOCKER_HOST", "KNIGHT_ADMIN_MODE", "DIRENV_DIR"} & set(kwargs["env"])
    assert kwargs["env"].get("PYTHONPATH") != str(tmp_path / "planted")
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["stderr"] == kwargs["stdout"]
    assert kwargs["cwd"] == str(folder)
    found = os.stat(folder / "knightd.log")
    assert (log.st_dev, log.st_ino) == (found.st_dev, found.st_ino)
    assert stat.S_IMODE(found.st_mode) == 0o600 and found.st_uid == os.geteuid()
    assert len(stored()) == 3
    assert "admitted 3 calls" in capsys.readouterr().out


def test_the_cli_refuses_a_socket_whose_server_is_not_the_lock_holder(signed, tmp_path, capsys):
    with kf.running() as daemon:
        # The lock stays the daemon's; the file now names another process as its holder.
        other = os.getppid()
        (paths.home() / "run" / "knightd.pid").write_text(json.dumps({"pid": other, "started": None}))
        assert detach(signed, calls_file(tmp_path, 3)) == 2
        err = capsys.readouterr().err
        assert f"pid {os.getpid()}" in err and f"pid {other}" in err and "nothing was sent" in err
        assert sum(daemon.commit.counts(ENG).values()) == 0
        # A pause still writes its flag, which holds the engagement, and says knightd was not told.
        assert cli.main(["pause", ENG]) == 1
        assert control.paused(ENG) and "not told" in capsys.readouterr().err


def test_the_cli_says_knightd_hung_when_the_lock_is_held_and_the_socket_is_silent(signed, tmp_path, capsys):
    folder = knightd.run_dir()
    held = knightd.lock(folder)
    places = [folder / intake.INTAKE_SOCKET, folder / intake.CONTROL_SOCKET]
    # Listening and never accepting: a knightd that holds its lock and answers nothing.
    bound = list(zip(intake.bind_sockets(places), places, strict=True))
    try:
        began = time.monotonic()
        assert detach(signed, calls_file(tmp_path, 3)) == 2
        took = time.monotonic() - began
        assert f"knightd hung (pid {os.getpid()}); knight halt still works" in capsys.readouterr().err
        assert intake.HUNG_SECONDS == 2 and 2 <= took < 10
        # knight status reads the lock and asks no socket, so it names the holder at once.
        began = time.monotonic()
        assert cli.main(["status"]) == 0
        shown = capsys.readouterr().out
        assert f"knightd: running, pid {os.getpid()}" in shown and "hung" not in shown
        assert time.monotonic() - began < intake.HUNG_SECONDS
    finally:
        intake.close_sockets(bound)
        held.release()


def test_status_reads_the_queue_with_knightd_down(signed, tmp_path, monkeypatch, capsys):
    with kf.running():
        assert cli.main(["pause", ENG]) == 0
        assert detach(signed, calls_file(tmp_path, 5)) == 0
    capsys.readouterr()
    assert not lock_held()
    db = queuestore.queue_path()
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    opened: list[dict[str, Any]] = []
    real = queuestore.SqliteQueue

    def watched(path: Path, *args: Any, **kwargs: Any) -> queuestore.SqliteQueue:
        opened.append({"path": path, "args": args, "kwargs": kwargs})
        return real(path, *args, **kwargs)

    monkeypatch.setattr(queuestore, "SqliteQueue", watched)
    assert cli.main(["status"]) == 0
    shown = capsys.readouterr().out
    assert opened and all(not o["args"] and not o["kwargs"].get("writer") for o in opened)
    assert "knightd: down" in shown
    assert f"{ENG}: paused (operator)" in shown and "5 queued" in shown
    assert sum(" queued " in line for line in shown.splitlines()) >= 5
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert not lock_held()


def test_status_opens_no_socket(signed, tmp_path, monkeypatch, capsys):
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        assert detach(signed, calls_file(tmp_path, 4)) == 0
        capsys.readouterr()
        tried: list[Any] = []

        def refused(self: Any, *args: Any, **kwargs: Any) -> Any:
            tried.append(args)
            raise AssertionError(f"knight status connected to a socket: {args!r}")

        monkeypatch.setattr(socket.socket, "connect", refused)
        monkeypatch.setattr(socket.socket, "connect_ex", refused)
        assert cli.main(["status"]) == 0
        shown = capsys.readouterr().out
        monkeypatch.undo()
        assert not tried
        assert f"knightd: running, pid {os.getpid()}, epoch {daemon.epoch}" in shown
        assert f"{ENG}: paused (operator)" in shown and "4 queued" in shown


@pytest.mark.parametrize("flag", [["--call", "call.json"], ["--dry-run"], ["--approval", "approval.json"],
                                  ["--allow-rootful"], ["--ledger", "approvals.db"]])
def test_detach_refuses_call_dry_run_approval_and_allow_rootful(signed, tmp_path, capsys, flag):
    assert detach(signed, calls_file(tmp_path, 3), *flag) == 2
    err = capsys.readouterr().err
    assert flag[0] in err and "--detach" in err
    assert not lock_held()
    assert not queuestore.queue_path().exists()


def test_detach_needs_calls(signed, capsys):
    assert cli.main(["run", "--detach", "--scope", str(signed[0]), "--pub", str(signed[1])]) == 2
    assert "--calls" in capsys.readouterr().err
    assert not lock_held()


def test_pause_with_knightd_down_writes_the_flag_and_status_shows_it(capsys):
    assert cli.main(["pause", ENG]) == 0
    out = capsys.readouterr().out
    assert "knightd is not running" in out
    flag = control.read_pause(ENG)
    assert flag is not None and flag["reason"] == "operator" and flag["client"] == "operator"
    assert flag["pid"] == os.getpid()
    assert stat.S_IMODE(os.stat(control.pause_path(ENG)).st_mode) == 0o600
    assert not lock_held()
    assert cli.main(["status"]) == 0
    shown = capsys.readouterr().out
    assert "knightd: down" in shown and f"{ENG}: paused (operator)" in shown
    # A second pause keeps the flag already there.
    assert cli.main(["pause", ENG]) == 0
    assert control.read_pause(ENG) == flag


def test_continue_refuses_without_a_terminal(monkeypatch, capsys):
    control.write_pause(ENG, "operator", "operator", os.getpid())
    before = control.pause_path(ENG).read_bytes()

    def asked(question: str) -> bool:
        raise AssertionError("continue asked for a confirmation without a terminal")

    monkeypatch.setattr(cli, "_at_a_terminal", lambda: False)
    monkeypatch.setattr(cli, "_confirm", asked)
    assert cli.main(["continue", ENG]) == 2
    assert "terminal" in capsys.readouterr().err
    assert control.pause_path(ENG).read_bytes() == before
    assert not lock_held()


def test_continue_at_a_terminal_lets_the_engagement_go_through_knightd(monkeypatch, capsys):
    questions: list[str] = []
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(cli, "_confirm", lambda question: questions.append(question) or True)
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        assert cli.main(["continue", ENG]) == 0
        assert questions and ENG in questions[0]
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
    assert f"continued {ENG}" in capsys.readouterr().out


def test_continue_that_is_not_confirmed_changes_nothing(monkeypatch, capsys):
    control.write_pause(ENG, "operator", "operator", os.getpid())
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(cli, "_confirm", lambda question: False)
    assert cli.main(["continue", ENG]) == 1
    assert control.paused(ENG) and not lock_held()


def test_detach_interactive_and_background_set_the_request_keys_and_refuse_each_other_and_a_foreground_run(
        signed, tmp_path, capsys, monkeypatch):
    # --interactive asks for class P2 (the operator token sends it), --background for P4.
    sent: list[dict[str, Any]] = []
    ask = intake.Client.ask

    def recorded(self: intake.Client, name: str, request: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
        if request.get("verb") == "submit":
            sent.append(dict(request))
        return ask(self, name, request, *args, **kwargs)

    monkeypatch.setattr(intake.Client, "ask", recorded)
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        assert detach(signed, calls_file(tmp_path, 2)) == 0
        assert detach(signed, calls_file(tmp_path, 2), "--interactive") == 0
        assert detach(signed, calls_file(tmp_path, 2), "--background") == 0
        capsys.readouterr()
        # Both at once is refused before anything is sent.
        assert detach(signed, calls_file(tmp_path, 2), "--interactive", "--background") == 2
        err = capsys.readouterr().err
        assert "--interactive" in err and "--background" in err
    assert [{k: r.get(k) for k in ("interactive", "background")} for r in sent] == [
        {"interactive": None, "background": None}, {"interactive": True, "background": None},
        {"interactive": None, "background": True}]
    assert [r.priority_class for r in stored()] == ["P3", "P3", "P2", "P2", "P4", "P4"]
    # Without --detach each is refused: knight run in the foreground has no queue to set a class in.
    for flag in ("--interactive", "--background"):
        assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls",
                         str(calls_file(tmp_path, 1)), flag]) == 2
        err = capsys.readouterr().err
        assert flag in err and "--detach" in err
