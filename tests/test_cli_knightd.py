"""The knightd commands: `knight run --detach`, `knight status`, `knight pause` and `knight continue`.

`knight run --detach` sends a calls file to knightd's intake socket and returns once the submission is admitted or
refused; with no knightd holding the home's lock it starts one first, as `python -P -s -m knight.knightd` in the clean
environment `knightd.clean_env` builds. Before it sends anything it checks that the socket's server is the process
that holds the lock, and it says knightd hung when the lock is held and the socket stays silent. `knight status` reads
queue.db read only, with the lock file and the pause flags, and opens no socket, so it works with knightd down. `knight pause` writes the pause flag itself and then tells knightd
when one answers; `knight continue` needs a person at a terminal, and after a crash it signs its statement there with
the operator's key, and a passkey when the scope lists approvers.

The exit clause "`--detach` then `knight status` shows the queue" runs against a knightd in this process. No test here
starts a knightd as a process of its own: `subprocess.Popen` fails every test but the one that captures what the
knight command would start, and that one starts the knightd in this process instead. Every knightd here is stopped in
its test, and every socket it or the test opens is closed.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import fakebackend
import knightd_fixtures as kf
from knight import (audit, authenticator, cli, control, deadman, intake, keystore, knightd, observe, passkey, paths,
                    queuestore, records, run, scope)
from knightd_fixtures import short_home  # noqa: F401 - a fixture
from realknight import real_knight_untouched  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("real_knight_untouched", "threads_end_with_their_test", "short_home")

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


def wait_for(done, seconds: float = 60) -> None:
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


class NoLockLine:
    """Stands in for intake.PROC_LOCKS: every read leaves out knightd's line, as a read whose pages shifted can."""

    def read_text(self, encoding: str = "ascii", errors: str = "strict") -> str:
        return ""


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="/proc/locks and the lock file's word are Linux's")
def test_status_says_when_the_holder_came_from_the_lock_file(monkeypatch, capsys):
    monkeypatch.setattr(intake, "PROC_LOCKS", NoLockLine())
    held = knightd.lock(knightd.run_dir())
    try:
        assert cli.main(["status"]) == 0
        shown = capsys.readouterr().out
        view = status_json(capsys)
    finally:
        held.release()
    why = ("from its lock file: /proc/locks did not list its lock in 3 reads, and the file names this live process "
           "with its start time")
    assert shown.splitlines()[0] == f"knightd: running, pid {os.getpid()} ({why})"
    assert view["knightd"] == {"state": "running", "pid": os.getpid(), "epoch": None, "reason": why}
    assert cli.main(["status"]) == 0
    assert capsys.readouterr().out.splitlines()[0] == "knightd: down"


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


def test_the_tripwire_wraps_the_modules_other_fixtures(request):
    # Listed first in pytestmark, the tripwire is set up before the thread check and the short home and torn down
    # after them, so knightd's close at their teardown runs under it.
    names = request.fixturenames
    assert "real_knight_untouched" in names
    assert names.index("real_knight_untouched") < min(names.index("threads_end_with_their_test"), names.index("short_home"))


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

        # Scoped to the status call: the private home and the anchor seams stand while the daemon closes.
        with monkeypatch.context() as m:
            m.setattr(socket.socket, "connect", refused)
            m.setattr(socket.socket, "connect_ex", refused)
            assert cli.main(["status"]) == 0
            shown = capsys.readouterr().out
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


def keyless_scope(folder: Path) -> tuple[Path, Path]:
    """The lab scope signed with a throwaway key made in `folder`, for an engagement that has no evidence key yet."""
    path = folder / "lab.yaml"
    path.write_text(kf.EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def submits(monkeypatch) -> list[dict[str, Any]]:
    """Every submit request the knight command sends to knightd from now on, in order."""
    sent: list[dict[str, Any]] = []
    ask = intake.Client.ask

    def recorded(self: intake.Client, name: str, request: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
        if request.get("verb") == "submit":
            sent.append(dict(request))
        return ask(self, name, request, *args, **kwargs)

    monkeypatch.setattr(intake.Client, "ask", recorded)
    return sent


def chain_kinds() -> list[tuple[str, Any]]:
    """Each entry of the engagement's chain as its kind and, for a `sched` entry, its op."""
    return [(e["kind"], e["data"].get("op") if e["kind"] == "sched" else None) for e in audit.entries(ENG)]


def test_detach_makes_the_engagements_evidence_key_before_it_sends(tmp_path, monkeypatch, capsys):
    """knightd never makes a key, so --detach makes it first under file custody, as a first foreground
    run would, and the engagement's chain names the key before the submission's admit entry."""
    unkeyed = keyless_scope(tmp_path)
    sent = submits(monkeypatch)
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        capsys.readouterr()
        assert detach(unkeyed, calls_file(tmp_path, 3)) == 0
        assert "admitted 3 calls" in capsys.readouterr().out
        assert len(stored()) == 3
    assert len(sent) == 1
    kinds = chain_kinds()
    assert kinds.count((keystore.KEY, None)) == 1 and kinds.count(("sched", "admit")) == 1
    assert kinds.index((keystore.KEY, None)) < kinds.index(("sched", "admit"))


def test_detach_under_passphrase_custody_with_no_key_refuses_before_sending(tmp_path, monkeypatch, capsys):
    """Under passphrase custody a run never asks for the passphrase, so --detach makes no key, prints keystore's
    refusal naming knight evidence migrate in one line, and sends knightd nothing."""
    unkeyed = keyless_scope(tmp_path)
    (paths.private_dir(paths.home()) / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n', encoding="utf-8")
    sent = submits(monkeypatch)
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        capsys.readouterr()
        assert detach(unkeyed, calls_file(tmp_path, 3)) == 2
        err = capsys.readouterr().err
        assert sent == [] and stored() == [] and sum(daemon.commit.counts(ENG).values()) == 0
    (line,) = [line for line in err.splitlines() if line.strip()]
    assert line.startswith("refuse: ") and "passphrase custody" in line and records.migrate_command(ENG) in line
    kinds = chain_kinds()
    assert (keystore.KEY, None) not in kinds and ("sched", "admit") not in kinds and ("sched", "refuse") not in kinds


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


# --- knight continue signs its statement after a crash ---------------------------
# Each failed before its change: the continue command took no --scope, --pub, --key or --no-passkey, and on
# passkey_required it printed knightd's refusal alone.


def crash_restart(monkeypatch, signed: tuple[Path, Path]) -> list[str]:
    """The queue a knightd that died holding a call leaves (`kf.died_holding`), with the fake container backend for
    the reconcile the next knightd runs and a run.execute that answers done. Return the call ids."""
    fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("done", dict(c)))
    return kf.died_holding(signed)


def at_the_terminal(monkeypatch) -> list[str]:
    """A person at the terminal who confirms; return each question asked."""
    questions: list[str] = []
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(cli, "_confirm", lambda question: questions.append(question) or True)
    return questions


def sched_ops(op: str) -> list[dict[str, Any]]:
    return [e for e in audit.entries(ENG) if e["kind"] == "sched" and e["data"].get("op") == op]


def no_authenticator(monkeypatch) -> None:
    def asked(method: str) -> Any:
        raise AssertionError("knight continue asked the authenticator")

    monkeypatch.setattr(authenticator, "signer", asked)


def signing_flags(signed: tuple[Path, Path]) -> list[str]:
    return ["--scope", str(signed[0]), "--pub", str(signed[1]), "--key", str(signed[1].with_name("op.key"))]


def test_continue_after_a_crash_without_a_key_says_how_to_sign_and_changes_nothing(signed, monkeypatch, capsys):
    crash_restart(monkeypatch, signed)
    questions = at_the_terminal(monkeypatch)
    no_authenticator(monkeypatch)
    with kf.running() as daemon:
        (crash,) = sched_ops("crash")
        chain = audit.read_text(ENG)
        capsys.readouterr()
        assert cli.main(["continue", ENG]) == 2
        err = capsys.readouterr().err
        assert len(questions) == 1 and ENG in questions[0]
        assert "passkey_required" in err
        assert f"crash entry {crash['seq']}" in err and crash["hash"] in err and f"epoch {daemon.epoch}" in err
        assert f"knight continue {ENG} --scope SCOPE --pub PUB --key KEY" in err
        # Nothing changed: the engagement stays paused and held, and its chain took no entry.
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert audit.read_text(ENG) == chain and sched_ops("continue") == []
        # Given only part of what signs, it still says how, naming what it was given, and changes nothing.
        assert cli.main(["continue", ENG, "--scope", str(signed[0])]) == 2
        err = capsys.readouterr().err
        assert f"knight continue {ENG} --scope {signed[0]} --pub PUB --key KEY" in err
        assert control.paused(ENG) and audit.read_text(ENG) == chain


def test_continue_after_a_crash_signs_the_crash_entry_and_epoch_knightd_named(tmp_path, monkeypatch, capsys):
    """The authenticator stands in as tests/test_passkey_signing.py has it for knight resume."""
    from softauth import SoftAuthenticator

    auth = SoftAuthenticator()
    folder = tmp_path / "scope"
    folder.mkdir()
    signed = kf.passkey_scope(folder, auth)
    ids = crash_restart(monkeypatch, signed)
    questions = at_the_terminal(monkeypatch)
    shown: list[tuple[bytes, str]] = []

    def signer(method: str) -> Any:
        def sign(document: bytes, approvers: list[dict[str, Any]], summary: str) -> Any:
            shown.append((document, summary))
            return auth.signer()(document, approvers, summary)

        return sign

    monkeypatch.setattr(authenticator, "signer", signer)
    recorded: list[tuple[str, bool]] = []
    record_policy = passkey.record_policy

    def recorder(engagement: str, current: Any, force: bool = False) -> None:
        # scope.verify records the settings as well, for every foreground command; only the continue's own call counts.
        if sys._getframe(1).f_code.co_name == "_signed_continue":
            recorded.append((engagement, force))
        record_policy(engagement, current, force=force)

    monkeypatch.setattr(passkey, "record_policy", recorder)
    with kf.running() as daemon:
        (crash,) = sched_ops("crash")
        capsys.readouterr()
        assert cli.main(["continue", ENG, *signing_flags(signed)]) == 0
        out = capsys.readouterr().out
        assert len(questions) == 1
        # The CLI recorded the passkey settings in force in the foreground, once, as knight resume does.
        assert recorded == [(ENG, True)]
        # The statement the passkey signed names the crash entry and the epoch knightd named, and the operator.
        ((document, summary),) = shown
        statement = json.loads(document)
        assert statement["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]}
        assert statement["epoch"] == daemon.epoch == 2
        assert (statement["engagement"], statement["continue"]) == (ENG, control.AFTER_CRASH)
        assert statement["operator"] == scope.verify(signed[0], signed[1], read_only=True)["operator"]
        assert ENG in summary and str(crash["seq"]) in summary
        assert f"continued {ENG}" in out and "signed with passkey laptop" in out
        (entry,) = sched_ops("continue")
        assert {k: entry["data"][k] for k in ("presence", "signer", "signer_name", "crash_seq")} == {
            "presence": "signed", "signer": "webauthn", "signer_name": "laptop", "crash_seq": crash["seq"]}
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
        # The CLI wrote the passkey's counter in the foreground, as knight resume does; knightd writes none.
        counters = json.loads((passkey.home() / "passkey-counters.json").read_text(encoding="utf-8"))
        assert counters[scope.load(signed[0])["approvers"][0]["credential_id"]] == auth.counter
        wait_for(lambda: all(r.state == "done" for r in daemon.commit.rows(ENG)), seconds=60)
        assert sorted(r.call_id for r in daemon.commit.rows(ENG)) == sorted(ids)


def test_continue_after_an_answered_crash_sends_the_pub_and_without_it_is_asked_to_sign(signed, monkeypatch, capsys):
    # Failing before it: the continue at the terminal carried no pub, and knightd took the crash as
    # answered by any signed continue entry naming it, checking nothing, so the terminal alone let it go. Failing
    # before it, the terminal request carried the pub without the scope, and knightd took the pub alone.
    crash_restart(monkeypatch, signed)
    at_the_terminal(monkeypatch)
    no_authenticator(monkeypatch)
    sent: list[dict[str, Any]] = []
    ask = intake.Client.ask

    def recorded(self: intake.Client, name: str, request: dict[str, Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
        if request.get("verb") == "continue":
            sent.append(dict(request))
        return ask(self, name, request, *args, **kwargs)

    monkeypatch.setattr(intake.Client, "ask", recorded)
    pub, held = os.path.abspath(signed[1]), os.path.abspath(signed[0])

    def pair_named() -> list[tuple[str, str | None, str | None]]:
        return [(r["presence"], r.get("scope"), r.get("pub")) for r in sent]

    with kf.running() as daemon:
        assert cli.main(["continue", ENG, *signing_flags(signed)]) == 0
        assert pair_named() == [("terminal", held, pub), ("signed", held, pub)]
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        # Without --scope and --pub knightd cannot check the answer, so the crash asks again, and the words say how.
        capsys.readouterr()
        sent.clear()
        assert cli.main(["continue", ENG]) == 2
        err = capsys.readouterr().err
        assert "passkey_required" in err
        assert "names the operator's signed scope and public key with --scope and --pub" in err
        assert f"knight continue {ENG} --scope SCOPE --pub PUB --key KEY" in err
        assert pair_named() == [("terminal", None, None)]
        assert control.paused(ENG) and daemon.holds.held(ENG)
        # With --pub alone the pair is held to no signed scope, so nothing answers the crash.
        sent.clear()
        assert cli.main(["continue", ENG, "--pub", str(signed[1])]) == 2
        assert "passkey_required" in capsys.readouterr().err
        assert control.paused(ENG) and daemon.holds.held(ENG)
        # With --scope and --pub the answered crash is checked and the terminal continues.
        sent.clear()
        assert cli.main(["continue", ENG, "--scope", str(signed[0]), "--pub", str(signed[1])]) == 0
        assert pair_named() == [("terminal", held, pub)]
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
        assert [e["data"]["presence"] for e in sched_ops("continue")] == ["signed", "terminal"]


def test_continue_no_passkey_is_refused_when_the_scope_takes_no_key_file_alone(tmp_path, monkeypatch, capsys):
    from softauth import SoftAuthenticator

    auth = SoftAuthenticator()
    folder = tmp_path / "scope"
    folder.mkdir()
    signed = kf.passkey_scope(folder, auth)
    crash_restart(monkeypatch, signed)
    at_the_terminal(monkeypatch)
    no_authenticator(monkeypatch)
    with kf.running() as daemon:
        chain = audit.read_text(ENG)
        capsys.readouterr()
        assert cli.main(["continue", ENG, *signing_flags(signed), "--no-passkey"]) == 2
        err = capsys.readouterr().err
        assert "does not accept the key file alone" in err and "--no-passkey" in err
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert audit.read_text(ENG) == chain and sched_ops("continue") == []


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


# knight status names the command each running call has in flight (observe.py) and for how long,
# and says when that record is not the running knightd's. The records are written here as a knightd in this process
# writes them, so each case can be set exactly; tests/test_status_stuck.py has the pump write one for real.
INSPECT = "docker image inspect"
STALE = "in flight record is not the running knightd's (stale)"


def place(call_id: str, *, raw: bytes | None = None, **over: Any) -> None:
    """Write the in-flight record of `call_id` as the knightd in this process would, with `over` in place of its
    fields, or `raw` as the whole file."""
    record = {"v": 2, "call_id": call_id, "engagement": ENG, "stage": None, "label": INSPECT, "since": 1000.0,
              "pid": os.getpid(), "started": knightd.process_started(os.getpid()), **over}
    path = observe.folder() / f"{call_id}.json"
    path.write_bytes(json.dumps(record).encode("utf-8") if raw is None else raw)
    os.chmod(path, 0o600)


def listed(shown: str) -> list[str]:
    """The call ids, cut to 8 characters, of the rows status listed, in its order."""
    return [line.split()[0] for line in shown.splitlines()
            if line.startswith("  ") and line.split()[-2:-1] == ["queued"]]


def flights(shown: str) -> list[str]:
    return [line for line in shown.splitlines() if " in flight" in line]


def status(capsys, *more: str) -> str:
    assert cli.main(["status", *more]) == 0
    return capsys.readouterr().out


def queued(signed: tuple[Path, Path], tmp_path: Path, daemon: knightd.Daemon, count: int, capsys) -> list[str]:
    """Hold the engagement, detach `count` calls to it, and give their full call ids in the order status lists them."""
    assert cli.main(["pause", ENG]) == 0
    wait_for(lambda: daemon.holds.held(ENG))
    assert detach(signed, calls_file(tmp_path, count)) == 0
    capsys.readouterr()
    full = {r.call_id[:8]: r.call_id for r in stored()}
    ids = [full[short] for short in listed(status(capsys))]
    assert len(ids) == count
    return ids


def test_status_names_the_command_a_running_call_has_in_flight_and_for_how_long(signed, tmp_path, monkeypatch,
                                                                                 capsys):
    """A record of the running knightd (the lock holder's pid and that process's start time) under a listed row adds
    one line under the engagement's table: the row's call id cut to 8 characters, the command and how long it has
    run, by observe.clock. Every other line is as before and status opens no socket. STATUS_ROWS bounds the rows
    listed; a call past them still gets its in-flight line."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    tried: list[Any] = []

    def refused(self: Any, *args: Any, **kwargs: Any) -> Any:
        tried.append(args)
        raise AssertionError(f"knight status connected to a socket: {args!r}")

    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 3, capsys)
        before = status(capsys)
        place(ids[0])
        place(ids[2], since=1129.0)
        with monkeypatch.context() as m:
            m.setattr(socket.socket, "connect", refused)
            m.setattr(socket.socket, "connect_ex", refused)
            shown = status(capsys)
            named = status(capsys, ENG)
            m.setattr(cli, "STATUS_ROWS", 2)
            bounded = status(capsys)
    assert not tried
    lines = [f"    {ids[0][:8]} in flight: {INSPECT}, 2m10s", f"    {ids[2][:8]} in flight: {INSPECT}, 1s"]
    assert flights(before) == []
    assert shown.splitlines() == before.splitlines() + lines
    assert named == shown
    assert bounded.splitlines()[-3:] == ["  and 1 more waiting calls", *lines]
    assert ids[2][:8] not in listed(bounded)


def test_a_stuck_call_past_the_listed_rows_still_gets_its_in_flight_line(signed, tmp_path, monkeypatch, capsys):
    """Submission A queues 200 calls ahead of submission B's one, so B's call is past the STATUS_ROWS rows status
    lists. Its record of the running knightd still gets its line, after the rows, in the rows' order."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        assert detach(signed, calls_file(tmp_path, 200)) == 0
        later = tmp_path / "later.json"
        later.write_text(json.dumps([{**kf.calls(1)[0], "run_id": "r2"}]))
        assert detach(signed, later) == 0
        capsys.readouterr()
        rows = stored()
        assert len(rows) == 201 and rows[-1].run_id == "r2"
        stuck = rows[-1].call_id
        place(stuck, since=1129.0)
        shown = status(capsys)
    assert stuck[:8] not in listed(shown)
    assert f"  and {201 - cli.STATUS_ROWS} more waiting calls" in shown.splitlines()
    assert flights(shown) == [f"    {stuck[:8]} in flight: {INSPECT}, 1s"]


def test_status_with_a_lock_file_it_cannot_read_says_not_known_for_every_record_and_exits_0(signed, tmp_path,
                                                                                           monkeypatch, capsys):
    """When the lock file cannot be read (intake.ClientError), status says knightd
    is not checked, says it cannot tell the switch's state from knightd and gives alerts.toml's, and still exits 0.
    Each in-flight record then reads as not known, with its command and age, never
    as stale, since the knightd that wrote it may be the one running."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 2, capsys)
    for call_id in ids:
        place(call_id)

    def unreadable(self: intake.Client) -> int | None:
        raise intake.ClientError(f"{self.folder / 'knightd.pid'} is not a file this user owns")

    monkeypatch.setattr(intake.Client, "holder", unreadable)
    shown = status(capsys)
    assert shown.splitlines()[0].startswith("knightd: not checked: ")
    assert shown.splitlines()[1] == ("dead man's switch: not known: knightd's lock file cannot be read; from "
                                     "alerts.toml now: off: no receiver set (knightd reads alerts.toml only when it "
                                     "starts)")
    assert flights(shown) == [f"    {call_id[:8]} in flight: {INSPECT}, 2m10s (not known whether the running "
                              "knightd's: its lock file cannot be read)" for call_id in ids]
    assert "stale" not in shown


def test_status_marks_a_record_stale_when_knightd_is_down_or_is_another_process(signed, tmp_path, monkeypatch, capsys):
    """A record counts as the running knightd's only when its pid is the lock holder's and its start time is that
    process's. A record with another live process's pid, one with that pid and this process's start time, one
    with this pid and another start time (the pid reused), one with no start time, and every record once the
    knightd that wrote them has stopped each read as stale, with no command and no age."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    me, parent = os.getpid(), os.getppid()
    started = knightd.process_started(me)
    assert started is not None and knightd.process_started(parent) is not None
    cases = [{"pid": parent, "started": knightd.process_started(parent)}, {"pid": parent},
             {"started": started + 1}, {"started": None}]
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 4, capsys)
        for call_id, over in zip(ids, cases, strict=True):
            place(call_id, **over)
        shown = status(capsys)
    stale = [f"    {call_id[:8]} {STALE}" for call_id in ids]
    assert flights(shown) == stale
    for call_id in ids:
        # Each record exactly as the knightd that has now stopped wrote it.
        place(call_id)
    assert not lock_held()
    down = status(capsys)
    assert "knightd: down" in down
    assert flights(down) == stale
    assert INSPECT not in shown + down and "2m10s" not in shown + down


def test_status_prints_no_in_flight_line_when_no_record_exists_and_its_other_lines_are_unchanged(signed, tmp_path,
                                                                                                capsys):
    """With no in-flight folder, an empty one, or records only for calls it does not list (a call id in no row, and
    a listed call's id under another engagement), status prints the same lines, and makes no folder."""
    with kf.running() as daemon:
        queued_ids = queued(signed, tmp_path, daemon, 2, capsys)
        folder = paths.home() / "run" / "inflight"
        assert not folder.exists()
        before = status(capsys)
        assert not folder.exists()
        observe.folder()
        empty = status(capsys)
        place("f" * 32)
        place(queued_ids[0], engagement="other-001")
        others = status(capsys)
    assert flights(before) == []
    assert empty == before and others == before


def test_status_skips_a_record_with_a_label_outside_the_vocabulary_or_over_4_kib(signed, tmp_path, capsys):
    """Status takes only what observe.read passed: a record whose label is outside observe.LABELS, one padded past
    4 KiB, and one whose label carries a terminal escape print nothing, and no text of theirs reaches the terminal.
    A good record beside them still gets its line."""
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 4, capsys)
        place(ids[0], label="curl -s http://canary.lab.test")
        good = json.dumps({"v": 2, "call_id": ids[1], "engagement": ENG, "stage": None, "label": INSPECT,
                           "since": 1000.0, "pid": os.getpid(),
                           "started": knightd.process_started(os.getpid())}).encode("ascii")
        place(ids[1], raw=good + b" " * (observe.MAX_BYTES + 1 - len(good)))
        place(ids[2], label=INSPECT + "\x1b[2J")
        place(ids[3], since=observe.clock() - 5)
        shown = status(capsys)
        assert observe.read().skipped == 3
    [line] = flights(shown)
    assert line.startswith(f"    {ids[3][:8]} in flight: {INSPECT}, ")
    assert "curl" not in shown and "canary" not in shown and "\x1b" not in shown


def test_status_with_an_in_flight_file_nested_past_the_recursion_limit_skips_it_and_exits_0(signed, tmp_path,
                                                                                            monkeypatch, capsys):
    """Python 3.11's JSON scanner raises RecursionError on an in-flight file of 2000
    open and 2000 close brackets. Status passes the file over as observe.read does any file it cannot read, prints
    no in-flight line for it, and exits 0. json.loads is made to fail on that text alone, as 3.11's does."""
    nested = b"[" * 2000 + b"]" * 2000
    real = json.loads

    def loads(text: Any, *args: Any, **kwargs: Any) -> Any:
        if text == nested.decode("ascii"):
            raise RecursionError("maximum recursion depth exceeded while decoding a JSON array from a unicode string")
        return real(text, *args, **kwargs)

    with kf.running() as daemon:
        [call_id] = queued(signed, tmp_path, daemon, 1, capsys)
    place(call_id, raw=nested)
    monkeypatch.setattr(observe.json, "loads", loads)
    shown = status(capsys)
    assert listed(shown) == [call_id[:8]]
    assert flights(shown) == []


def test_an_age_reads_as_seconds_or_minutes_and_seconds(signed, tmp_path, monkeypatch, capsys):
    """Whole seconds under a minute, minutes and seconds from a minute up, never hours, rounded down; a clock behind
    the record reads 0s."""
    now = [0.0]
    monkeypatch.setattr(observe, "clock", lambda: now[0])
    ages = {0: "0s", 12.9: "12s", 59.99: "59s", 60: "1m0s", 130: "2m10s", 3725: "62m5s", -5: "0s"}
    seen: dict[float, list[str]] = {}
    with kf.running() as daemon:
        [call_id] = queued(signed, tmp_path, daemon, 1, capsys)
        place(call_id)
        for seconds in ages:
            now[0] = 1000.0 + seconds
            seen[seconds] = flights(status(capsys))
    assert seen == {seconds: [f"    {call_id[:8]} in flight: {INSPECT}, {age}"] for seconds, age in ages.items()}


def test_status_prints_the_switch_state_and_never_the_address(capsys, monkeypatch):
    """Status names the dead man's switch's state and never prints the receiver address. It
    sends nothing. With knightd down the state is alerts.toml's now, and the line says knightd reads the file only
    when it starts; with knightd up it is knightd's own (tests/test_deadman.py has the cases)."""

    built: list[Any] = []

    def sender(*args: Any, **kwargs: Any) -> Any:
        def send(url: str, body: bytes) -> None:
            raise AssertionError("a ping was sent")

        built.append(args)
        return send

    # knightd builds the one sender at start; status builds none.
    monkeypatch.setattr(deadman, "https_sender", sender)
    url = "https://receiver.example.com/ping/canary-token-7f3a"
    down = "dead man's switch: knightd is down; from alerts.toml now: {} (knightd reads alerts.toml only when it starts)"
    assert cli.main(["status"]) == 0
    assert down.format("off: no receiver set") in capsys.readouterr().out.splitlines()
    path = paths.private_dir(paths.home()) / "alerts.toml"
    path.write_text(f'[deadman]\nurl = "{url}"\n', encoding="utf-8")
    path.chmod(0o600)
    assert cli.main(["status"]) == 0
    shown = capsys.readouterr().out
    assert shown.splitlines()[:2] == ["knightd: down", down.format("on")]
    assert built == []
    with kf.running():
        assert cli.main(["status"]) == 0
        up = capsys.readouterr().out
    assert "dead man's switch: on" in up.splitlines() and len(built) == 1
    path.chmod(0o640)
    assert cli.main(["status"]) == 0
    off = capsys.readouterr().out
    [line] = [x for x in off.splitlines() if x.startswith("dead man's switch: ")]
    assert line.startswith("dead man's switch: knightd is down; from alerts.toml now: off: ") and "group or other" in line
    path.chmod(0o600)
    plain_url = url.replace("https://", "http://")
    path.write_text(f'[deadman]\nurl = "{plain_url}"\n', encoding="utf-8")
    assert cli.main(["status"]) == 0
    plain = capsys.readouterr().out
    assert len(built) == 1
    for text in (shown, up, off, plain):
        assert "receiver.example.com" not in text and "canary-token" not in text


# --- knight status says when knightd's pump has stopped -------------------------------------------
PUMP_STALE = "pump: a stopped pump record is not the running knightd's (stale)"


def pump_lines(shown: str) -> list[str]:
    return [line for line in shown.splitlines() if line.startswith("pump: ")]


def place_pump(**over: Any) -> None:
    """Write run/pump.json as the knightd in this process would, with `over` in place of its fields."""
    record = {"v": 1, "reason": "runtime_error", "pid": os.getpid(),
              "started": knightd.process_started(os.getpid()), **over}
    paths.replace_volatile(paths.private_dir(paths.home() / "run") / "pump.json",
                           json.dumps(record).encode("ascii"))


def test_status_names_the_stopped_pump_of_the_running_knightd_and_its_close_removes_the_record(monkeypatch, capsys):
    """Failed before its change: a knightd whose pump thread died on an exception read as running in knight status,
    with nothing to say that it takes up no more calls. Now the pump's record (observe.pump_stopped) gives one line
    after the knightd line, with its reason and that knightd must be restarted; a clean close removes the record under
    the lock, so status then says knightd is down and prints no pump line."""
    died: list[BaseException | None] = []
    monkeypatch.setattr(threading, "excepthook", lambda hooked: died.append(hooked.exc_value))
    path = paths.home() / "run" / "pump.json"
    with kf.running() as daemon:
        before = status(capsys)
        assert pump_lines(before) == []

        def broken() -> list[str]:
            raise RuntimeError("can't start new thread near canary.lab.test")

        # The pump's loop stops through the read of the queue it makes on each poll.
        monkeypatch.setattr(daemon.pump.commit, "queued_submissions", broken)
        wait_for(lambda: not daemon.pump.alive)
        shown = status(capsys)
        present: list[bool] = []
        real_release = daemon.held.release

        def release() -> None:
            present.append(path.exists())
            real_release()

        monkeypatch.setattr(daemon.held, "release", release)
    assert len(died) == 1
    lines = shown.splitlines()
    assert lines[0].startswith(f"knightd: running, pid {os.getpid()}")
    assert lines[1] == (f"pump: stopped (runtime_error); knightd (pid {os.getpid()}) takes up no more submissions until "
                        "it is restarted")
    assert lines[:1] + lines[2:] == before.splitlines()
    assert "canary" not in shown
    assert present == [False] and not path.exists()
    after = status(capsys)
    assert "knightd: down" in after and pump_lines(after) == []


def test_status_names_a_stopped_pump_record_of_another_process_stale_and_a_start_removes_it(monkeypatch, capsys):
    """A record counts as the running knightd's only when its pid is the lock holder's and its start time is that
    process's, as an in-flight record does: one forged with another live process's pid and start time, one with this
    pid and another start time, and one with no start time each read as stale while knightd runs, as does any record
    with knightd down. With the lock file unreadable the line says it is not known whose it is. A knightd that starts
    removes whatever record a knightd before it left."""
    me, parent = os.getpid(), os.getppid()
    started = knightd.process_started(me)
    assert started is not None and knightd.process_started(parent) is not None
    # A record a knightd that crashed left: knightd is down, so it is stale.
    place_pump()
    assert pump_lines(status(capsys)) == [PUMP_STALE]
    with kf.running() as daemon:
        assert not (paths.home() / "run" / "pump.json").exists()
        assert daemon.pump.alive
        assert pump_lines(status(capsys)) == []
        for over in ({"pid": parent, "started": knightd.process_started(parent)}, {"pid": parent},
                     {"started": started + 1}, {"started": None}):
            place_pump(**over)
            shown = status(capsys)
            assert pump_lines(shown) == [PUMP_STALE], over
            assert "runtime_error" not in shown
        place_pump(reason="exception")

        def unreadable(self: intake.Client) -> int | None:
            raise intake.ClientError(f"{self.folder / 'knightd.pid'} is not a file this user owns")

        with monkeypatch.context() as m:
            m.setattr(intake.Client, "holder", unreadable)
            unknown = status(capsys)
        assert pump_lines(unknown) == ["pump: stopped (exception) (not known whether the running knightd's: its lock "
                                       "file cannot be read)"]
        # A record status cannot read prints nothing, as the switch's record does.
        place_pump(reason="stopped near canary.lab.test")
        assert pump_lines(status(capsys)) == []


def test_status_reads_a_pump_or_in_flight_record_with_a_time_too_large_for_a_float_as_none_and_prints_the_rest(
        capsys):
    """A pump record or an in-flight record whose start time is an integer of 401 digits
    passed every check before the time's, and math.isfinite raised OverflowError on it, so knight status died after
    its knightd line and printed nothing of the dead man's switch or the engagements. Now both read as records that
    fail their checks, and status prints every line it prints with neither there."""
    with kf.running() as daemon:
        assert daemon.pump.alive
        before = status(capsys)
        place_pump(started=10**400)
        call_id = "0123456789abcdef0123456789abcdef"
        record = {"v": 2, "call_id": call_id, "engagement": ENG, "stage": None, "label": "docker image inspect",
                  "since": 5.0, "pid": os.getpid(), "started": 10**400}
        (observe.folder() / f"{call_id}.json").write_bytes(json.dumps(record).encode("ascii"))
        shown = status(capsys)
    assert pump_lines(shown) == [] and any(line.startswith("dead man's switch: ") for line in shown.splitlines())
    assert [line for line in shown.splitlines() if "skipped" not in line] == [
        line for line in before.splitlines() if "skipped" not in line]


HEARTBEAT_STALE = "heartbeat: stale record"


def heartbeat_lines(shown: str) -> list[str]:
    return [line for line in shown.splitlines() if line.startswith("heartbeat: ")]


def place_heartbeat(**over: Any) -> None:
    """Write run/heartbeat.json as the knightd in this process would, with `over` in place of its fields."""
    record = {"v": 1, "pid": os.getpid(), "started": knightd.process_started(os.getpid()), "time": observe.clock(),
              **over}
    paths.replace_volatile(paths.private_dir(paths.home() / "run") / "heartbeat.json",
                           json.dumps(record).encode("ascii"))


def test_status_prints_the_heartbeat_age_for_the_running_knightd_and_stale_for_another(monkeypatch, capsys):
    """knight status prints the heartbeat's age after the knightd line when the heartbeat
    is the running knightd's (its pid and start time are the lock holder's), `heartbeat: stale record` for any other,
    with knightd down as well, and nothing when there is none; every line it printed before stays as it was."""
    now = [1000.0]
    monkeypatch.setattr(observe, "clock", lambda: now[0])
    me, parent = os.getpid(), os.getppid()
    started = knightd.process_started(me)
    assert started is not None and knightd.process_started(parent) is not None
    with kf.running() as daemon:
        before = status(capsys)
        assert heartbeat_lines(before) == []
        daemon.beat(True, 0.0)
        now[0] = 1072.4
        lines = status(capsys).splitlines()
        assert lines[1] == "heartbeat: 1m12s ago"
        assert lines[:1] + lines[2:] == before.splitlines()
        now[0] = 1009.9
        assert heartbeat_lines(status(capsys)) == ["heartbeat: 9s ago"]
        now[0] = 990.0
        assert heartbeat_lines(status(capsys)) == ["heartbeat: 0s ago"]
        for over in ({"pid": parent, "started": knightd.process_started(parent)}, {"pid": parent},
                     {"started": started + 1}, {"started": None}):
            place_heartbeat(**over)
            assert heartbeat_lines(status(capsys)) == [HEARTBEAT_STALE], over
        place_heartbeat(time=now[0] - 5)

        def unreadable(self: intake.Client) -> int | None:
            raise intake.ClientError(f"{self.folder / 'knightd.pid'} is not a file this user owns")

        with monkeypatch.context() as m:
            m.setattr(intake.Client, "holder", unreadable)
            unknown = status(capsys)
        assert heartbeat_lines(unknown) == ["heartbeat: 5s ago (not known whether the running knightd's: its lock file "
                                            "cannot be read)"]
        place_heartbeat(time="soon")
        assert heartbeat_lines(status(capsys)) == []
        place_heartbeat()
    assert heartbeat_lines(status(capsys)) == []
    place_heartbeat()
    assert heartbeat_lines(status(capsys)) == [HEARTBEAT_STALE]


# --- knight status builds a view, then prints it as text or as one JSON object ----------
STATUS_KEYS = {"schema", "knightd", "pump", "heartbeat", "deadman", "queue", "engagements"}
NOT_READ = "is not a file this user owns"


def status_args(*more: str) -> Any:
    return cli.build_parser().parse_args(["status", *more])


def status_json(capsys, *more: str) -> dict[str, Any]:
    """Run knight status --json and give the one object it printed, after checking it is one ASCII line."""
    out = status(capsys, "--json", *more)
    assert out.isascii() and out.endswith("\n") and out.count("\n") == 1
    view = json.loads(out)
    assert isinstance(view, dict) and set(view) == STATUS_KEYS and view["schema"] == "knight.status/1"
    return view


def unreadable_lock(self: intake.Client) -> int | None:
    raise intake.ClientError(f"{self.folder / 'knightd.pid'} {NOT_READ}")


def test_status_text_is_unchanged_after_the_split(signed, tmp_path, monkeypatch, capsys):
    """Failed before its change: cli had no _status_view. The text knight status prints is, line for line, what it
    printed before the view was split from the text, over the cases the tests above set up: knightd running with a
    stopped pump, a heartbeat, a held lane and in-flight records of each kind; knightd down with no queue and with a
    queue; and a lock file that cannot be read. _status_text of _status_view gives the same text."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    me = os.getpid()
    down_switch = ("dead man's switch: knightd is down; from alerts.toml now: off: no receiver set (knightd reads "
                   "alerts.toml only when it starts)")
    no_queue = "no queue yet: nothing has been submitted to knightd on this Knight home"
    empty = status(capsys)
    assert empty.splitlines() == ["knightd: down", down_switch, no_queue]
    assert cli.main(["pause", ENG]) == 0
    capsys.readouterr()
    assert status(capsys).splitlines() == ["knightd: down", down_switch, no_queue, f"{ENG}: paused (operator)"]
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 4, capsys)
        place_pump()
        place_heartbeat(time=1125.0)
        control.write_lanes(ENG, {"exploit": control.DECOY_STOP})
        place(ids[0])
        place(ids[1], label=None, stage="prepare", since=1129.0)
        place(ids[2], pid=os.getppid())
        waits = {r.call_id: r.wait_reason or "-" for r in stored()}
        rows = [f"  {i[:8]:<8}  {n + 1:>5}  scout     nmap          queued    {waits[i]}" for n, i in enumerate(ids)]
        counts = "  4 queued, 0 leased, 0 started, 0 done, 0 failed, 0 halted, 0 refused, 0 abandoned"
        flight = [f"    {ids[0][:8]} in flight: {INSPECT}, 2m10s", f"    {ids[1][:8]} stage: prepare, 1s",
                  f"    {ids[2][:8]} {STALE}"]
        up = [f"knightd: running, pid {me}, epoch {daemon.epoch}",
              f"pump: stopped (runtime_error); knightd (pid {me}) takes up no more submissions until it is restarted",
              "heartbeat: 5s ago", "dead man's switch: off: no receiver set", f"{ENG}: paused (operator)",
              "  lanes held: exploit (decoy_stop)", counts,
              "  call       rank  lane      tool          state     wait", *rows, *flight]
        shown = status(capsys)
        assert shown.splitlines() == up
        assert status(capsys, ENG) == shown
        with monkeypatch.context() as m:
            m.setattr(intake.Client, "holder", unreadable_lock)
            unknown = status(capsys)
            lines = unknown.splitlines()
            assert lines[0].startswith("knightd: not checked: ") and lines[0].endswith(NOT_READ)
            later = "(not known whether the running knightd's: its lock file cannot be read)"
            assert lines[1:4] == [f"pump: stopped (runtime_error) {later}", f"heartbeat: 5s ago {later}",
                                  "dead man's switch: not known: knightd's lock file cannot be read; from alerts.toml "
                                  "now: off: no receiver set (knightd reads alerts.toml only when it starts)"]
            assert lines[-3:] == [f"{line} {later}" for line in flight[:2]] + [f"    {ids[2][:8]} in flight: {INSPECT}, "
                                                                              f"2m10s {later}"]
            assert cli._status_text(cli._status_view(status_args())) == unknown
        assert cli._status_text(cli._status_view(status_args())) == shown
        assert cli._status_text(cli._status_view(status_args(ENG))) == shown
    downed = status(capsys)
    assert downed.splitlines()[:2] == ["knightd: down", down_switch]
    assert cli._status_text(cli._status_view(status_args())) == downed
    # Moved, not renamed: the queue is in the short home, always under /tmp, and tmp_path sits wherever pytest keeps
    # its temporary folders. A rename cannot cross from one filesystem to another; a move copies when it has to.
    shutil.move(queuestore.queue_path(), tmp_path / "queue.db")
    assert cli._status_text(cli._status_view(status_args())) == status(capsys)


def test_status_json_is_one_object_with_a_schema_and_the_same_facts_as_the_text(signed, tmp_path, monkeypatch,
                                                                              capsys):
    """Failed before its change: knight status had no --json. With it, status prints one JSON object on one line,
    ASCII, holding knight.status/1 and the facts of the text: knightd's state, pid and epoch, the stopped pump, the
    heartbeat's age, the switch's state and where it was read, and each engagement's pause, lanes, counts, listed
    calls and in-flight records. The text rendered from that object is the text status prints."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    me = os.getpid()
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 3, capsys)
        place_pump()
        place_heartbeat(time=1125.0)
        place(ids[0])
        place(ids[2], pid=os.getppid())
        text = status(capsys)
        view = status_json(capsys)
        assert cli._status_text(view) == text
        with monkeypatch.context() as m:
            m.setattr(cli, "STATUS_ROWS", 2)
            bounded = status_json(capsys)
            assert cli._status_text(bounded) == status(capsys)
        epoch = daemon.epoch
    assert view["knightd"] == {"state": "running", "pid": me, "epoch": epoch, "reason": None}
    assert view["pump"] == {"whose": "running_knightd", "reason": "runtime_error", "pid": me}
    assert view["heartbeat"] == {"whose": "running_knightd", "age_seconds": 5}
    assert view["deadman"] == {"source": "knightd", "state": "off: no receiver set", "why": None}
    assert view["queue"] is True
    [eng] = view["engagements"]
    assert eng["engagement"] == ENG and eng["pause"] == {"state": "paused", "reason": "operator"}
    assert eng["lanes"] is None and eng["counts"]["queued"] == 3 and sum(eng["counts"].values()) == 3
    assert [c["call_id"] for c in eng["calls"]] == ids and eng["more_calls"] == 0
    assert {(c["rank"], c["lane"], c["tool"], c["state"]) for c in eng["calls"]} == {
        (n, "scout", "nmap", "queued") for n in (1, 2, 3)}
    assert eng["in_flight"] == [
        {"call_id": ids[0], "whose": "running_knightd", "label": INSPECT, "stage": None, "age_seconds": 130},
        {"call_id": ids[2], "whose": "stale", "label": None, "stage": None, "age_seconds": None}]
    [cut] = bounded["engagements"]
    assert [c["call_id"] for c in cut["calls"]] == ids[:2] and cut["more_calls"] == 1
    assert len(cut["in_flight"]) == 2


def test_status_json_carries_no_target_address_or_call_document(signed, tmp_path, monkeypatch, capsys):
    """The calls go to a canary target, an in-flight record carries a label and the receiver address a canary token;
    status --json prints none of them, nor any field of a call document beyond the lane, tool, rank, state and wait
    of a listed call."""
    monkeypatch.setattr(deadman, "https_sender", lambda *a, **k: pytest.fail("status built a sender"))
    canary = "canary.lab.test"
    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        path = tmp_path / "canary.json"
        path.write_text(json.dumps([{**c, "target": canary} for c in kf.calls(2)]))
        assert detach(signed, path) == 0
        capsys.readouterr()
        rows = stored()
        place(rows[0].call_id)
        place(rows[1].call_id, label="curl -s http://canary.lab.test")
        up = status(capsys, "--json")
    url = "https://receiver.example.com/ping/canary-token-7f3a"
    alerts = paths.private_dir(paths.home()) / "alerts.toml"
    alerts.write_text(f'[deadman]\nurl = "{url}"\n', encoding="utf-8")
    alerts.chmod(0o600)
    down = status(capsys, "--json")
    assert json.loads(down)["deadman"] == {"source": "alerts.toml", "state": "on", "why": "knightd_down"}
    for out in (up, down):
        assert "canary" not in out and "receiver.example.com" not in out and "curl" not in out
        assert '"target"' not in out and '"payload"' not in out and '"run_id"' not in out
        [eng] = json.loads(out)["engagements"]
        assert {key for c in eng["calls"] for key in c} == {"call_id", "rank", "lane", "tool", "state", "wait"}


def test_status_json_with_knightd_down_says_so(signed, tmp_path, monkeypatch, capsys):
    """With no knightd and no queue, status --json says knightd is down, gives alerts.toml's switch state as read now
    with knightd down, has no pump or heartbeat and lists no engagement; with a queue knightd left and a pause flag it
    lists the engagement. A lock file that cannot be read gives not_checked with the reason, and exit 0."""
    view = status_json(capsys)
    assert view["knightd"] == {"state": "down", "pid": None, "epoch": None, "reason": None}
    assert view["deadman"] == {"source": "alerts.toml", "state": "off: no receiver set", "why": "knightd_down"}
    assert view["pump"] is None and view["heartbeat"] is None
    assert view["queue"] is False and view["engagements"] == []
    with kf.running() as daemon:
        queued(signed, tmp_path, daemon, 2, capsys)
    assert not lock_held()
    after = status_json(capsys)
    assert after["knightd"]["state"] == "down" and after["queue"] is True
    [eng] = after["engagements"]
    assert eng["engagement"] == ENG and eng["counts"]["queued"] == 2
    assert all(f["whose"] == "stale" for f in eng["in_flight"])
    monkeypatch.setattr(intake.Client, "holder", unreadable_lock)
    unknown = status_json(capsys)
    assert unknown["knightd"]["state"] == "not_checked" and unknown["knightd"]["reason"].endswith(NOT_READ)
    assert unknown["deadman"] == {"source": "alerts.toml", "state": "off: no receiver set",
                                  "why": "lock_file_unreadable"}


# --- knight status --watch redraws the view every interval until interrupted ------------
CLEAR = "\x1b[H\x1b[2J"


def watching(capsys, monkeypatch, *more: str, passes: int = 3, between: Any = None,
             terminal: bool = False) -> tuple[list[float], str]:
    """Run knight status --watch through cli.main with a sleep that records each interval it is given and raises the
    KeyboardInterrupt Ctrl+C raises at the sleep after `passes` views, so the test never waits; `between(n)` runs at
    the n-th sleep, before the next view is read. Give the intervals and what the watch printed."""
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        if len(slept) == passes:
            raise KeyboardInterrupt
        if between is not None:
            between(len(slept))

    real = cli._status_watch
    with monkeypatch.context() as m:
        m.setattr(cli, "_status_watch", lambda args: real(args, sleep=sleep))
        m.setattr(sys.stdout, "isatty", lambda: terminal)
        assert cli.main(["status", "--watch", *more]) == 0
    return slept, capsys.readouterr().out


def pause_now(n: int) -> None:
    if n == 1:
        control.write_pause(ENG, control.DEFAULT_REASON, "operator", os.getpid())


def home_files() -> dict[str, bytes]:
    home = paths.home()
    return {str(p.relative_to(home)): p.read_bytes() for p in sorted(home.rglob("*")) if p.is_file()}


def test_watch_redraws_each_interval_and_stops_on_interrupt(capsys, monkeypatch):
    """Failed before its change: knight status had no --watch and cli no _status_watch. The watch reads the view
    again at every interval, so a pause written between two views shows in the next one; without a terminal the
    views are printed one after another with a blank line between them, and on a terminal each view starts with the
    fixed sequence that clears the screen. The interval is 2 seconds when none is given and the one given otherwise.
    Ctrl+C, here raised by the sleep, ends the watch with exit 0."""
    before = cli._status_text(cli._status_view(status_args()))
    slept, out = watching(capsys, monkeypatch, between=pause_now)
    after = cli._status_text(cli._status_view(status_args()))
    assert f"{ENG}: paused" not in before and f"{ENG}: paused ({control.DEFAULT_REASON})" in after
    assert slept == [2, 2, 2]
    assert out == before + "\n" + after + "\n" + after
    assert CLEAR not in out
    slept, out = watching(capsys, monkeypatch, "5", passes=2, terminal=True)
    assert slept == [5, 5]
    assert out == CLEAR + after + CLEAR + after
    slept, out = watching(capsys, monkeypatch, "1", ENG, passes=1)
    assert slept == [1] and out == after


def test_watch_with_json_prints_one_object_per_line(capsys, monkeypatch):
    """With --json the watch prints each view as one JSON object on a line of its own, ASCII with sorted keys, the
    object status --json prints, and never the sequence that clears the screen, even on a terminal."""
    slept, out = watching(capsys, monkeypatch, "--json", between=pause_now, terminal=True)
    assert slept == [2, 2, 2] and out.isascii() and CLEAR not in out and out.endswith("\n")
    lines = out.splitlines()
    assert len(lines) == 3
    views = [json.loads(line) for line in lines]
    assert all(set(v) == STATUS_KEYS and v["schema"] == "knight.status/1" for v in views)
    assert views[0]["engagements"] == []
    assert [e["engagement"] for e in views[1]["engagements"]] == [ENG] and views[2] == views[1]
    assert lines[2] == json.dumps(cli._status_view(status_args()), sort_keys=True)
    assert status(capsys, "--json") == lines[2] + "\n"


def test_watch_opens_no_socket_and_writes_nothing(signed, tmp_path, monkeypatch, capsys):
    """While knightd runs, the watch asks no socket and still names it running; with knightd down after a queue was
    made, every file in the Knight home holds the same bytes after a watch of several views, no file is added, and
    nothing is written through the private or volatile writers or the event log."""
    tried: list[Any] = []

    def refused(self: Any, *args: Any, **kwargs: Any) -> Any:
        tried.append(args)
        raise AssertionError(f"knight status --watch connected to a socket: {args!r}")

    def no_write(*args: Any, **kwargs: Any) -> Any:
        tried.append(args)
        raise AssertionError(f"knight status --watch wrote: {args!r}")

    with kf.running() as daemon:
        assert cli.main(["pause", ENG]) == 0
        wait_for(lambda: daemon.holds.held(ENG))
        assert detach(signed, calls_file(tmp_path, 3)) == 0
        capsys.readouterr()
        with monkeypatch.context() as m:
            m.setattr(socket.socket, "connect", refused)
            m.setattr(socket.socket, "connect_ex", refused)
            slept, out = watching(capsys, monkeypatch, passes=2)
        assert slept == [2, 2]
        assert out.count(f"knightd: running, pid {os.getpid()}, epoch {daemon.epoch}") == 2
    assert not lock_held()
    status(capsys)
    files = home_files()
    with monkeypatch.context() as m:
        m.setattr(socket.socket, "connect", refused)
        m.setattr(socket.socket, "connect_ex", refused)
        for name in ("write_private", "replace_private", "replace_volatile"):
            m.setattr(paths, name, no_write)
        m.setattr(cli.eventlog, "emit", no_write)
        slept, out = watching(capsys, monkeypatch, "--json", passes=3)
        slept, shown = watching(capsys, monkeypatch, passes=3)
    assert not tried
    assert len(out.splitlines()) == 3 and shown.count("knightd: down") == 3 and "3 queued" in shown
    assert home_files() == files


@pytest.mark.parametrize("seconds", ["0", "0.5", "-1", "1.5", "3601", "x", "nan", "1_0", " 5"])
def test_watch_refuses_an_interval_under_one_second(seconds, capsys, monkeypatch):
    """--watch takes whole seconds from 1 to 3600: 1 and 3600 are taken, and anything under 1 second, over an hour,
    or not written in plain digits is refused by the parser with exit 2, before any view is read."""
    assert cli.build_parser().parse_args(["status"]).watch is None
    assert cli.build_parser().parse_args(["status", "--watch"]).watch == 2
    assert cli.build_parser().parse_args(["status", "--watch", "1"]).watch == 1
    assert cli.build_parser().parse_args(["status", "--watch", "3600"]).watch == 3600
    monkeypatch.setattr(cli, "_status_view", lambda args: pytest.fail("a refused interval read the view"))
    with pytest.raises(SystemExit) as exc:
        cli.main(["status", "--watch", seconds])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--watch" in err and "whole number of seconds from 1 to 3600" in err


# --- knight status --streamer shows an alias in place of each engagement id ---------------
CANARY_ENG = "acme-canary-q4"
LANE_ENG = "zeta-canary-q4"
# A pause reason an operator chose, which names an engagement: --streamer must not print it.
NAMED_REASON = CANARY_ENG.replace("-", "_")


def alias_of(engagement: str) -> str:
    """The alias the plan names: eng- and the first 8 hexadecimal digits of SHA-256 over a fixed prefix and the id."""
    return "eng-" + hashlib.sha256(b"knight-alias/1\n" + engagement.encode("utf-8")).hexdigest()[:8]


def three_engagements(signed: tuple[Path, Path], tmp_path: Path, daemon: knightd.Daemon, capsys) -> list[str]:
    """ENG with three queued calls, one in flight, one at a stage and one stale; CANARY_ENG paused by its flag alone;
    LANE_ENG with a held lane, paused through the control socket for NAMED_REASON. Give ENG's call ids."""
    ids = queued(signed, tmp_path, daemon, 3, capsys)
    place(ids[0])
    place(ids[1], label=None, stage="prepare", since=1129.0)
    place(ids[2], pid=os.getppid())
    control.write_pause(CANARY_ENG, control.DEFAULT_REASON, "operator", os.getpid())
    control.write_lanes(LANE_ENG, {"exploit": control.DECOY_STOP})
    paused = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": LANE_ENG, "reason": NAMED_REASON},
                    kf.control_path())
    assert paused["refused"] == []
    return ids


def test_streamer_replaces_every_engagement_id_in_text_json_and_watch(signed, tmp_path, monkeypatch, capsys):
    """Failed before its change: knight status had no --streamer. With it, every engagement id status prints, in the
    text, in the JSON object and in each view of the watch, is its alias, and the engagements are listed in the order
    of their aliases, so their order gives no name away; the call ids, cut to 8 characters in the text and whole in
    the JSON, are as they are without the switch. A refusal that would name an engagement, here one differing only by
    case from a paused one, names none."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    names = (ENG, CANARY_ENG, LANE_ENG)
    with kf.running() as daemon:
        ids = three_engagements(signed, tmp_path, daemon, capsys)
        plain = status(capsys)
        text = status(capsys, "--streamer")
        one = status(capsys, ENG, "--streamer")
        view = status_json(capsys, "--streamer")
        slept, watched = watching(capsys, monkeypatch, "--streamer", passes=2)
        slept, watched_json = watching(capsys, monkeypatch, "--json", "--streamer", passes=2)
    aliases = sorted(alias_of(n) for n in names)
    for out in (text, one, watched, watched_json, json.dumps(view)):
        for name in (*names, NAMED_REASON):
            assert name not in out and name.upper() not in out.upper()
    # A reason Knight writes is shown as it is; any other, which an operator chose and may name an engagement, as
    # cli.STREAMER_REASON.
    assert f"{LANE_ENG}: paused ({NAMED_REASON})" in plain.splitlines()
    assert f"{alias_of(LANE_ENG)}: paused (other)" in text.splitlines()
    assert f"{alias_of(CANARY_ENG)}: paused (operator)" in text.splitlines()
    assert {e["engagement"]: e["pause"]["reason"] for e in view["engagements"]} == {
        alias_of(ENG): "operator", alias_of(CANARY_ENG): "operator", alias_of(LANE_ENG): "other"}
    assert [e["engagement"] for e in view["engagements"]] == aliases
    heads = [line.split(":")[0] for line in text.splitlines() if line.startswith("eng-")]
    assert heads == aliases
    assert [line.split(":")[0] for line in one.splitlines() if line.startswith("eng-")] == [alias_of(ENG)]
    [eng] = [e for e in view["engagements"] if e["engagement"] == alias_of(ENG)]
    assert [c["call_id"] for c in eng["calls"]] == ids
    assert [f["call_id"] for f in eng["in_flight"]] == ids
    for call_id in ids:
        assert call_id[:8] in text and call_id[:8] in watched
    assert watched == text + "\n" + text
    assert [json.loads(line) for line in watched_json.splitlines()] == [view, view]
    assert len(plain.splitlines()) == len(text.splitlines())
    capsys.readouterr()
    assert cli.main(["status", CANARY_ENG.upper(), "--streamer"]) == 2
    caught = capsys.readouterr()
    assert caught.err.startswith("refuse: ") and caught.out == ""
    assert CANARY_ENG not in caught.err.lower()
    assert cli.main(["status", CANARY_ENG.upper()]) == 2
    assert CANARY_ENG in capsys.readouterr().err


def test_an_alias_is_stable_and_differs_per_engagement():
    """Failed before its change: cli had no _alias. An alias is eng- and 8 lowercase hexadecimal digits of SHA-256
    over knight-alias/1, a newline and the id, so it is the same on every run with no file to keep, and two
    engagements, even ids that differ only by case, get different aliases."""
    names = [ENG, CANARY_ENG, LANE_ENG, "Lab-001", "lab-0010", "x"]
    shown = [cli._alias(name) for name in names]
    assert shown == [alias_of(name) for name in names] == [cli._alias(name) for name in names]
    assert all(len(a) == 12 and a.startswith("eng-") and all(c in "0123456789abcdef" for c in a[4:]) for a in shown)
    assert len(set(shown)) == len(names)
    assert cli._alias(ENG) == "eng-" + hashlib.sha256(b"knight-alias/1\nlab-001").hexdigest()[:8]


def test_without_streamer_output_is_unchanged(signed, tmp_path, monkeypatch, capsys):
    """Without --streamer, status, status --json and status --watch print the real engagement ids, as before the
    switch existed; with it, the text differs from that only in each engagement's id, which is its alias."""
    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    assert cli.build_parser().parse_args(["status"]).streamer is False
    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 2, capsys)
        place(ids[0])
        plain = status(capsys)
        view = status_json(capsys)
        text = status(capsys, "--streamer")
        slept, watched = watching(capsys, monkeypatch, passes=1)
    assert f"{ENG}: paused (operator)" in plain.splitlines()
    assert [e["engagement"] for e in view["engagements"]] == [ENG]
    assert plain == cli._status_text(view) and watched == plain
    assert text == plain.replace(f"{ENG}:", f"{alias_of(ENG)}:")
    assert alias_of(ENG) not in plain and ENG not in text


def test_streamer_writes_no_file(signed, tmp_path, monkeypatch, capsys):
    """status --streamer, with --json and with --watch, leaves every file in the Knight home as it was and adds none:
    no key, salt or alias file, nothing through the private or volatile writers, nothing to the event log."""
    tried: list[Any] = []

    def no_write(*args: Any, **kwargs: Any) -> Any:
        tried.append(args)
        raise AssertionError(f"knight status --streamer wrote: {args!r}")

    with kf.running() as daemon:
        three_engagements(signed, tmp_path, daemon, capsys)
    assert not lock_held()
    status(capsys)
    files = home_files()
    with monkeypatch.context() as m:
        for name in ("write_private", "replace_private", "replace_volatile", "private_dir"):
            m.setattr(paths, name, no_write)
        m.setattr(cli.eventlog, "emit", no_write)
        shown = status(capsys, "--streamer")
        status(capsys, "--json", "--streamer")
        watching(capsys, monkeypatch, "--streamer", passes=2)
        watching(capsys, monkeypatch, "--json", "--streamer", passes=2)
    assert not tried
    assert shown.count("eng-") == 3 and ENG not in shown
    assert home_files() == files




def half_made_queue() -> Path:
    """queue.db as knightd leaves it between creating the file and creating its tables: empty, so a reader is refused
    with `it has no meta table`."""
    path = queuestore.queue_path()
    paths.private_dir(path.parent)
    path.write_bytes(b"")
    path.chmod(0o600)
    return path


def test_a_watch_prints_a_refused_view_in_its_place_and_goes_on(capsys, monkeypatch):
    """Failed before its change: a view the queue refused, as while knightd creates queue.db, ended
    the watch with `refuse:` and exit 2. The refusal now takes that view's place, the next view is read at the next
    interval, and only Ctrl+C ends the watch, with exit 0. Under --streamer the refusal is the fixed line; with --json
    stdout keeps one JSON object per line and the refusal goes to standard error. An engagement the watch cannot name
    is still refused before any view, with exit 2."""
    path = half_made_queue()

    def made(n: int) -> None:
        if n == 1:
            path.unlink()

    slept, out = watching(capsys, monkeypatch, between=made)
    view = cli._status_text(cli._status_view(status_args()))
    first, rest = out.split("\n", 1)
    assert first.startswith("refuse: ") and "is not a Knight queue: it has no meta table" in first
    assert slept == [2, 2, 2] and rest == "\n" + view + "\n" + view
    half_made_queue()
    slept, out = watching(capsys, monkeypatch, "--streamer", between=made, passes=2, terminal=True)
    assert out == f"{CLEAR}refuse: {cli.STREAMER_REFUSAL}\n{CLEAR}{view}"
    half_made_queue()
    passed: list[float] = []

    def sleep(seconds: float) -> None:
        passed.append(seconds)
        if len(passed) == 2:
            raise KeyboardInterrupt
        made(1)

    real = cli._status_watch
    with monkeypatch.context() as m:
        m.setattr(cli, "_status_watch", lambda args: real(args, sleep=sleep))
        m.setattr(sys.stdout, "isatty", lambda: True)
        assert cli.main(["status", "--watch", "--json"]) == 0
    caught = capsys.readouterr()
    assert [json.loads(line)["queue"] for line in caught.out.splitlines()] == [False] and CLEAR not in caught.out
    assert caught.err.startswith("refuse: ") and "no meta table" in caught.err and caught.err.count("\n") == 1
    monkeypatch.setattr(cli, "_status_view", lambda args: pytest.fail("a refused engagement read the view"))
    assert cli.main(["status", "../x", "--watch"]) == 2
    assert capsys.readouterr().err.startswith("refuse: ")


class BrokenStdout:
    """Standard output whose reader has gone, as when a watch is piped to head: every write raises BrokenPipeError.
    Its descriptor is the write end of a pipe the test owns."""

    def __init__(self) -> None:
        self.read_end, self.write_end = os.pipe()
        self.writes = 0

    def write(self, text: str) -> int:
        self.writes += 1
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        return self.write_end

    def close(self) -> None:
        os.close(self.read_end)
        os.close(self.write_end)


def test_a_watch_whose_reader_is_gone_ends_quietly_with_exit_0(capsys, monkeypatch):
    """Failed before its change: a print to a pipe whose reader had gone raised BrokenPipeError, an
    OSError, which the watch reported as a refusal with exit 2. It now ends at once with exit 0 and nothing on
    standard error, and points standard output at the null device, so the exit flushes nothing to the closed pipe."""
    out = BrokenStdout()
    try:
        real = cli._status_watch
        with monkeypatch.context() as m:
            m.setattr(sys, "stdout", out)
            m.setattr(cli, "_status_watch", lambda args: real(args, sleep=lambda s: pytest.fail("the watch went on")))
            assert cli.main(["status", "--watch"]) == 0
        assert out.writes == 1
        assert capsys.readouterr().err == ""
        assert os.fstat(out.write_end).st_rdev == os.stat(os.devnull).st_rdev
        assert stat.S_ISCHR(os.fstat(out.write_end).st_mode)
    finally:
        out.close()


def test_status_text_passes_a_rank_and_a_state_read_from_queue_db_through_the_terminal_filter(signed, tmp_path,
                                                                                              capsys):
    """queue.db is a file on disk, so its rank and state columns may hold what Knight never wrote: a rank stored as
    text, or a state outside queuestore.STATES once its check constraint is set aside. knight status prints both through the
    terminal filter, so an escape byte in either never reaches the terminal."""
    import sqlite3

    with kf.running() as daemon:
        ids = queued(signed, tmp_path, daemon, 2, capsys)
    canary = "\x1b]0;owned\x07\x1b[2J"
    db = sqlite3.connect(queuestore.queue_path())
    try:
        db.execute("PRAGMA ignore_check_constraints = ON")
        db.execute("UPDATE calls SET rank = ? WHERE call_id = ?", (f"7{canary}", ids[0]))
        db.execute("UPDATE calls SET state = ? WHERE call_id = ?", (f"odd{canary}", ids[1]))
        db.commit()
    finally:
        db.close()
    shown = status(capsys)
    assert "\x1b" not in shown and "\x07" not in shown
    assert ids[0][:8] in shown and "1 odd" in shown


def test_the_status_object_shares_only_schema_with_an_event(signed, tmp_path, monkeypatch, capsys):
    """docs/events.md and docs/engineering/known-gaps.md say the status object has, of an event's fields, only `schema`; a real view,
    with knightd running and calls queued, holds that."""
    from knight import events

    monkeypatch.setattr(observe, "clock", lambda: 1130.5)
    with kf.running() as daemon:
        three_engagements(signed, tmp_path, daemon, capsys)
        view = cli._status_view(status_args())
    assert view["engagements"] and set(view) & set(events.FIELDS) == {"schema"}
    assert view["schema"] == cli.STATUS_SCHEMA != events.SCHEMA
