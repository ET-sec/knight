"""knightd's intake socket: who may connect, and how much a request may be.

The run folder and both sockets, `run/knightd.sock` and `run/control.sock`, are owner-only, and a socket path past
the 103 bytes macOS allows refuses to start. Each connection's peer is read from the kernel; another user is refused
before a byte of its request is read. A frame is a 4-byte big-endian length and then JSON: a length past 16 MiB
(mebibytes) is refused before its body is read, and a request of more than 10,000 calls before any call is checked.

Every knightd here runs in this process under a short home and is stopped in its test; every client socket is closed
before its test returns.
"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import socket
import stat
import struct
import threading
import time
from pathlib import Path

import pytest

import knightd_fixtures as kf
from knight import admission, control, intake, knightd, paths, queuestore, run, scope, tokens
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")


def refused(answer: dict) -> list[str]:
    return [r["reason_code"] for r in answer["refused"]]


def wait_for(done, seconds: float = 10, what: str = "the condition") -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, f"waited {seconds} s for {what}"
        time.sleep(0.01)


@pytest.mark.usefixtures("short_home")
def test_a_request_over_16_mib_is_refused_before_it_is_read(monkeypatch):
    read: list[int] = []
    real = intake.receive

    def watch(conn, size, *args, **kwargs):
        read.append(size)
        return real(conn, size, *args, **kwargs)

    monkeypatch.setattr(intake, "receive", watch)
    with kf.running():
        with kf.connected() as sock:
            # The length alone: no body follows, so an answer proves none was waited for.
            sock.sendall(struct.pack(">I", 16 * 1024 * 1024 + 1))
            found = kf.answer(sock)
        assert refused(found) == ["request_too_large"] and found["admitted"] == []
        assert "16777216" in found["refused"][0]["reason"]
        assert read == [4]
        # A frame at the limit is read; this one is not JSON, so it is refused as a bad request.
        read.clear()
        with kf.connected() as sock:
            sock.sendall(struct.pack(">I", 3) + b"{x}")
            assert refused(kf.answer(sock)) == ["bad_request"]
        assert read == [4, 3]


@pytest.mark.usefixtures("short_home")
def test_more_than_10000_calls_are_refused_before_any_call_is_checked(monkeypatch, tmp_path):
    checked: list[int] = []

    def no_call_checked(*args, **kwargs):
        checked.append(1)
        raise AssertionError("a call was checked")

    monkeypatch.setattr(admission, "check_call", no_call_checked)
    signed = kf.signed_scope(tmp_path)
    with kf.running():
        found = kf.ask(kf.submit(signed, [{}] * 10_001, kf.operator_token()))
    assert refused(found) == ["request_too_many"] and found["admitted"] == [] and found["sub_id"] is None
    assert "10000" in found["refused"][0]["reason"]
    assert checked == []


@pytest.mark.usefixtures("short_home")
def test_another_user_is_refused(monkeypatch, tmp_path):
    read: list[int] = []
    monkeypatch.setattr(intake, "receive", lambda *a, **k: read.append(1) or b"")
    monkeypatch.setattr(tokens, "peer", lambda sock: (os.geteuid() + 1, 4242))
    with kf.running():
        with kf.connected() as sock:
            # Nothing sent: the refusal comes before knightd reads anything.
            found = kf.answer(sock)
    assert refused(found) == ["peer"] and str(os.geteuid() + 1) in found["refused"][0]["reason"]
    assert read == []
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        assert reader.rows() == []
    finally:
        reader.close()


def test_the_peer_is_this_user_and_this_process(monkeypatch):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        assert tokens.peer(a) == (os.geteuid(), os.getpid())
        assert tokens.peer(b) == (os.geteuid(), os.getpid())
        # A system whose call this code does not know refuses rather than guesses.
        monkeypatch.setattr(tokens.sys, "platform", "sunos5")
        with pytest.raises(tokens.TokenError, match="sunos5"):
            tokens.peer(a)
    finally:
        a.close()
        b.close()


@pytest.mark.usefixtures("short_home")
def test_the_run_folder_and_sockets_are_owner_only():
    before = os.umask(0o022)
    try:
        with kf.running():
            # The umask knightd bound under is put back once its sockets are bound.
            assert os.umask(0o022) == 0o022
            folder = paths.home() / "run"
            found = os.lstat(folder)
            assert stat.S_ISDIR(found.st_mode) and stat.S_IMODE(found.st_mode) == 0o700 and found.st_uid == os.geteuid()
            for name in ("knightd.sock", "control.sock"):
                sock = os.lstat(folder / name)
                assert stat.S_ISSOCK(sock.st_mode), name
                assert stat.S_IMODE(sock.st_mode) == 0o600 and sock.st_uid == os.geteuid(), name
            token = os.lstat(folder / "operator.token")
            assert stat.S_ISREG(token.st_mode) and stat.S_IMODE(token.st_mode) == 0o600
        # Stopped, it takes its sockets and its token with it.
        assert sorted(p.name for p in folder.iterdir()) == ["knightd.pid"]
    finally:
        os.umask(before)


def test_a_socket_path_too_long_refuses_by_name(monkeypatch, capsys, tmp_path):
    long_home = tmp_path / ("h" * 110)
    monkeypatch.setenv("KNIGHT_HOME", str(long_home))
    monkeypatch.setattr(queuestore, "TMUTIL", None)
    assert knightd.main([]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refuse: ") and "103 bytes" in err and "knightd.sock" in err
    # It stopped before the queue and let its lock go.
    assert not queuestore.queue_path().exists()
    knightd.lock(knightd.run_dir()).release()
    with pytest.raises(intake.IntakeError, match="103 bytes"):
        intake.bind_sockets([Path("/tmp") / ("s" * 100)])


@pytest.mark.usefixtures("short_home")
def test_a_viewer_or_an_unknown_token_cannot_submit(tmp_path):
    signed = kf.signed_scope(tmp_path)
    with kf.running() as daemon:
        assert refused(kf.ask(kf.submit(signed, kf.calls(2), None))) == ["verb_not_allowed"]
        assert refused(kf.ask(kf.submit(signed, kf.calls(2), "f" * 64))) == ["token_unknown"]
        # A verb the control socket serves is not taken here.
        assert refused(kf.ask({"verb": "pause", "token": kf.operator_token()})) == ["wrong_socket"]
        loop = daemon.tokens.issue("loop")
        found = kf.ask(kf.submit(signed, kf.calls(2), loop))
        assert found["refused"] == [] and len(found["admitted"]) == 2
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        sub = reader.submission(found["sub_id"])
        assert sub is not None and sub.client_kind == "loop"
    finally:
        reader.close()


class Watched:
    """intake's fcntl module, trying after each of its calls whether the lock file can still be locked whole without
    waiting, as a starting knightd locks it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.calls: list[str] = []
        self.free: list[bool] = []

    def __getattr__(self, name: str):
        return getattr(fcntl, name)

    def probe(self) -> None:
        fd = os.open(self.path, os.O_RDONLY)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.free.append(False)
            else:
                self.free.append(True)
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def flock(self, fd: int, operation: int) -> None:
        fcntl.flock(fd, operation)
        self.calls.append("flock")
        self.probe()

    def fcntl(self, fd: int, cmd: int, arg: object = 0) -> object:
        found = fcntl.fcntl(fd, cmd, arg)
        self.calls.append("fcntl")
        self.probe()
        return found


def lock_file() -> Path:
    folder = paths.home() / "run"
    paths.private_dir(folder)
    path = folder / intake.PID_FILE
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.pwrite(fd, b'{"pid": 4242, "started": null}', 0)
    finally:
        os.close(fd)
    return path


@pytest.mark.usefixtures("short_home")
def test_the_client_asks_who_holds_the_lock_without_taking_it(monkeypatch):
    path = lock_file()
    watched = Watched(path)
    monkeypatch.setattr(intake, "fcntl", watched)
    assert intake.Client(path.parent).holder() is None
    watched.probe()
    assert watched.free and all(watched.free)
    assert "flock" not in watched.calls


@pytest.mark.usefixtures("short_home")
def test_the_client_names_the_pid_of_a_held_lock(monkeypatch):
    path = lock_file()
    held = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert intake.Client(path.parent).holder() == 4242
    finally:
        os.close(held)
    assert intake.Client(path.parent).holder() is None


@pytest.mark.usefixtures("short_home")
def test_a_fifo_at_the_lock_file_is_refused_at_once():
    # A FIFO (first in, first out special file) with no writer: a blocking open waits for one for ever.
    folder = paths.home() / "run"
    paths.private_dir(folder)
    fifo = folder / intake.PID_FILE
    os.mkfifo(fifo, 0o600)
    found: list[object] = []

    def ask() -> None:
        try:
            found.append(intake.Client(folder).holder())
        except intake.ClientError as exc:
            found.append(exc)

    asker = threading.Thread(target=ask, daemon=True)
    asker.start()
    asker.join(5)
    answered = not asker.is_alive()
    # The asker ends with its test either way.
    while asker.is_alive():
        _release(fifo)
        asker.join(0.1)
    assert answered, "Client.holder waited on a FIFO at the lock file"
    assert len(found) == 1 and isinstance(found[0], intake.ClientError)
    assert "is not a file this user owns" in str(found[0])


@pytest.mark.usefixtures("short_home")
def test_a_fifo_at_the_operator_token_is_refused_at_once():
    # A FIFO (first in, first out special file) with no writer: a blocking open waits for one for ever.
    folder = paths.home() / "run"
    paths.private_dir(folder)
    fifo = folder / tokens.TOKEN_FILE
    os.mkfifo(fifo, 0o600)
    found: list[object] = []

    def ask() -> None:
        try:
            found.append(intake.Client(folder).operator_token())
        except intake.ClientError as exc:
            found.append(exc)

    asker = threading.Thread(target=ask, daemon=True)
    asker.start()
    asker.join(5)
    answered = not asker.is_alive()
    # The asker ends with its test either way.
    while asker.is_alive():
        _release(fifo)
        asker.join(0.1)
    assert answered, "Client.operator_token waited on a FIFO at the token file"
    assert len(found) == 1 and isinstance(found[0], intake.ClientError)
    assert "is not a file only this user can read" in str(found[0])


def test_proc_locks_names_an_flock_on_the_file_and_no_other_lock():
    dev, ino = os.makedev(0xFD, 0x01), 131074
    key = "fd:01:131074"
    assert intake.flock_held(f"1: FLOCK  ADVISORY  WRITE 1234 {key} 0 EOF\n", dev, ino)
    assert not intake.flock_held(f"1: POSIX  ADVISORY  WRITE 1234 {key} 0 EOF\n", dev, ino)
    assert not intake.flock_held(f"1: -> FLOCK  ADVISORY  WRITE 1234 {key} 0 EOF\n", dev, ino)
    assert not intake.flock_held("1: FLOCK  ADVISORY  WRITE 1234 fd:01:131075 0 EOF\n", dev, ino)
    assert not intake.flock_held("1: FLOCK  ADVISORY  WRITE 1234 fd:02:131074 0 EOF\n", dev, ino)
    assert not intake.flock_held("", dev, ino)


@pytest.mark.usefixtures("short_home")
def test_a_stopping_knightd_refuses_a_submission(tmp_path):
    signed = kf.signed_scope(tmp_path)
    with kf.running() as daemon:
        daemon.stopping.set()
        found = kf.ask(kf.submit(signed, kf.calls(2), kf.operator_token()))
        assert refused(found) == ["stopping"] and found["admitted"] == []
        assert daemon.commit.unfinished_engagements() == []


@pytest.mark.usefixtures("short_home")
def test_a_submission_that_arrives_after_the_idle_decision_is_refused_stopping(tmp_path, monkeypatch):
    # serve decides knightd is idle and returns; close has not run yet, so the sockets still take a connection.
    signed = kf.signed_scope(tmp_path)
    monkeypatch.setattr(knightd, "IDLE_SECONDS", 0.2)
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    with kf.running() as daemon:
        assert daemon.serve() == 0
        found = kf.ask(kf.submit(signed, kf.calls(2), kf.operator_token()))
        assert refused(found) == ["stopping"] and found["admitted"] == []
        assert daemon.commit.unfinished_engagements() == []


def _release(fifo: Path) -> None:
    """Open the FIFO (first in, first out special file) for writing and close it, so a reader waiting on it reads an
    end of file; nothing happens when no reader waits."""
    try:
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return
    os.close(fd)


def _not_a_file_of_this_user(kind: str, folder: Path, monkeypatch) -> tuple[Path, Path]:
    """A scope and its key, the scope a FIFO, a symlink, a file of another owner, or past knightd's size cap."""
    good = kf.signed_scope(folder / "good")
    if kind == "fifo":
        fifo = folder / "lab.yaml"
        os.mkfifo(fifo, 0o600)
        shutil.copy(scope.signature_path(good[0]), scope.signature_path(fifo))
        return fifo, good[1]
    if kind == "symlink":
        link = folder / "lab.yaml"
        link.symlink_to(good[0])
        shutil.copy(scope.signature_path(good[0]), scope.signature_path(link))
        return link, good[1]
    if kind == "oversize":
        # Comment lines leave the signed document as it was, so only the size is wrong: 300,000 bytes of them.
        with good[0].open("a", encoding="utf-8") as out:
            out.write("# padding\n" * 30_000)
        return good
    theirs = os.stat(good[0])
    real_lstat, real_fstat = os.lstat, os.fstat

    def other_owner(found: os.stat_result) -> os.stat_result:
        if (found.st_dev, found.st_ino) != (theirs.st_dev, theirs.st_ino):
            return found
        fields = list(found[:10])
        fields[4] = os.geteuid() + 1
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", lambda path, *a, **k: other_owner(real_lstat(path, *a, **k)))
    monkeypatch.setattr(os, "fstat", lambda fd: other_owner(real_fstat(fd)))
    return good


@pytest.mark.parametrize("kind", ["fifo", "symlink", "other_owner", "oversize"])
@pytest.mark.usefixtures("short_home")
def test_a_scope_that_is_not_a_regular_file_of_this_user_within_the_cap_is_refused_quickly(kind, tmp_path, monkeypatch):
    (tmp_path / "good").mkdir()
    signed = _not_a_file_of_this_user(kind, tmp_path, monkeypatch)
    # Whatever is admitted runs nothing.
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("refused", dict(c), reasons=["stub"]))
    with kf.running():
        try:
            began = time.monotonic()
            found = kf.ask(kf.submit(signed, kf.calls(2), kf.operator_token()), timeout=10)
            assert refused(found) == ["file_refused"] and found["admitted"] == []
            assert time.monotonic() - began < 5
            # The intake still answers.
            assert refused(kf.ask(kf.submit(signed, [], kf.operator_token()), timeout=10)) != []
        finally:
            _release(tmp_path / "lab.yaml")


@pytest.mark.usefixtures("short_home")
def test_a_client_that_is_not_the_operator_reads_fixed_text_and_the_detail_goes_to_the_log(tmp_path, capsys):
    # A file of the user's that is not YAML: the parser's error quotes the line it stopped at.
    secret = tmp_path / "secret.yaml"
    secret.write_text('secret = "hunter2": : x\n', encoding="utf-8")
    probe = kf.submit((secret, kf.signed_scope(tmp_path)[1]), kf.calls(2), None)
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = kf.ask({**probe, "token": loop})
        assert refused(found) == ["scope_invalid"] and found["admitted"] == []
        assert "hunter2" not in json.dumps(found) and str(secret) not in json.dumps(found)
        assert found["refused"][0]["reason"] == intake.FIXED_TEXT["scope_invalid"] + intake.LOG_NOTE
        # Every code admission or the intake can answer has its fixed text.
        assert not set(CODES) - set(intake.FIXED_TEXT)
        # The operator still reads the detail in the answer.
        found = kf.ask({**probe, "token": kf.operator_token()})
        assert refused(found) == ["scope_invalid"] and "hunter2" in found["refused"][0]["reason"]
    # The loop's refusal is in knightd's log, run/knightd.log, with its detail.
    logged = [line for line in capsys.readouterr().err.splitlines() if "loop client" in line]
    assert len(logged) == 1 and "scope_invalid" in logged[0] and "hunter2" in logged[0]



@pytest.mark.usefixtures("short_home")
def test_a_client_that_is_not_the_operator_reads_a_file_refusal_as_scope_invalid(tmp_path, capsys):
    # A folder where the scope should be: the operator reads file_refused, and a loop client reads scope_invalid, so
    # its code tells it nothing of what is at a path, its type or its owner.
    folder = tmp_path / "a-folder.yaml"
    folder.mkdir()
    probe = kf.submit((folder, kf.signed_scope(tmp_path)[1]), kf.calls(2), None)
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = kf.ask({**probe, "token": loop})
        assert refused(found) == ["scope_invalid"] and found["admitted"] == []
        assert found["refused"][0]["reason"] == intake.FIXED_TEXT["scope_invalid"] + intake.LOG_NOTE
        assert str(folder) not in json.dumps(found)
        found = kf.ask({**probe, "token": kf.operator_token()})
        assert refused(found) == ["file_refused"] and str(folder) in found["refused"][0]["reason"]
    # knightd's log keeps the code the loop's submission was refused with.
    logged = [line for line in capsys.readouterr().err.splitlines() if "loop client" in line]
    assert len(logged) == 1 and "file_refused" in logged[0] and str(folder) in logged[0]


@pytest.mark.usefixtures("short_home")
def test_a_loop_client_that_sends_interactive_reads_the_fixed_text_of_class_not_allowed(tmp_path, capsys):
    probe = kf.submit(kf.signed_scope(tmp_path), kf.calls(2), None, interactive=True)
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = kf.ask({**probe, "token": loop})
        assert refused(found) == [admission.CLASS_NOT_ALLOWED] and found["admitted"] == []
        assert found["refused"][0]["reason"] == intake.FIXED_TEXT[admission.CLASS_NOT_ALLOWED] + intake.LOG_NOTE
    # knightd's log keeps admission's own reason for the loop's refusal.
    logged = [line for line in capsys.readouterr().err.splitlines() if "loop client" in line]
    assert len(logged) == 1 and "class_not_allowed" in logged[0]


# Every refusal code a submission can be answered with.
CODES = ("bad_request", "request_too_many", "rootful_not_allowed", "path_not_absolute", "shape", "needs_reader",
         "closed", "halted", "window_closed", "file_refused", "scope_unrecorded", "scope_invalid", "config_invalid",
         "queue_cap", "chain_unwritten", "wrong_socket", "stopping", "knightd_error", "verb_not_allowed",
         "class_not_allowed")


# --- A peer that cannot be read, the xucred knightd reads, and what the client sends to -------


@pytest.mark.parametrize("error", [tokens.TokenError("the drill's peer cannot be read"),
                                   OSError("the drill's peer cannot be read")])
@pytest.mark.usefixtures("short_home")
def test_a_peer_that_cannot_be_read_is_refused_before_a_byte_is_read(monkeypatch, error):
    read: list[int] = []
    real = intake.receive
    monkeypatch.setattr(intake, "receive", lambda *a, **k: read.append(1) or real(*a, **k))

    def unreadable(sock):
        raise error

    monkeypatch.setattr(tokens, "peer", unreadable)
    with kf.running() as daemon:
        with kf.connected() as sock:
            found = kf.answer(sock)
        assert refused(found) == ["peer"] and "the drill's peer cannot be read" in found["refused"][0]["reason"]
        assert daemon.commit.unfinished_engagements() == []
    assert read == []


class Credentials:
    """A socket whose kernel answers LOCAL_PEERCRED with `cred` and LOCAL_PEERPID with `pid`, as macOS does."""

    def __init__(self, cred: bytes, pid: int) -> None:
        self.cred = cred
        self.pid = pid
        self.asked: list[tuple[int, int, int]] = []

    def getsockopt(self, level: int, option: int, size: int) -> bytes:
        self.asked.append((level, option, size))
        return self.cred if option == tokens.LOCAL_PEERCRED else struct.pack("=i", self.pid)


def xucred(version: int, uid: int) -> bytes:
    """A whole struct xucred: its version, its uid, one group, and room for the rest of its 16 groups."""
    head = tokens.XUCRED.pack(version, uid, 1)
    return head + bytes(tokens.XUCRED_SIZE - len(head))


def test_the_peer_on_macos_is_the_uid_and_the_version_the_xucred_holds(monkeypatch):
    monkeypatch.setattr(tokens.sys, "platform", "darwin")
    other = os.geteuid() + 1
    sock = Credentials(xucred(tokens.XUCRED_VERSION, other), 4242)
    assert tokens.peer(sock) == (other, 4242)  # type: ignore[arg-type]
    assert sock.asked == [(tokens.SOL_LOCAL, tokens.LOCAL_PEERCRED, tokens.XUCRED_SIZE),
                          (tokens.SOL_LOCAL, tokens.LOCAL_PEERPID, 4)]
    with pytest.raises(tokens.TokenError, match="xucred version 1"):
        tokens.peer(Credentials(xucred(1, os.geteuid()), 4242))  # type: ignore[arg-type]
    with pytest.raises(tokens.TokenError, match="8 bytes"):
        tokens.peer(Credentials(xucred(tokens.XUCRED_VERSION, os.geteuid())[:8], 4242))  # type: ignore[arg-type]


@pytest.mark.usefixtures("short_home")
def test_the_client_sends_nothing_to_a_server_of_another_user_with_the_right_pid(monkeypatch):
    folder = knightd.run_dir()
    held = knightd.lock(folder)
    token = tokens.Tokens(1, folder)
    places = [folder / intake.INTAKE_SOCKET]
    bound = list(zip(intake.bind_sockets(places), places, strict=True))
    listener = bound[0][0]
    try:
        monkeypatch.setattr(intake, "HUNG_SECONDS", 0.5)
        # The pid is the lock holder's, this process; the user is another.
        monkeypatch.setattr(tokens, "peer", lambda sock: (os.geteuid() + 1, os.getpid()))
        with pytest.raises(intake.ClientError, match=f"user id {os.geteuid() + 1}.*nothing was sent"):
            intake.Client(folder).ask(intake.INTAKE_SOCKET, {"verb": "submit", "calls": []}, operator=True)
        listener.settimeout(5)
        conn, _ = listener.accept()
        try:
            conn.settimeout(5)
            assert conn.recv(1 << 16) == b""
        finally:
            conn.close()
    finally:
        intake.close_sockets(bound)
        token.forget()
        held.release()


@pytest.mark.usefixtures("short_home")
def test_the_client_reads_no_operator_token_other_users_can_read():
    folder = knightd.run_dir()
    token = tokens.Tokens(1, folder)
    try:
        client = intake.Client(folder)
        assert client.operator_token() == token.operator
        os.chmod(folder / tokens.TOKEN_FILE, 0o640)
        with pytest.raises(intake.ClientError, match="only this user can read"):
            client.operator_token()
        os.chmod(folder / tokens.TOKEN_FILE, 0o604)
        with pytest.raises(intake.ClientError, match="only this user can read"):
            client.operator_token()
    finally:
        token.forget()


@pytest.mark.usefixtures("short_home")
@pytest.mark.parametrize("which", ["intake", "control"])
def test_a_connection_thread_that_cannot_start_releases_its_slot_and_the_next_connection_is_answered(
        which, monkeypatch, capsys):
    # One slot, so a slot the failed connection kept would leave the next connection waiting for good.
    monkeypatch.setattr(intake, "MAX_CONNECTIONS", 1)
    name = f"{intake.THREAD if which == 'intake' else control.THREAD}-connection"
    path = kf.intake_path() if which == "intake" else kf.control_path()
    real = threading.Thread.start
    failed: list[str] = []

    def start(self):
        # thread.start() raises RuntimeError once the process holds as many threads as it may.
        if self.name == name and not failed:
            failed.append(self.name)
            raise RuntimeError("can't start new thread")
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with kf.running() as daemon:
        server = daemon.intake if which == "intake" else daemon.control
        with kf.connected(path, timeout=5) as sock:
            # The connection is closed unanswered.
            assert sock.recv(1) == b""
        assert failed == [name]
        assert server.active == 0
        with kf.connected(path, timeout=5) as sock:
            sock.sendall(struct.pack(">I", 3) + b"{x}")
            assert refused(kf.answer(sock)) == ["bad_request"]
        # The connection thread gives its place back after it has answered, so the count is waited for.
        wait_for(lambda: server.active == 0, what="the answered connection to give its place back")
    lines = [line for line in capsys.readouterr().err.splitlines() if "could not start a thread" in line]
    assert len(lines) == 1 and f"{server.thread_name} could not start" in lines[0]
