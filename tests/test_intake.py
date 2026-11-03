"""knightd's intake socket: who may connect, and how much a request may be.

The run folder and both sockets, `run/knightd.sock` and `run/control.sock`, are owner-only, and a socket path past
the 103 bytes macOS allows refuses to start. Each connection's peer is read from the kernel; another user is refused
before a byte of its request is read. A frame is a 4-byte big-endian length and then JSON: a length past 16 MiB
(mebibytes) is refused before its body is read, and a request of more than 10,000 calls before any call is checked.

Every knightd here runs in this process under a short home and is stopped in its test; every client socket is closed
before its test returns.
"""

from __future__ import annotations

import os
import socket
import stat
import struct
from pathlib import Path

import pytest

import knightd_fixtures as kf
from knight import admission, intake, knightd, paths, queuestore, tokens
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")


def refused(answer: dict) -> list[str]:
    return [r["reason_code"] for r in answer["refused"]]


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
