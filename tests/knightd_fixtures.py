"""What the knightd tests share: a short Knight home, a knightd run in this process, a test client and a signed scope.

A socket path takes at most 103 bytes on macOS, and pytest's temporary folders there can pass that, so a test that
binds knightd's sockets runs under `short_home`: a folder `tempfile.mkdtemp(prefix="kh", dir="/tmp")` makes, named
as the Knight home for the test alone and removed after it. It is the one place outside the test's own temporary
folders a knightd test writes. The queue's Time Machine exclusion is pointed at None there too, as in
tests/test_queuestore.py.

`running()` starts a knightd in this process and always stops it, so its threads, its sockets and its lock end with
the block. The client here speaks the wire format itself (a 4-byte big-endian length, then JSON) so a test reads
what knightd answers, not what knightd's own code would make of it; every socket it opens is closed before it returns.

A test module imports `short_home` and asks for it with `pytest.mark.usefixtures("short_home")`.
"""

from __future__ import annotations

import json
import shutil
import socket
import struct
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from knight import control, keystore, knightd, passkey, paths, queuestore, scope, signer

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ENGAGEMENT = "lab-001"


@pytest.fixture
def short_home(monkeypatch):
    folder = Path(tempfile.mkdtemp(prefix="kh", dir="/tmp"))
    monkeypatch.setenv("KNIGHT_HOME", str(folder))
    monkeypatch.setattr(queuestore, "TMUTIL", None)
    try:
        yield folder
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@contextmanager
def running() -> Iterator[knightd.Daemon]:
    """A knightd started in this process on the test's home, closed when the block ends however it ends."""
    daemon = knightd.start()
    try:
        yield daemon
    finally:
        daemon.close()


def intake_path() -> Path:
    return paths.home() / "run" / "knightd.sock"


def control_path() -> Path:
    return paths.home() / "run" / "control.sock"


def operator_token() -> str:
    return (paths.home() / "run" / "operator.token").read_text(encoding="ascii").strip()


def frame(request: Any) -> bytes:
    body = json.dumps(request).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def receive(sock: socket.socket, size: int) -> bytes:
    got = bytearray()
    while len(got) < size:
        chunk = sock.recv(size - len(got))
        if not chunk:
            raise ConnectionError(f"the server closed the connection after {len(got)} of {size} bytes")
        got += chunk
    return bytes(got)


def answer(sock: socket.socket) -> dict[str, Any]:
    (size,) = struct.unpack(">I", receive(sock, 4))
    found = json.loads(receive(sock, size))
    assert isinstance(found, dict)
    return found


@contextmanager
def connected(path: Path | None = None, timeout: float = 30) -> Iterator[socket.socket]:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(str(path or intake_path()))
        yield sock
    finally:
        sock.close()


def ask(request: Any, path: Path | None = None, timeout: float = 30) -> dict[str, Any]:
    """Send one request to knightd and return its answer."""
    with connected(path, timeout) as sock:
        sock.sendall(frame(request))
        return answer(sock)


def signed_scope(folder: Path) -> tuple[Path, Path]:
    """The lab scope signed with a throwaway key made in `folder`, as tests/test_dispatch.py `signed` does, and the
    engagement's evidence key made under it (`evidence_key`), as a first foreground run would."""
    path = folder / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    evidence_key(path, public)
    return path, public


def evidence_key(path: Path, public: Path) -> None:
    """Make the evidence key of the engagement the scope at `path` names, under file custody, as `knight run` makes
    it before a first call: knightd never makes one, and admission refuses an engagement with none."""
    verified = scope.verify(path, public, read_only=True)
    keystore.ensure(verified["engagement"], scope=verified)


def unpinned_passkey_scope(folder: Path) -> tuple[Path, Path]:
    """The lab scope with one passkey approver, signed with the key file and the passkey, and its pin dropped since, as
    for a scope signed on another machine: the next verify that writes pins it, and a read only one refuses it."""
    from softauth import SoftAuthenticator

    auth = SoftAuthenticator()
    path = folder / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.add_approver(path, auth.approver("laptop"))
    scope.sign(path, private, auth.signer())
    passkey.write_pin(ENGAGEMENT, [])
    return path, public


def calls(count: int, engagement: str = ENGAGEMENT) -> list[dict[str, Any]]:
    """`count` scan calls on the lab, ranked in order, spread over seven targets."""
    return [{"engagement": engagement, "run_id": "r1", "lane": "scout", "tool": "nmap", "target": f"h{i % 7}.lab.test",
             "rank": i + 1} for i in range(count)]


def scheduler_slots(count: int) -> None:
    """Give the test home's knight.toml `[scheduler] slots = count`, read when the next knightd starts."""
    paths.private_dir(paths.home())
    (paths.home() / "knight.toml").write_text(f"[scheduler]\nslots = {count}\n", encoding="utf-8")


def submit(signed: tuple[Path, Path], batch: list[dict[str, Any]], token: str | None, **more: Any) -> dict[str, Any]:
    """A submit request for `batch` under the signed scope."""
    request: dict[str, Any] = {"verb": "submit", "scope": str(signed[0]), "pub": str(signed[1]), "calls": batch, **more}
    if token is not None:
        request["token"] = token
    return request


def passkey_scope(folder: Path, auth: Any) -> tuple[Path, Path]:
    """The lab scope with one passkey approver, `auth`'s "laptop", signed with the key file and the passkey, verified
    once as a foreground command verifies it (so its approvers are pinned and its policy recorded), and the
    engagement's evidence key made under it. Its `approval_signers` are the default, so the key file alone signs
    nothing it covers."""
    path = folder / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.add_approver(path, auth.approver("laptop"))
    scope.sign(path, private, auth.signer())
    scope.verify(path, public)
    evidence_key(path, public)
    return path, public


def died_holding(signed: tuple[Path, Path], count: int = 3, taken: int = 1,
                 engagement: str = ENGAGEMENT) -> list[str]:
    """Leave the queue as a knightd that died holding calls leaves it: `count` calls admitted through a knightd in this
    process that runs none of them, that knightd stopped and its pause flag taken away, then the first `taken` of them
    leased under its epoch. The next knightd settles those, so its restart is a crash. Return the call ids."""
    with running() as daemon:
        paused = ask({"verb": "pause", "token": operator_token(), "engagement": engagement}, control_path())
        assert paused["refused"] == []
        found = ask(submit(signed, calls(count, engagement), operator_token(), workers=1))
        assert found["refused"] == [] and len(found["admitted"]) == count
        epoch = daemon.epoch
    assert control.clear_pause(engagement)
    ids = list(found["admitted"])
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        for call_id in ids[:taken]:
            assert store.lease(call_id, epoch)
    finally:
        store.close()
    return ids


def now_stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def continue_request(signed: tuple[Path, Path], statement: bytes, engagement: str = ENGAGEMENT,
                     key: Path | None = None, passkey_signer: Callable[..., Any] | None = None) -> dict[str, Any]:
    """A continue with presence `signed`: `statement` signed as a continue by the operator's signer pair (the scope's
    `op.key` unless `key` names another), the format 2 document whole, with an assertion from `passkey_signer` over
    the same bytes when one is given, and the scope and public key it checks against."""
    private = key or signed[1].with_name("op.key")
    document = signer.sign("continue", statement, scope.private_pair(private))
    request: dict[str, Any] = {"verb": "continue", "token": operator_token(), "engagement": engagement,
                               "presence": "signed", "statement": statement.decode("utf-8"),
                               "signature": document, "scope": str(signed[0]),
                               "pub": str(signed[1])}
    if passkey_signer is not None:
        verified = scope.verify(signed[0], signed[1], read_only=True)
        request["passkey"] = passkey_signer(statement, passkey.approvers(verified),
                                            f"continue {engagement} after a crash")
    return request


def signed_continue(signed: tuple[Path, Path], engagement: str = ENGAGEMENT, key: Path | None = None,
                    passkey_signer: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Continue `engagement` after a crash as knight continue does: a continue at the terminal is refused
    `passkey_required` naming the crash entry and knightd's epoch, the statement naming both is signed as knight
    resume signs one (`continue_request`), and the signed continue is sent. Return knightd's answer to it."""
    asked = ask({"verb": "continue", "token": operator_token(), "engagement": engagement, "presence": "terminal"},
                control_path())
    assert [r["reason_code"] for r in asked["refused"]] == ["passkey_required"], asked
    operator = scope.verify(signed[0], signed[1], read_only=True).get("operator")
    statement = control.continue_statement(engagement, operator, asked["crash_entry"], asked["epoch"], now_stamp())
    return ask(continue_request(signed, statement, engagement, key, passkey_signer), control_path())
