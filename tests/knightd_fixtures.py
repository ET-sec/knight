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
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from knight import keystore, knightd, passkey, paths, queuestore, scope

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
