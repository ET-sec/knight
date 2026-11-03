"""knightd's sockets and its intake: where a client submits calls, and who may.

knightd listens on two Unix sockets in its run folder: `run/knightd.sock`, the intake, where calls are submitted, and
`run/control.sock`, which pauses and continues an engagement (control.py). `bind_sockets` binds them under
`os.umask(0o177)`, so each is created owner-only, then checks each is a socket this user owns at mode 0600. knightd
binds them on its main thread before any other thread of its starts, since the umask belongs to the whole process. A
socket path takes at most `SOCKET_PATH_MAX` bytes on macOS, and a longer one refuses to start, naming the limit.

The intake takes at most `MAX_CONNECTIONS` connections at once and one request on each. For each it reads the peer
from the kernel first (`tokens.peer`); a peer that is not this user is refused `peer` before a byte of its request is
read. A request is a frame: a 4-byte big-endian length, then that many bytes of JSON. A length past `MAX_FRAME` is
refused `request_too_large` before a byte of the body is read, and a frame that is not a JSON object `bad_request`.
Then the token, the verb and presence go through `Tokens.check`, and only `submit` is served here: any other verb a
client may ask is refused `wrong_socket`. A submission goes to `admission.submit`, which refuses more than 10,000
calls before it checks one.

Every answer has the same three fields as admission's: `{"admitted": [...], "sub_id": ..., "refused": [...]}`; a
refusal the intake makes itself has `index` None.
"""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from knight import admission, tokens
from knight.commitsvc import CommitService

INTAKE_SOCKET = "knightd.sock"
CONTROL_SOCKET = "control.sock"
SOCKET_PATH_MAX = 103
SOCKET_UMASK = 0o177
MAX_FRAME = 16 * 1024 * 1024
MAX_CONNECTIONS = 8
HEADER = struct.Struct(">I")
# How long a client may take to send its request, and to take its answer.
READ_SECONDS: float = 30
POLL_SECONDS: float = 0.25
THREAD = "knightd-intake"
# What a request carries for the intake alone; the rest is the submission.
ENVELOPE = ("verb", "token", "presence")


class IntakeError(Exception):
    pass


def refusal(code: str, reason: str) -> dict[str, Any]:
    return {"admitted": [], "sub_id": None, "refused": [{"index": None, "reason_code": code, "reason": reason}]}


def _check_length(path: Path) -> None:
    size = len(os.fsencode(str(path)))
    if size > SOCKET_PATH_MAX:
        raise IntakeError(f"the socket path {path} is {size} bytes, and a Unix socket path takes at most "
                          f"{SOCKET_PATH_MAX} bytes; set KNIGHT_HOME to a shorter folder")


def _clear(path: Path) -> None:
    """Take away a socket an earlier knightd of this user left; the caller holds the lock, so none listens there."""
    try:
        found = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(found.st_mode) or found.st_uid != os.geteuid():
        raise IntakeError(f"{path} is not a socket this user owns; knightd binds its socket there only once it is gone")
    path.unlink()


def _owner_only(path: Path) -> None:
    found = os.lstat(path)
    if not stat.S_ISSOCK(found.st_mode) or found.st_uid != os.geteuid() or stat.S_IMODE(found.st_mode) != 0o600:
        raise IntakeError(f"{path} was bound as mode {stat.S_IMODE(found.st_mode):o} owned by user id {found.st_uid}, "
                          f"and knightd listens only on a socket at mode 600 owned by {os.geteuid()}")


def bind_sockets(targets: Sequence[Path]) -> list[socket.socket]:
    """Bind and listen on each path in `targets`, owner-only; raise IntakeError, with none left bound, when one cannot."""
    for path in targets:
        _check_length(path)
    bound: list[tuple[socket.socket, Path]] = []
    try:
        for path in targets:
            _clear(path)
        old = os.umask(SOCKET_UMASK)
        try:
            for path in targets:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                bound.append((sock, path))
                sock.bind(str(path))
                sock.listen(MAX_CONNECTIONS)
        finally:
            os.umask(old)
        for _, path in bound:
            _owner_only(path)
    except BaseException:
        close_sockets(bound)
        raise
    return [sock for sock, _ in bound]


def close_sockets(bound: Sequence[tuple[socket.socket, Path]]) -> None:
    """Close each socket and take its path away, when the path is still a socket this user owns."""
    for sock, path in bound:
        sock.close()
        try:
            found = os.lstat(path)
            if stat.S_ISSOCK(found.st_mode) and found.st_uid == os.geteuid():
                path.unlink()
        except OSError:
            pass


def receive(conn: socket.socket, size: int, stop: threading.Event | None = None) -> bytes:
    """Exactly `size` bytes from `conn`; raise IntakeError when the client stops sending, takes too long or knightd stops."""
    deadline = time.monotonic() + READ_SECONDS
    got = bytearray()
    while len(got) < size:
        if (stop is not None and stop.is_set()) or time.monotonic() > deadline:
            raise IntakeError(f"the request stopped after {len(got)} of {size} bytes")
        try:
            chunk = conn.recv(min(size - len(got), 1 << 20))
        except TimeoutError:
            continue
        if not chunk:
            raise IntakeError(f"the client closed the connection after {len(got)} of {size} bytes")
        got += chunk
    return bytes(got)


def read_frame(conn: socket.socket, stop: threading.Event | None = None) -> Any:
    """The JSON of one frame; raise tokens.Refused for a frame too large or not JSON, before reading a body too large."""
    (size,) = HEADER.unpack(receive(conn, HEADER.size, stop))
    if size > MAX_FRAME:
        raise tokens.Refused("request_too_large", f"a request is at most {MAX_FRAME} bytes, and this one says it is {size}")
    body = receive(conn, size, stop)
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise tokens.Refused("bad_request", f"the request is not JSON: {exc}") from None


def write_frame(conn: socket.socket, doc: dict[str, Any]) -> None:
    body = json.dumps(doc, sort_keys=True).encode("utf-8")
    conn.settimeout(READ_SECONDS)
    conn.sendall(HEADER.pack(len(body)) + body)


class Intake:
    """The intake socket's server: one thread accepting, one per open connection, at most MAX_CONNECTIONS of those.

    control.py's server is one of these with its own threads, its own slots and its own answers (`respond`)."""

    thread_name = THREAD

    def __init__(self, listener: socket.socket, path: Path, held: tokens.Tokens, commit: CommitService) -> None:
        self.listener = listener
        self.path = path
        self.tokens = held
        self.commit = commit
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._lock = threading.Lock()
        self._open: set[threading.Thread] = set()
        self._thread: threading.Thread | None = None

    @property
    def active(self) -> int:
        """Open connections; knightd is idle only at 0."""
        with self._lock:
            return len(self._open)

    def start(self) -> None:
        self.listener.settimeout(POLL_SECONDS)
        self._thread = threading.Thread(target=self._accept, name=self.thread_name)
        self._thread.start()

    def stop(self) -> None:
        """Stop accepting, let each open connection end, then close the socket and take its path away."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        with self._lock:
            open_now = list(self._open)
        for thread in open_now:
            thread.join()
        close_sockets([(self.listener, self.path)])

    def _accept(self) -> None:
        while not self._stop.is_set():
            if not self._slots.acquire(timeout=POLL_SECONDS):
                continue
            try:
                conn, _ = self.listener.accept()
            except (TimeoutError, OSError):
                self._slots.release()
                continue
            thread = threading.Thread(target=self._serve, args=(conn,), name=f"{self.thread_name}-connection")
            with self._lock:
                self._open.add(thread)
            thread.start()

    def _serve(self, conn: socket.socket) -> None:
        then: Callable[[], None] | None = None
        try:
            try:
                conn.settimeout(POLL_SECONDS)
                answer, then = self.respond(conn)
                write_frame(conn, answer)
            except (IntakeError, OSError):
                # The client went, or took too long; there is no one to answer.
                pass
            finally:
                conn.close()
            # What the request still has to do once it is answered, such as a pause's chain entry. The connection
            # counts as open until it is done, so stopping knightd waits for it.
            if then is not None:
                then()
        finally:
            with self._lock:
                self._open.discard(threading.current_thread())
            self._slots.release()

    def respond(self, conn: socket.socket) -> tuple[dict[str, Any], Callable[[], None] | None]:
        """The answer to the one request on `conn`, and what to do once it is sent; the intake has nothing more to do."""
        return self.handle(conn), None

    def read_request(self, conn: socket.socket) -> tuple[str, int, dict[str, Any]]:
        """The client's kind, its pid and its request, read in the order: peer, frame, token, verb, presence; raise
        tokens.Refused at the first that fails, and IntakeError when the client stops sending."""
        try:
            uid, pid = tokens.peer(conn)
        except (tokens.TokenError, OSError) as exc:
            raise tokens.Refused("peer", f"the connection's peer could not be read: {exc}") from None
        if uid != os.geteuid():
            raise tokens.Refused("peer", f"the connection comes from user id {uid}, and knightd takes connections only "
                                 f"from user id {os.geteuid()}")
        request = read_frame(conn, self._stop)
        if not isinstance(request, dict):
            raise tokens.Refused("bad_request", "a request is a JSON object")
        kind = self.tokens.check(request.get("token"), request.get("verb"), request.get("presence"))
        return kind, pid, request

    def handle(self, conn: socket.socket) -> dict[str, Any]:
        """The answer to the one request on `conn`: the request read (`read_request`), then admission."""
        try:
            kind, pid, request = self.read_request(conn)
        except tokens.Refused as exc:
            return refusal(exc.code, exc.reason)
        if request["verb"] != "submit":
            return refusal("wrong_socket", f"{request['verb']} is asked on {CONTROL_SOCKET}; {INTAKE_SOCKET} takes "
                           "submissions only")
        submission = {key: value for key, value in request.items() if key not in ENVELOPE}
        try:
            return admission.submit(submission, {"kind": kind, "pid": pid}, self.commit)
        except Exception as exc:  # noqa: BLE001 - the client is answered whatever went wrong inside knightd
            return refusal("knightd_error", f"knightd could not take the submission: {type(exc).__name__}: {exc}")
