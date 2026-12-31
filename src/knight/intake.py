"""knightd's sockets and its intake: where a client submits calls, and who may.

knightd listens on two Unix sockets in its run folder: `run/knightd.sock`, the intake, where calls are submitted, and
`run/control.sock`, which pauses and continues an engagement (control.py). `bind_sockets` binds them under
`os.umask(0o177)`, so each is created owner-only, then checks each is a socket this user owns at mode 0600. knightd
binds them on its main thread before any other thread of its starts, since the umask belongs to the whole process. A
socket path takes at most `SOCKET_PATH_MAX` bytes on macOS, and a longer one refuses to start, naming the limit.

The intake takes at most `MAX_CONNECTIONS` connections at once and one request on each, each served on a thread of
its own. When the process can start no thread for one (thread.start() raises RuntimeError at its thread limit), that
connection is closed unanswered, its slot is given back, run/knightd.log names the failure in one line, and the next
connection is taken as before. For each connection it reads the peer
from the kernel first (`tokens.peer`); a peer that is not this user is refused `peer` before a byte of its request is
read. A request is a frame: a 4-byte big-endian length, then that many bytes of JSON. A length past `MAX_FRAME` is
refused `request_too_large` before a byte of the body is read, and a frame that is not a JSON object `bad_request`.
Then the token, the verb and presence go through `Tokens.check`, and only `submit` is served here: any other verb a
client may ask is refused `wrong_socket`. A submission goes to `admission.submit`, which refuses more than 10,000
calls before it checks one.

Once knightd is stopping (`stopping`, its stop event), a submission is refused `stopping` before it is read further,
so no call is admitted that the stopping pump would leave behind. Each accepted connection is counted (`accepted`),
so knightd's idle clock starts again at a client served whole between two of its polls.

Every answer has the same three fields as admission's: `{"admitted": [...], "sub_id": ..., "refused": [...]}`; a
refusal the intake makes itself has `index` None. Once the token names a client that is not the operator, each
refusal it is answered with carries the fixed text of its code (`FIXED_TEXT`, `for_client`), on this socket and on
the control socket: a refusal's detail can quote a line of a file the client named, such as the line a scope stopped
parsing at, so the detail goes to knightd's log, run/knightd.log, and only the operator reads it in the answer. Such
a client reads a `file_refused` as `scope_invalid` (`CLIENT_CODE`), since that code alone would tell it whether a
file is at a path, its type and its owner; the operator and the log keep `file_refused`. A
refusal made before the token is read quotes nothing but the request and knightd's own limits, and keeps its text.

`Client` is the other end, for the `knight` command. It finds knightd by its lock: `run/knightd.pid` locked by a
process means knightd runs, and the file names its pid. It asks who holds that lock without taking it (`locked`):
`fcntl` F_GETLK on macOS, which sees a `flock` lock, and the kernel's lock table, `/proc/locks`, on Linux, where it
does not. So a client never holds a lock a starting knightd wants. /proc/locks is read a page at a time, and a lock
dropped earlier in the table between two of those reads moves the later lines back, so one read can leave out a lock
that is held. A client reads it up to `PROC_LOCKS_READS` times, and any read that shows the lock answers held. When
none does, the lock file has the last word: knightd writes its pid, its start time and the device and inode numbers
of the file it locked there only once it holds the lock, and empties the file under the lock before it lets the lock
go. So a file that names its own device and inode, as the client's open file has them, and a live process, not a
zombie, with the start ticks that process has (`linux_process`, which knightd reads on Linux too) names the holder,
and `Client.from_file` says the answer came from there. A copy of the file, as a copied Knight home holds, is another
inode and names no one, and the ticks count from boot, so no step of the wall clock moves them. On each connection
it reads the server's peer first (`tokens.peer`), and sends nothing, the operator token least of all, unless the
server is this user and the very process the lock file names. When the lock is held and a socket takes no connection or gives no
answer for `HUNG_SECONDS`, it says knightd hung, since `knight halt` still works without knightd. It reads the
operator token only from `run/operator.token`, and only once the server is checked.
"""

from __future__ import annotations

import fcntl
import json
import os
import socket
import stat
import struct
import sys
import threading
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from knight import admission, paths, tokens
from knight.commitsvc import CommitService
from knight.output import terminal as t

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
# knightd's lock file in the run folder (knightd.py `PID_FILE`), which a client reads to find it.
PID_FILE = "knightd.pid"
# macOS's struct flock: l_start, l_len (off_t), l_pid (pid_t), l_type, l_whence (short).
DARWIN_FLOCK = struct.Struct("qqihh")
PROC_LOCKS = Path("/proc/locks")
# How many times a client reads /proc/locks, in all, before the lock file decides whether the lock is held.
PROC_LOCKS_READS = 3
# The states of /proc/<pid>/stat in which a process has closed its files, and so holds no lock: a zombie, and dead
# (X, and x on Linux 2.6.33 to 3.13).
GONE_STATES = ("Z", "X", "x")
# How long a client waits for knightd to take its connection and answer, before it says knightd hung.
HUNG_SECONDS: float = 2
# How long a client waits for the answer to a submission, which admission checks call by call before it answers.
SUBMIT_SECONDS: float = 120
# How often a client tries a socket again while knightd has not taken the connection.
RETRY_SECONDS: float = 0.05
# What a request carries for the intake alone; the rest is the submission.
ENVELOPE = ("verb", "token", "presence")


class IntakeError(Exception):
    pass


def refusal(code: str, reason: str) -> dict[str, Any]:
    return {"admitted": [], "sub_id": None, "refused": [{"index": None, "reason_code": code, "reason": reason}]}


# The text a client that is not the operator reads for each refusal code; the detail is in knightd's log.
FIXED_TEXT: dict[str, str] = {
    "bad_request": "the request is not one knightd takes",
    "request_too_many": f"a submission holds at most {admission.MAX_CALLS} calls",
    "rootful_not_allowed": "knightd runs no call with allow_rootful; the operator runs it in the foreground",
    "path_not_absolute": "the scope, the public key and the batch approval are sent as absolute paths",
    "shape": "this call is not one knightd takes",
    "needs_reader": "this call replays a finding, maps an origin or reads an artifact or a stored recording from sealed evidence, which knightd cannot read; "
                    "the operator runs it in the foreground",
    "closed": "the engagement is closed and takes no call",
    "halted": "the engagement is halted; the operator lifts a halt with knight resume",
    "window_closed": "the engagement window is not open",
    "file_refused": "a file the submission names is not a regular file of this user within knightd's size cap",
    "scope_unrecorded": "the scope needs passkey state recorded, which knightd never writes; the operator records it "
                        "with knight scope verify",
    "scope_invalid": "the scope does not verify for these calls",
    "config_invalid": "knight.toml does not hold settings knightd can use",
    "queue_cap": "the engagement's queue cap would be passed",
    "chain_unwritten": "the engagement's audit chain could not be written",
    "wrong_socket": "this verb is asked on knightd's other socket",
    "stopping": "knightd is stopping and takes no submission; submit again once it is started",
    "knightd_error": "knightd could not take the submission",
    "verb_not_allowed": "this client may not ask that",
    admission.CLASS_NOT_ALLOWED: "only the operator submits interactive calls; any client may submit background ones",
}
# The code a client that is not the operator reads for a code that would tell it what is at a path: whether a file is
# there, its type and its owner.
CLIENT_CODE: dict[str, str] = {admission.FILE_REFUSED: "scope_invalid"}
# The text for a code FIXED_TEXT does not name.
REFUSED_TEXT = "refused"
LOG_NOTE = "; the operator finds the detail in run/knightd.log"


def for_client(answer: dict[str, Any], kind: str, pid: int) -> dict[str, Any]:
    """`answer` as a client of `kind` reads it. The operator reads it whole. Any other client reads each refusal with
    its code's fixed text, a `file_refused` as `scope_invalid` (CLIENT_CODE), and its code and detail go to knightd's
    log, one line a refusal."""
    found = answer.get("refused")
    if kind == "operator" or not isinstance(found, list) or not found:
        return answer
    for item in found:
        print(f"knightd: refused a {kind} client (pid {pid}): {item.get('reason_code')}: {t(item.get('reason'))}",
              file=sys.stderr)
    fixed = []
    for item in found:
        code = CLIENT_CODE.get(str(item.get("reason_code")), str(item.get("reason_code")))
        fixed.append({**item, "reason_code": code, "reason": FIXED_TEXT.get(code, REFUSED_TEXT) + LOG_NOTE})
    return {**answer, "refused": fixed}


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
    """The JSON of one frame; raise tokens.Refused for a frame too large or not JSON, before reading a body too large.
    The body is read by signer.loads, so a name twice in one object, a continue request's included, is refused as not
    JSON. signer is imported when the first frame is read."""
    from knight import signer

    (size,) = HEADER.unpack(receive(conn, HEADER.size, stop))
    if size > MAX_FRAME:
        raise tokens.Refused("request_too_large", f"a request is at most {MAX_FRAME} bytes, and this one says it is {size}")
    body = receive(conn, size, stop)
    try:
        return signer.loads(body)
    except signer.SignerError as exc:
        raise tokens.Refused("bad_request", f"the request is not JSON: {exc}") from None


def write_frame(conn: socket.socket, doc: dict[str, Any]) -> None:
    body = json.dumps(doc, sort_keys=True).encode("utf-8")
    conn.settimeout(READ_SECONDS)
    conn.sendall(HEADER.pack(len(body)) + body)


class Intake:
    """The intake socket's server: one thread accepting, one per open connection, at most MAX_CONNECTIONS of those.

    control.py's server is one of these with its own threads, its own slots and its own answers (`respond`)."""

    thread_name = THREAD

    def __init__(self, listener: socket.socket, path: Path, held: tokens.Tokens, commit: CommitService,
                 stopping: threading.Event | None = None) -> None:
        self.listener = listener
        self.path = path
        self.tokens = held
        self.commit = commit
        # knightd's stop event: once it is set, no submission is taken.
        self.stopping = stopping or threading.Event()
        # Connections accepted so far; knightd reads it to tell a client came and went between two polls.
        self.accepted = 0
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
                self.accepted += 1
            try:
                thread.start()
            except RuntimeError as exc:
                # thread.start() raises RuntimeError once the process holds as many threads as it may. Nothing has
                # read the request, so the connection is closed unanswered, its slot given back, and the next one taken.
                with self._lock:
                    self._open.discard(thread)
                conn.close()
                self._slots.release()
                print(f"knightd: warning: {self.thread_name} could not start a thread for a connection ({t(str(exc))}), "
                      "so it was closed unanswered", file=sys.stderr)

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
        """The answer to the one request on `conn`: the request read (`read_request`), then admission, as the client's
        kind reads it (`for_client`)."""
        try:
            kind, pid, request = self.read_request(conn)
        except tokens.Refused as exc:
            return refusal(exc.code, exc.reason)
        return for_client(self.take(kind, pid, request), kind, pid)

    def take(self, kind: str, pid: int, request: dict[str, Any]) -> dict[str, Any]:
        """The answer to a request whose client is known, before `for_client` fits it to the client's kind."""
        if request["verb"] != "submit":
            return refusal("wrong_socket", f"{request['verb']} is asked on {CONTROL_SOCKET}; {INTAKE_SOCKET} takes "
                           "submissions only")
        if self.stopping.is_set():
            return refusal("stopping", "knightd is stopping and takes no submission; submit again once it is started")
        submission = {key: value for key, value in request.items() if key not in ENVELOPE}
        try:
            return admission.submit(submission, {"kind": kind, "pid": pid}, self.commit)
        except Exception as exc:  # noqa: BLE001 - the client is answered whatever went wrong inside knightd
            return refusal("knightd_error", f"knightd could not take the submission: {type(exc).__name__}: {exc}")


class ClientError(Exception):
    pass


class Hung(ClientError):
    """knightd holds its lock and its socket stays silent."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        super().__init__(f"knightd hung (pid {pid}); knight halt still works")


def flock_held(table: str, dev: int, ino: int) -> bool:
    """Whether the kernel's lock table (`/proc/locks`, Linux) holds an `flock` lock on the file at (`dev`, `ino`). A
    line with `->` is a process waiting for a lock, which holds none."""
    key = f"{os.major(dev):02x}:{os.minor(dev):02x}:{ino}"
    for line in table.splitlines():
        fields = line.split()
        if "->" not in fields and len(fields) >= 6 and fields[1] == "FLOCK" and fields[5] == key:
            return True
    return False


def locked(fd: int, found: os.stat_result) -> bool:
    """Whether a process holds an `flock` lock on the open file `fd`, asked without taking a lock."""
    if sys.platform == "darwin":
        asked = DARWIN_FLOCK.pack(0, 0, 0, fcntl.F_WRLCK, os.SEEK_SET)
        answer = fcntl.fcntl(fd, fcntl.F_GETLK, asked)
        return bool(DARWIN_FLOCK.unpack(answer)[3] != fcntl.F_UNLCK)
    if sys.platform.startswith("linux"):
        # One read can leave out a lock that is held (the module docstring says how), so any read that shows it answers.
        for _ in range(PROC_LOCKS_READS):
            if flock_held(PROC_LOCKS.read_text(encoding="ascii", errors="replace"), found.st_dev, found.st_ino):
                return True
        return False
    raise ClientError(f"knightd's lock cannot be read on {sys.platform}; Knight runs on macOS and Linux")


def linux_process(pid: int) -> tuple[str, int] | None:
    """Process `pid`'s state, the letter /proc/<pid>/stat gives, and when it started, in clock ticks after boot, which
    no step of the wall clock moves; None when there is no such process. OSError when the file cannot be read for any
    other reason, and ValueError when it does not parse. Linux only: knightd writes these ticks in its lock file
    (knightd.py `lock`) and reckons its start time in seconds from them (`process_started`)."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    # Field 3 is the state and field 22 the start time in clock ticks after boot, counted after the command name,
    # which may hold spaces.
    fields = text[text.rindex(")") + 2:].split()
    if len(fields) < 20:
        raise ValueError(f"/proc/{pid}/stat has {len(fields)} fields after the command name, not 20 or more")
    return fields[0], int(fields[19])


def _live_holder(raw: bytes, opened: os.stat_result) -> int | None:
    """The pid the lock file `raw` names when it names the device and inode of the file the client opened (`opened`)
    and a process that is alive, is not a zombie and started at the ticks the file says: knightd writes the file only
    once it holds the lock and empties it under the lock before it lets go, so that process holds the lock. None for
    any other file, and for a /proc/<pid>/stat that does not parse; OSError when that file cannot be read."""
    try:
        found = json.loads(raw or b"null")
    except (ValueError, RecursionError):
        return None
    if not isinstance(found, dict):
        return None
    pid, ticks, dev, ino = (found.get(key) for key in ("pid", "ticks", "dev", "ino"))
    # A JSON integer each: True and 1.0 equal 1 in Python, so only the type tells them from it.
    if type(pid) is not int or pid <= 0 or type(ticks) is not int or type(dev) is not int or type(ino) is not int:
        return None
    # A copy of the file, in a copied Knight home, names the inode the original's knightd locked, not this one.
    if (dev, ino) != (opened.st_dev, opened.st_ino):
        return None
    try:
        process = linux_process(pid)
    except (ValueError, IndexError):
        return None
    if process is None or process[0] in GONE_STATES or process[1] != ticks:
        return None
    return pid


def _named_pid(raw: bytes) -> int | None:
    try:
        found = json.loads(raw or b"null")
    except ValueError:
        return None
    pid = found.get("pid") if isinstance(found, dict) else None
    return pid if type(pid) is int and pid > 0 else None


class Client:
    """A client of the knightd of one run folder: it finds knightd by its lock, checks that each socket's server is
    the lock holder, sends one request and reads the answer."""

    def __init__(self, folder: Path) -> None:
        self.folder = Path(folder)
        # Whether the last `holder` answer came from the lock file alone, since /proc/locks did not show the lock.
        self.from_file = False

    def _folder_ready(self) -> bool:
        """False when there is no run folder yet; ClientError when it is not a folder this user alone can write."""
        try:
            found = os.lstat(self.folder)
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid() or paths.shared(self.folder):
            raise ClientError(f"{self.folder} is not a folder only this user can write, so no knightd found there is "
                              "trusted")
        return True

    def holder(self) -> int | None:
        """The pid of the knightd that holds this run folder's lock; None when no process holds it. ClientError when
        the lock file is not one this user owns, or its holder has not written its pid yet. On Linux, when no read of
        /proc/locks shows the lock, the holder is the live process the lock file names with its start ticks, if the
        file names its own device and inode, and `from_file` is set; a read that fails there is a ClientError too.
        The file opens with O_NONBLOCK, so a FIFO (first in, first out special file) at that
        path is refused at once rather than waiting for a writer."""
        self.from_file = False
        if not self._folder_ready():
            return None
        path = self.folder / PID_FILE
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ClientError(f"cannot open knightd's lock file {path}: {exc}") from exc
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid():
                raise ClientError(f"{path} is not a file this user owns")
            try:
                held = locked(fd, found)
            except OSError as exc:
                raise ClientError(f"cannot read who holds knightd's lock {path}: {exc}") from exc
            if not held:
                if not sys.platform.startswith("linux"):
                    return None
                try:
                    named = _live_holder(os.pread(fd, 4096, 0), found)
                except OSError as exc:
                    raise ClientError(f"cannot read whether the process knightd's lock file {path} names holds it: "
                                      f"{exc}") from exc
                self.from_file = named is not None
                return named
            pid = _named_pid(os.pread(fd, 4096, 0))
            if pid is None:
                raise ClientError(f"knightd holds its lock {path} and has not named its pid there yet")
            return pid
        finally:
            os.close(fd)

    def operator_token(self) -> str:
        """This epoch's operator token, from `run/operator.token`, owner-only. The file opens with O_NONBLOCK, as the lock
        file does, so a FIFO (first in, first out special file) at that path is refused at once rather than waiting for
        a writer."""
        path = self.folder / tokens.TOKEN_FILE
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            raise ClientError(f"cannot read the operator token {path}: {exc}") from exc
        try:
            found = os.fstat(fd)
            if not stat.S_ISREG(found.st_mode) or found.st_uid != os.geteuid() or stat.S_IMODE(found.st_mode) & 0o077:
                raise ClientError(f"{path} is not a file only this user can read, so its token is not used")
            raw = os.read(fd, 4 * tokens.TOKEN_BYTES).decode("ascii", "replace").strip()
        finally:
            os.close(fd)
        if len(raw) != 2 * tokens.TOKEN_BYTES or any(c not in "0123456789abcdef" for c in raw):
            raise ClientError(f"{path} does not hold an operator token")
        return raw

    def _connect(self, path: Path, pid: int) -> socket.socket:
        deadline = time.monotonic() + HUNG_SECONDS
        while True:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(max(deadline - time.monotonic(), RETRY_SECONDS))
                sock.connect(str(path))
                return sock
            except OSError:
                sock.close()
                if time.monotonic() >= deadline:
                    raise Hung(pid) from None
            time.sleep(RETRY_SECONDS)

    def _receive(self, sock: socket.socket, size: int, deadline: float, pid: int) -> bytes:
        got = bytearray()
        while len(got) < size:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Hung(pid)
            sock.settimeout(left)
            try:
                chunk = sock.recv(min(size - len(got), 1 << 20))
            except TimeoutError:
                raise Hung(pid) from None
            if not chunk:
                raise ClientError(f"knightd (pid {pid}) closed the connection after {len(got)} of {size} bytes")
            got += chunk
        return bytes(got)

    def ask(self, name: str, request: dict[str, Any], operator: bool = False,
            seconds: float = HUNG_SECONDS) -> dict[str, Any]:
        """Send `request` to the socket `name` of the knightd holding the lock and return its answer, waiting at most
        `seconds` for it. With `operator`, the request carries the operator token, read once the server is checked."""
        pid = self.holder()
        if pid is None:
            raise ClientError("knightd is not running on this Knight home")
        path = self.folder / name
        sock = self._connect(path, pid)
        try:
            try:
                uid, peer_pid = tokens.peer(sock)
            except (tokens.TokenError, OSError) as exc:
                raise ClientError(f"the server on {path} could not be checked ({exc}); nothing was sent") from None
            if uid != os.geteuid() or peer_pid != pid:
                raise ClientError(f"the server on {path} is pid {peer_pid} of user id {uid}, and the lock file "
                                  f"{self.folder / PID_FILE} names pid {pid} of user id {os.geteuid()}; nothing was sent")
            sent = dict(request, token=self.operator_token()) if operator else request
            body = json.dumps(sent, sort_keys=True).encode("utf-8")
            if len(body) > MAX_FRAME:
                raise ClientError(f"a request is at most {MAX_FRAME} bytes, and this one is {len(body)}; nothing was sent")
            deadline = time.monotonic() + seconds
            sock.settimeout(seconds)
            try:
                sock.sendall(HEADER.pack(len(body)) + body)
            except TimeoutError:
                raise Hung(pid) from None
            (size,) = HEADER.unpack(self._receive(sock, HEADER.size, deadline, pid))
            if size > MAX_FRAME:
                raise ClientError(f"knightd (pid {pid}) answered with {size} bytes, past {MAX_FRAME}")
            try:
                answer = json.loads(self._receive(sock, size, deadline, pid))
            except ValueError as exc:
                raise ClientError(f"knightd (pid {pid}) answered with something other than JSON: {exc}") from None
            if not isinstance(answer, dict):
                raise ClientError(f"knightd (pid {pid}) answered with something other than a JSON object")
            return answer
        finally:
            sock.close()
