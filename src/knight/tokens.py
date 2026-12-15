"""knightd's clients and what each may ask: the peer a connection comes from, and the capability token it carries.

Three kinds of client reach knightd. The operator holds a token of 32 random bytes made new each epoch and written to
`$KNIGHT_HOME/run/operator.token`, owner-only. A loop holds a token `Tokens.issue("loop")` gives out, kept in memory
for the epoch only; no command issues one yet. A request with no token is a viewer. A token from an older epoch is
unknown, since each epoch starts a new `Tokens`.

`Tokens.check` reads a request in a fixed order, after the connection's peer has been checked (`peer`): the token
(compared with `hmac.compare_digest`; `token_unknown`), the verb against the kind's set in `VERBS`
(`verb_not_allowed`), presence for a verb in `PRESENCE`, which adds or repeats work (`presence_required`: `"terminal"`
and `"signed"` are taken, and only an operator reaches either; what a signed one must carry is the verb's to check),
and then whether the verb is built yet (`not_built`).

`peer(sock)` asks the kernel who is at the other end of a Unix socket: `LOCAL_PEERCRED` and `LOCAL_PEERPID` on macOS,
`SO_PEERCRED` on Linux. Any other system refuses, so knightd never takes a peer it could not check. Until the
`_knight` user of a later milestone, any code running as the operator's user can read the operator token and do
what the operator can.
"""

from __future__ import annotations

import hmac
import secrets
import socket
import struct
import sys
import threading
from pathlib import Path

from knight import paths

KINDS = ("operator", "loop", "viewer")
VERBS: dict[str, set[str]] = {
    "operator": {"submit", "status", "pause", "continue", "purge", "cancel", "escalate", "dlq_retry"},
    "loop": {"submit", "status", "plan"},
    "viewer": {"status"},
}
# Verbs that add or repeat work, which need the operator at the terminal (design rule 5). purge only takes work away,
# from an engagement already closed, so it needs none.
PRESENCE = {"continue", "escalate", "dlq_retry"}
NOT_BUILT = {"cancel", "escalate", "dlq_retry", "plan"}
# The presence knightd takes: a typed confirmation at the operator's terminal, or a statement the operator signed with
# the key file, and a passkey when the scope asks for one, which a continue after a crash needs (control.py).
TERMINAL = "terminal"
SIGNED = "signed"
PRESENCES = (TERMINAL, SIGNED)
TOKEN_FILE = "operator.token"
TOKEN_BYTES = 32

# macOS's getsockopt level for local sockets (SOL_LOCAL) and its two options, which Python 3.12 does not all name.
SOL_LOCAL = 0
LOCAL_PEERCRED = 0x001
LOCAL_PEERPID = 0x002
# struct xucred: cr_version (u_int), cr_uid (uid_t), cr_ngroups (short), then 16 gid_t; XUCRED_VERSION is 0.
XUCRED = struct.Struct("=IIh")
XUCRED_SIZE = 76
XUCRED_VERSION = 0
# Linux's struct ucred: pid, uid, gid.
UCRED = struct.Struct("=iII")


class TokenError(Exception):
    pass


class Refused(Exception):
    """A request knightd refuses, with its reason code."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


def peer(sock: socket.socket) -> tuple[int, int]:
    """The user id and the process id of the process at the other end of the Unix socket `sock`."""
    if sys.platform == "darwin":
        raw = sock.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, XUCRED_SIZE)
        if len(raw) < XUCRED.size:
            raise TokenError(f"LOCAL_PEERCRED gave {len(raw)} bytes, fewer than an xucred holds")
        version, uid, _ = XUCRED.unpack_from(raw, 0)
        if version != XUCRED_VERSION:
            raise TokenError(f"LOCAL_PEERCRED gave xucred version {version}, and knightd reads version {XUCRED_VERSION}")
        (pid,) = struct.unpack("=i", sock.getsockopt(SOL_LOCAL, LOCAL_PEERPID, 4))
        return int(uid), int(pid)
    if sys.platform.startswith("linux"):
        pid, uid, _ = UCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, UCRED.size))
        return int(uid), int(pid)
    raise TokenError(f"knightd cannot read a socket peer's user on {sys.platform}, so it takes no connection there")


class Tokens:
    """The tokens of one epoch. With a run folder, the operator's token is written there for the operator to read."""

    def __init__(self, epoch: int, folder: Path | None = None) -> None:
        self.epoch = epoch
        self.operator = secrets.token_bytes(TOKEN_BYTES).hex()
        self._loops: list[str] = []
        self._lock = threading.Lock()
        self.path: Path | None = None
        if folder is not None:
            self.path = Path(folder) / TOKEN_FILE
            # A new file each epoch: the older token goes first, so what the file holds is only ever this epoch's.
            self.path.unlink(missing_ok=True)
            paths.write_private(self.path, (self.operator + "\n").encode("ascii"))

    def issue(self, kind: str) -> str:
        """A new token of `kind`, held in memory for this epoch. Only loop tokens are issued."""
        if kind != "loop":
            raise TokenError(f"only loop tokens are issued; the operator's is {TOKEN_FILE} and a viewer needs none, "
                             f"and {kind!r} is neither")
        token = secrets.token_bytes(TOKEN_BYTES).hex()
        with self._lock:
            self._loops.append(token)
        return token

    def kind(self, token: object) -> str | None:
        """The kind `token` belongs to: viewer for no token, None for a token this epoch never gave out, one that is
        no text included, and one that cannot be encoded, such as a lone surrogate surrogateescape does not write."""
        if token is None:
            return "viewer"
        if not isinstance(token, str):
            return None
        try:
            given = token.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            # Refused token_unknown, as any token knightd never gave out, so the connection is answered.
            return None
        with self._lock:
            known = [(self.operator, "operator"), *((t, "loop") for t in self._loops)]
        found = None
        # Every known token is compared, so how long the answer takes says nothing about which one came close.
        for value, kind in known:
            if hmac.compare_digest(given, value.encode("ascii")):
                found = kind
        return found

    def check(self, token: object, verb: object, presence: object = None) -> str:
        """The kind of client a request comes from, once its token, its verb and its presence are good; else Refused."""
        kind = self.kind(token)
        if kind is None:
            raise Refused("token_unknown", "the token is not one knightd gave out in this epoch")
        if not isinstance(verb, str) or verb not in VERBS[kind]:
            shown = verb if isinstance(verb, str) else type(verb).__name__
            raise Refused("verb_not_allowed", f"a {kind} client may ask {', '.join(sorted(VERBS[kind]))}, and not {shown!r}")
        if verb in PRESENCE and not (kind == "operator" and isinstance(presence, str) and presence in PRESENCES):
            raise Refused("presence_required", f"{verb} adds or repeats work, so it needs the operator present at the "
                          f"terminal (presence {TERMINAL!r}, or {SIGNED!r} with a signed statement)")
        if verb in NOT_BUILT:
            raise Refused("not_built", f"{verb} is not built yet")
        return kind

    def forget(self) -> None:
        """Take this epoch's token file away, when it is still the one this epoch wrote."""
        if self.path is None:
            return
        try:
            if self.path.read_text(encoding="ascii").strip() == self.operator:
                self.path.unlink()
        except (OSError, UnicodeDecodeError):
            pass
