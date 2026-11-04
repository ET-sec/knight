"""The control stream the harness is to send the in-image wrapper on its stdin: one header, then heartbeats.

This module writes the header only. container.py sends it, then the heartbeats, on the stdin of a call
that container.wrapped names (container.control_feed), from a thread beside the capture (daemons.bounded).

The vectors under tests/fixtures/wrapper/ are this format's one source, and the wrapper's Go reader
(wrapper/control/control.go) reads the same bytes. Every integer is unsigned, fixed width and big endian.

Layout, field by field, in the order the wrapper checks it:
  - 4 bytes  magic b"KNC1".
  - 8 bytes  the deadline: Unix time in milliseconds after which the wrapper kills the tool, 1 to MAX_DEADLINE_MS.
  - 2 bytes  the tool's path length, 1 to MAX_PATH; then the path, absolute, with no NUL byte. The harness
             writes it as 8-bit Unicode Transformation Format (UTF-8); the wrapper does not check that.
  - 2 bytes  the argument count, at most MAX_ARGS; then each argument as a 4 byte length of at most MAX_ARG
             and its bytes, with no NUL byte, written as UTF-8 and not checked as such by the wrapper. The path
             is the tool's argv[0]; these follow it.
  - 1 byte   the member count, MEMBERS: the one member the wrapper fills from the tool's stdout.
  - then each member: a 1 byte name length and the name, by the frame format's name rule (frames.NAME_RE,
    1 to frames.MAX_NAME bytes), and an 8 byte cap, 1 to MAX_CAP.

After the header every byte is HEARTBEAT. The harness is to send one every INTERVAL_SECONDS, and the wrapper
kills the tool when none has come for LOSS_WINDOW_SECONDS or the stream ends, so a harness that dies takes
its tool with it. The wrapper refuses a header for one reason code from REASONS: "header" for a bad magic,
"truncated" for a stream cut inside the header, "heartbeat" for a byte after it that is not a heartbeat, and
otherwise the name of the field that broke its rule. header() refuses, with the same code, any field the
wrapper would refuse, so the harness never sends a header the wrapper turns away.

This module reads no file, opens no socket and imports nothing from the harness beyond the frame name rule.
It is standard library only.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence

from knight import frames

MAGIC = b"KNC1"
HEARTBEAT = b"\x01"
INTERVAL_SECONDS = 1.0
LOSS_WINDOW_SECONDS = 10.0
MAX_DEADLINE_MS = 2**63 - 1
MAX_PATH = 4096
MAX_ARGS = 1024
MAX_ARG = 65536
MEMBERS = 1
MAX_CAP = 64 * 1024 * 1024  # container.MAX_OUTPUT; tests/test_wire.py holds the two equal

REASONS = (
    "header",
    "truncated",
    "deadline",
    "path",
    "args",
    "members",
    "name",
    "cap",
    "heartbeat",
)

_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")


class WireError(ValueError):
    """A control header field the wrapper would refuse. `reason` is one code from REASONS."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason


def _whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _utf8(value: object, reason: str, what: str) -> bytes:
    if not isinstance(value, str):
        raise WireError(reason, f"{what} must be a string")
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WireError(reason, f"{what} is not valid UTF-8") from exc
    if b"\x00" in raw:
        raise WireError(reason, f"{what} holds a NUL byte")
    return raw


def header(path: str, args: Sequence[str], deadline_ms: int, members: Sequence[tuple[str, int]]) -> bytes:
    """The control header for one tool run, checked field by field in the wrapper's order.

    path is the tool's absolute path in the image, args its arguments after argv[0], deadline_ms the Unix time
    in milliseconds at which the wrapper kills it, and members the (name, cap) pairs of its output, one today.
    """
    if not _whole(deadline_ms) or not 1 <= deadline_ms <= MAX_DEADLINE_MS:
        raise WireError("deadline", f"deadline {deadline_ms!r} is outside 1..{MAX_DEADLINE_MS}")
    raw_path = _utf8(path, "path", "the path")
    if not 1 <= len(raw_path) <= MAX_PATH:
        raise WireError("path", f"path length {len(raw_path)} is outside 1..{MAX_PATH}")
    if not raw_path.startswith(b"/"):
        raise WireError("path", f"the path {path!r} is not absolute")
    if len(args) > MAX_ARGS:
        raise WireError("args", f"argument count {len(args)} is over {MAX_ARGS}")
    out = bytearray(MAGIC)
    out += _U64.pack(deadline_ms)
    out += _U16.pack(len(raw_path)) + raw_path
    out += _U16.pack(len(args))
    for i, arg in enumerate(args):
        raw = _utf8(arg, "args", f"argument {i}")
        if len(raw) > MAX_ARG:
            raise WireError("args", f"argument {i} is {len(raw)} bytes, over {MAX_ARG}")
        out += _U32.pack(len(raw)) + raw
    if len(members) != MEMBERS:
        raise WireError("members", f"member count {len(members)}, the wrapper feeds exactly {MEMBERS}")
    out += bytes([len(members)])
    for name, cap in members:
        if not isinstance(name, str) or not name.isascii() or not 1 <= len(name) <= frames.MAX_NAME:
            raise WireError("name", f"name {name!r} is not 1 to {frames.MAX_NAME} ASCII characters")
        if not frames.NAME_RE.fullmatch(name):
            raise WireError("name", f"a name must match [a-z0-9][a-z0-9_.-]*, got {name!r}")
        if not _whole(cap) or not 1 <= cap <= MAX_CAP:
            raise WireError("cap", f"cap {cap!r} is outside 1..{MAX_CAP}")
        out += bytes([len(name)]) + name.encode("ascii") + _U64.pack(cap)
    return bytes(out)
