"""The control stream the harness is to send the in-image wrapper on its stdin: one header, the input frames of a
call that sends input members, then heartbeats.

This module writes the header and the input frames. container.py sends them, then the heartbeats, on the stdin of a
call that container.wrapped names (container.control_feed), from a thread beside the capture (daemons.bounded).

The vectors under tests/fixtures/wrapper/ are this format's one source, and the wrapper's Go reader
(sandbox/wrapper/control/control.go) reads the same bytes. Every integer is unsigned, fixed width and big endian.

Layout, field by field, in the order the wrapper checks it:
  - 4 bytes  magic b"KNC1", or MAGIC_INPUTS (b"KNC2") for a header with an input section.
  - 8 bytes  the deadline: Unix time in milliseconds after which the wrapper kills the tool, 1 to MAX_DEADLINE_MS.
  - 2 bytes  the tool's path length, 1 to MAX_PATH; then the path, absolute, with no NUL byte. The harness
             writes it as 8-bit Unicode Transformation Format (UTF-8); the wrapper does not check that.
  - 2 bytes  the argument count, at most MAX_ARGS; then each argument as a 4 byte length of at most MAX_ARG
             and its bytes, with no NUL byte, written as UTF-8 and not checked as such by the wrapper. The path
             is the tool's argv[0]; these follow it.
  - only under MAGIC_INPUTS, the input section: a 1 byte input count, 1 to MAX_INPUTS; then each input as a 1 byte
    name length and the name, by the frame format's name rule and never twice, an 8 byte size, 1 to MAX_INPUT, with
    the sizes together at most MAX_INPUT, and the 32 byte Secure Hash Algorithm 256 (SHA-256) the call pins for it.
  - 1 byte   the member count, MEMBERS: the one member the wrapper fills from the tool's stdout.
  - then each member: a 1 byte name length and the name, by the frame format's name rule (frames.NAME_RE,
    1 to frames.MAX_NAME bytes), and an 8 byte cap, 1 to MAX_CAP.

A header with inputs is followed by one frame stream (frames.write, unchanged) that carries each input as a member
under a cap of its size, with status 0 (input_frames). The wrapper reads exactly the bytes such a stream takes, so it
never reads into the heartbeats, refuses the stream as the frame reader does ("input"), and refuses an input whose
body is not its size or does not hash to its pin ("pin"). On either refusal it starts no tool, writes no frame and
exits INPUT_REFUSED. The tool reads the verified inputs on its stdin, in the header's order, then the end of the file.

After the header and any input frames every byte is HEARTBEAT. The harness is to send one every INTERVAL_SECONDS,
and the wrapper kills the tool when none has come for LOSS_WINDOW_SECONDS or the stream ends, so a harness that dies
takes its tool with it. The wrapper refuses a header for one reason code from REASONS: "header" for a bad magic,
"truncated" for a stream cut inside the header, "heartbeat" for a byte after it that is not a heartbeat, "input" and
"pin" for the input frames, and otherwise the name of the field that broke its rule. header() refuses, with the same
code, any field the wrapper would refuse, so the harness never sends a header the wrapper turns away.

This module reads no file, opens no socket and imports nothing from the harness beyond the frame name rule and the
frame writer. It is standard library only.
"""

from __future__ import annotations

import io
import re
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
MAGIC_INPUTS = b"KNC2"
# The most inputs one header carries: the most members a frame stream declares (frames.MAX_MEMBERS).
MAX_INPUTS = 64
# The most bytes of input one call sends, all its inputs together: profile.MAX_INPUT_BYTES, the most one may declare.
MAX_INPUT = 64 * 1024 * 1024
# The wrapper's exit code when it refuses the input frames: no tool started and no frame written (sandbox/wrapper/main.go).
INPUT_REFUSED = 123

REASONS = (
    "header",
    "truncated",
    "deadline",
    "path",
    "args",
    "inputs",
    "members",
    "name",
    "cap",
    "input",
    "pin",
    "heartbeat",
)

_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")
_SHA256 = re.compile(r"[0-9a-f]{64}")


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


def _named(name: object, reason: str) -> bytes:
    """`name` by the frame format's name rule (frames.NAME_RE, 1 to frames.MAX_NAME ASCII characters), as bytes."""
    if not isinstance(name, str) or not name.isascii() or not 1 <= len(name) <= frames.MAX_NAME:
        raise WireError(reason, f"name {name!r} is not 1 to {frames.MAX_NAME} ASCII characters")
    if not frames.NAME_RE.fullmatch(name):
        raise WireError(reason, f"a name must match [a-z0-9][a-z0-9_.-]*, got {name!r}")
    return name.encode("ascii")


def inputs_section(inputs: Sequence[tuple[str, str, int]]) -> bytes:
    """The input section of a header with inputs, checked as the wrapper checks it: the count, then each input's name,
    size and pin. inputs are (name, SHA-256 hex, size) triples. Every refusal is "inputs"."""
    if not 1 <= len(inputs) <= MAX_INPUTS:
        raise WireError("inputs", f"input count {len(inputs)} is outside 1..{MAX_INPUTS}")
    out = bytearray([len(inputs)])
    seen: set[str] = set()
    total = 0
    for name, pin, size in inputs:
        raw = _named(name, "inputs")
        if name in seen:
            raise WireError("inputs", f"input {name} is named twice")
        seen.add(name)
        if not _whole(size) or not 1 <= size <= MAX_INPUT:
            raise WireError("inputs", f"input {name} is {size!r} bytes, outside 1..{MAX_INPUT}")
        total += size
        if total > MAX_INPUT:
            raise WireError("inputs", f"the inputs come to {total} bytes, over {MAX_INPUT}")
        if not isinstance(pin, str) or not _SHA256.fullmatch(pin):
            raise WireError("inputs", f"input {name} pins {pin!r}, which is not a SHA-256 in lower case hex")
        out += bytes([len(raw)]) + raw + _U64.pack(size) + bytes.fromhex(pin)
    return bytes(out)


def header(path: str, args: Sequence[str], deadline_ms: int, members: Sequence[tuple[str, int]], inputs: Sequence[tuple[str, str, int]] = ()) -> bytes:
    """The control header for one tool run, checked field by field in the wrapper's order.

    path is the tool's absolute path in the image, args its arguments after argv[0], deadline_ms the Unix time
    in milliseconds at which the wrapper kills it, and members the (name, cap) pairs of its output, one today.
    inputs, the (name, SHA-256 hex, size) of each input member the call sends after the header (input_frames), make it
    a MAGIC_INPUTS header; with none it is the MAGIC header, byte for byte.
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
    out = bytearray(MAGIC_INPUTS if inputs else MAGIC)
    out += _U64.pack(deadline_ms)
    out += _U16.pack(len(raw_path)) + raw_path
    out += _U16.pack(len(args))
    for i, arg in enumerate(args):
        raw = _utf8(arg, "args", f"argument {i}")
        if len(raw) > MAX_ARG:
            raise WireError("args", f"argument {i} is {len(raw)} bytes, over {MAX_ARG}")
        out += _U32.pack(len(raw)) + raw
    if inputs:
        out += inputs_section(inputs)
    if len(members) != MEMBERS:
        raise WireError("members", f"member count {len(members)}, the wrapper feeds exactly {MEMBERS}")
    out += bytes([len(members)])
    for name, cap in members:
        raw = _named(name, "name")
        if not _whole(cap) or not 1 <= cap <= MAX_CAP:
            raise WireError("cap", f"cap {cap!r} is outside 1..{MAX_CAP}")
        out += bytes([len(raw)]) + raw + _U64.pack(cap)
    return bytes(out)


def input_frames(inputs: Sequence[tuple[str, bytes]]) -> bytes:
    """The frame stream that follows a header with inputs: each (name, body) as a member under a cap of its own length,
    in the header's order, with status 0, written by frames.write unchanged. The wrapper holds each body to the size and
    the pin the header gives it, so this writes the bytes it is handed and checks none of them against a pin."""
    out = io.BytesIO()
    frames.write(out, inputs)
    return out.getvalue()
