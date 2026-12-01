"""A frame format for tool output and input, checked cap by cap before any buffer is allocated.

The golden vectors under tests/fixtures/frames/ are this format's one source: a codec in
another language reads the same bytes, so integers are fixed width and big endian, and
no field is self describing beyond what is written here. All integers are unsigned big
endian except the exit status, which is signed. "SHA-256" is the Secure Hash Algorithm
256. "ASCII" is the American Standard Code for Information Interchange.

The magic names the version. Version 2, b"KNF2", is what write() sends by default; it is version 1, b"KNF1", plus the
empty member frame. Version 4, b"KNF4", is version 2 plus the kill frame, which the in-image wrapper sends in place of
the final frame when it killed the tool, and which names why: a member past its cap, its deadline, a lost heartbeat, a
forwarded SIGTERM, or a stdout still held after the tool exited. There is no version 3: b"KNF3" is the magic the
bad_magic.bin vector has always held as one the reader refuses, and it stays refused. The reader takes the other three,
so a version 1 or version 2 stream reads as it always did; in version 1 the empty member frame's type byte is unknown,
and in versions 1 and 2 the kill frame's is. A stream with any other magic is refused.

Layout, byte by byte:

Header frame (once, first):
  - 4 bytes  magic b"KNF2", b"KNF1" for version 1 or b"KNF4" for version 4.
  - 2 bytes  member count N, 1 to 64.
  - then N entries, each:
      - 1 byte   name length L, 1 to 64.
      - L bytes  name, ASCII: a first byte from [a-z0-9], then any of [a-z0-9_.-].
      - 8 bytes  the size cap in bytes for that member's body.

Member frame (one for each name the header declares, after the header):
  - 1 byte   type 0x01.
  - 1 byte   name length L, 1 to 64.
  - L bytes  name.
  - 8 bytes  body length.
  - body     the body length bytes.
  - 32 bytes the raw SHA-256 of the body.

Empty member frame (versions 2 and 4 only; in place of a member frame, for a member that arrived with no bytes):
  - 1 byte   type 0x03.
  - 1 byte   name length L, 1 to 64.
  - L bytes  name.
  - 8 bytes  the bytes the wrapper read from the tool's stdout.
  - 4 bytes  the tool's exit status, signed.
  - 8 bytes  the bytes the wrapper read from the tool's stderr.

Final frame (once, last):
  - 1 byte   type 0x02.
  - 4 bytes  the exit status, signed.
  - 2 bytes  the writer's own member count.

Kill frame (version 4 only; once, last, in place of the final frame, when the wrapper killed the tool):
  - 1 byte   type 0x04.
  - 4 bytes  the exit status, signed.
  - 2 bytes  the writer's own member count, which is 0: a killed run sends no member.
  - 1 byte   why the wrapper killed the tool: 1 "oversize", 2 "deadline", 3 "heartbeat", 4 "term", 5 "drain"
             (KILLS, in that order).

A type byte other than 0x01, 0x02, in versions 2 and 4 0x03, and in version 4 0x04 is refused. Nothing may follow the
final frame or the kill frame.

An empty member is measured, never assumed: the reader accepts an empty member frame only for a name the caller
marks may-be-empty (a profile's output member with may_be_empty, profile.py), and only when it says no byte was
read from stdout and the tool exited 0. It yields that member with an empty body, the SHA-256 of no bytes, and
`empty` set to "clean", or to "spoke" when the tool wrote to stderr, so a tool that spoke is never read as a clean
negative. A member frame with a zero length body is refused for every member.

read(stream, manifest, may_be_empty) is a generator over a binary stream, anything with read(n). It
yields one verified Member at a time, each only after that member's hash matches, then a
final End with the exit status, the writer's count and, for a kill frame, the kill it names. It reads a body in chunks, hashing
as it goes, and never asks the stream for more than 64 kibibytes (KiB) in one call;
a body length over its cap is refused before the body is read or allocated. A FrameError
at any point means the whole stream failed, so a caller collects every member before it
acts on any.

largest_stream(manifest) is the size of the longest stream a manifest allows: every member declared
and sent at its cap, with its framing. An empty member frame is shorter than a member frame with any body, and a
killed stream sends no member and one byte more than a final frame, so neither makes a stream longer. run.py refuses a call whose largest stream is over its output cap.

Every refusal carries a FrameError whose reason is one short lower case code from REASONS:
  - header      bad magic, a member count outside 1 to 64 or over the manifest's size, a header
                cut short anywhere, an unknown frame type byte, or a kill frame's unknown kill byte.
  - name        a name with a byte outside the allowed set, including a trailing newline, or a name length outside 1 to 64.
  - undeclared  a declared name absent from the manifest, or a member whose name the header did not declare.
  - duplicate   a name declared twice in the header, or a member sent twice.
  - extra       a member frame or an empty member frame after the header's declared count was reached.
  - oversize    a body length, or a declared cap, over the cap it is checked against.
  - empty       a zero length body, or an empty member frame for a name not marked may-be-empty, with stdout
                bytes read or with a non-zero exit, or whose exit differs from the final frame's exit status.
  - hash        a body whose SHA-256 does not match the 32 bytes that follow it.
  - truncated   the stream ended after the header, before a member or the final frame was complete.
  - count       the final frame's count did not equal the members read, or a member the header declared never arrived;
                or the kill frame's count did not equal the members read, or a member arrived before a kill frame.
  - trailing    a byte after the final frame or the kill frame.

When a stream breaks more than one rule, the first check in this order gives the reason, and
a codec in another language must check in the same order:
  - The header: the magic, then the member count against 1 to 64, then the count against the
    manifest's size, so a count over the manifest's size is "header". Then each entry in turn:
    its name length and its name ("name"), then a name already declared ("duplicate"), a name
    absent from the manifest ("undeclared") and a cap over the manifest's ("oversize").
  - Each frame after the header: its type byte, where an end of stream is "truncated" and a byte
    other than 0x01 or 0x02, 0x03 in versions 2 and 4, or 0x04 in version 4, is "header".
  - A member frame: once the header's declared count of members has been read, the next member
    frame is "extra" before its name is read. Then its name length and its name ("name"), a name
    the header did not declare ("undeclared"), a name already sent ("duplicate"), a body length
    over its declared cap ("oversize"), a zero body length ("empty"), and last the body's SHA-256
    ("hash").
  - An empty member frame: "extra", the name, "undeclared" and "duplicate" as for a member frame, then
    its 20 measured bytes ("truncated" if they are cut short), then a name not marked may-be-empty, stdout
    bytes read, and a non-zero exit, each "empty".
  - The final frame: its count against the members read, then a declared member that never
    arrived (both "count"), then each empty member's measured exit against the final
    frame's exit status, in the order they arrived ("empty"), then a byte after it ("trailing").
  - The kill frame: its 7 bytes ("truncated" if they are cut short), then its kill byte ("header"), then its count
    against the members read, then any member read before it (both "count"), then a byte after it ("trailing"). A
    killed run declared members it never sent, so no declared member is missing from it.

This module reads no file and no Knight home; it names no evidence folder and imports no
records. It is standard library only.
"""

from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Iterator, Mapping, Sequence, Set
from dataclasses import dataclass
from typing import Protocol

MAGIC = b"KNF2"
MAGIC_V1 = b"KNF1"
MAGIC_V4 = b"KNF4"
MEMBER = 0x01
FINAL = 0x02
EMPTY = 0x03
KILL = 0x04
# Why the in-image wrapper killed the tool, as a kill frame's byte names it: the byte is the index here plus one.
KILLS = ("oversize", "deadline", "heartbeat", "term", "drain")
MAX_MEMBERS = 64
MAX_NAME = 64
CHUNK = 64 * 1024

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")

REASONS = (
    "header",
    "name",
    "undeclared",
    "duplicate",
    "extra",
    "oversize",
    "empty",
    "hash",
    "truncated",
    "count",
    "trailing",
)

_U16 = struct.Struct(">H")
_U64 = struct.Struct(">Q")
_I32 = struct.Struct(">i")


class Readable(Protocol):
    def read(self, n: int = ...) -> bytes: ...


class Writable(Protocol):
    def write(self, b: bytes) -> int: ...


class FrameError(Exception):
    """A frame stream violated the format.

    `reason` is one code from REASONS when this module raises it. A caller may add reason codes of its
    own: run.py adds `status`.

    `exit_status` is the tool's own exit the refusal measured, set on an `empty` refusal of an empty member frame that
    carries a non-zero exit (a tool that ran, wrote nothing to stdout and exited non-zero), whether the member may be
    empty or not; None on an exit of 0 and on every other refusal. It lets a caller read that exit as a typed number
    instead of from the message text (run.py `_framed_started`).
    """

    def __init__(self, reason: str, message: str, exit_status: int | None = None) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.exit_status = exit_status


@dataclass(frozen=True)
class Member:
    """A verified member: its name, its body and the body's SHA-256 as a hex string.

    `empty` is "" for a member frame, and for an accepted empty member frame "clean", or "spoke" when the tool wrote to
    stderr.
    """

    name: str
    data: bytes
    sha256: str
    empty: str = ""


@dataclass(frozen=True)
class Measured:
    """What the wrapper measured of a tool that sent a member no bytes, for write() to send as an empty member frame."""

    stdout: int = 0
    exit: int = 0
    stderr: int = 0


@dataclass(frozen=True)
class End:
    """The final frame, or the kill frame: the writer's exit status, its own member count and, for a kill frame, the
    kill it names from KILLS ("" for a final frame)."""

    status: int
    count: int
    kill: str = ""


def _exact(stream: Readable, n: int, reason: str) -> bytes:
    """Read exactly n bytes or raise FrameError(reason) if the stream ends short."""
    out = bytearray()
    while len(out) < n:
        chunk = stream.read(n - len(out))
        if not chunk:
            raise FrameError(reason, f"wanted {n} bytes, got {len(out)}")
        out += chunk
    return bytes(out)


def _check_name(raw: bytes) -> str:
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FrameError("name", "a name must be ASCII") from exc
    if not NAME_RE.fullmatch(name):
        raise FrameError("name", f"a name must match [a-z0-9][a-z0-9_.-]*, got {name!r}")
    return name


def _read_header(stream: Readable, manifest: Mapping[str, int]) -> tuple[bytes, dict[str, int]]:
    """Read and check the header frame; return the magic and the declared name to cap mapping."""
    magic = _exact(stream, 4, "header")
    if magic not in (MAGIC, MAGIC_V1, MAGIC_V4):
        raise FrameError("header", f"bad magic {magic!r}")
    (count,) = _U16.unpack(_exact(stream, 2, "header"))
    if not 1 <= count <= MAX_MEMBERS:
        raise FrameError("header", f"member count {count} is outside 1..{MAX_MEMBERS}")
    if count > len(manifest):
        raise FrameError("header", f"header declares {count} members, the manifest allows {len(manifest)}")
    declared: dict[str, int] = {}
    for _ in range(count):
        (length,) = struct.unpack(">B", _exact(stream, 1, "header"))
        if not 1 <= length <= MAX_NAME:
            raise FrameError("name", f"name length {length} is outside 1..{MAX_NAME}")
        name = _check_name(_exact(stream, length, "header"))
        (cap,) = _U64.unpack(_exact(stream, 8, "header"))
        if name in declared:
            raise FrameError("duplicate", f"name {name!r} declared twice in the header")
        if name not in manifest:
            raise FrameError("undeclared", f"name {name!r} is not in the manifest")
        if cap > manifest[name]:
            raise FrameError("oversize", f"declared cap {cap} for {name!r} exceeds the manifest cap {manifest[name]}")
        declared[name] = cap
    return magic, declared


def read(stream: Readable, manifest: Mapping[str, int], may_be_empty: Set[str] = frozenset()) -> Iterator[Member | End]:
    """Yield each verified Member, then a final End. See the module docstring for the layout and reasons.

    `may_be_empty` names the members the caller allows to arrive as an empty member frame; any other is refused.
    """
    magic, declared = _read_header(stream, manifest)
    seen: set[str] = set()
    # The exit each accepted empty member frame measured, checked against the final frame's status.
    exits: dict[str, int] = {}
    while True:
        head = stream.read(1)
        if not head:
            raise FrameError("truncated", "stream ended before the final frame")
        kind = head[0]
        if kind == FINAL:
            (status,) = _I32.unpack(_exact(stream, 4, "truncated"))
            (written,) = _U16.unpack(_exact(stream, 2, "truncated"))
            if written != len(seen):
                raise FrameError("count", f"final count {written} does not equal the {len(seen)} members read")
            missing = set(declared) - seen
            if missing:
                raise FrameError("count", f"the header declared {sorted(missing)!r}, which never arrived")
            for name, measured in exits.items():
                if measured != status:
                    raise FrameError("empty", f"member {name!r} is empty with exit {measured} but the final frame's status is {status}")
            if stream.read(1):
                raise FrameError("trailing", "a byte follows the final frame")
            yield End(status, written)
            return
        if kind == KILL and magic == MAGIC_V4:
            yield _read_kill(stream, len(seen))
            return
        if kind != MEMBER and not (kind == EMPTY and magic in (MAGIC, MAGIC_V4)):
            raise FrameError("header", f"unknown frame type byte {kind:#04x}")
        if len(seen) >= len(declared):
            raise FrameError("extra", f"a member frame beyond the {len(declared)} the header declared")
        (length,) = struct.unpack(">B", _exact(stream, 1, "truncated"))
        if not 1 <= length <= MAX_NAME:
            raise FrameError("name", f"member name length {length} is outside 1..{MAX_NAME}")
        name = _check_name(_exact(stream, length, "truncated"))
        if name not in declared:
            raise FrameError("undeclared", f"member {name!r} was not declared in the header")
        if name in seen:
            raise FrameError("duplicate", f"member {name!r} was sent twice")
        if kind == EMPTY:
            member = _read_empty(stream, name, may_be_empty, exits)
            seen.add(name)
            yield member
            continue
        (body_len,) = _U64.unpack(_exact(stream, 8, "truncated"))
        # The cap is checked before any body byte is read or allocated.
        if body_len > declared[name]:
            raise FrameError("oversize", f"body of {name!r} is {body_len} bytes, over its cap {declared[name]}")
        if body_len == 0:
            raise FrameError("empty", f"member {name!r} has a zero length body")
        digest = hashlib.sha256()
        body = bytearray()
        remaining = body_len
        while remaining > 0:
            chunk = _exact(stream, min(remaining, CHUNK), "truncated")
            digest.update(chunk)
            body += chunk
            remaining -= len(chunk)
        want = _exact(stream, 32, "truncated")
        if digest.digest() != want:
            raise FrameError("hash", f"body of {name!r} does not match its SHA-256")
        seen.add(name)
        yield Member(name, bytes(body), digest.hexdigest())


def _read_kill(stream: Readable, read_members: int) -> End:
    """The rest of a kill frame after its type byte, checked in the order the module docstring gives."""
    raw = _exact(stream, _I32.size + _U16.size + 1, "truncated")
    (status,) = _I32.unpack(raw[:4])
    (written,) = _U16.unpack(raw[4:6])
    code = raw[6]
    if not 1 <= code <= len(KILLS):
        raise FrameError("header", f"unknown kill reason byte {code:#04x}")
    if written != read_members:
        raise FrameError("count", f"kill count {written} does not equal the {read_members} members read")
    if read_members:
        raise FrameError("count", f"a killed run sends no member, and {read_members} arrived before the kill frame")
    if stream.read(1):
        raise FrameError("trailing", "a byte follows the kill frame")
    return End(status, written, KILLS[code - 1])


def _read_empty(stream: Readable, name: str, may_be_empty: Set[str], exits: dict[str, int]) -> Member:
    """The rest of an empty member frame after its name: the measured stdout bytes, exit and stderr bytes, then the checks.

    An accepted frame's exit goes into `exits`, for the check against the final frame's status.
    """
    raw = _exact(stream, _U64.size + _I32.size + _U64.size, "truncated")
    (stdout,) = _U64.unpack(raw[:8])
    (status,) = _I32.unpack(raw[8:12])
    (stderr,) = _U64.unpack(raw[12:])
    if name not in may_be_empty:
        # A member marked may-not-be-empty is refused here, before the stdout and exit checks below. The wrapper still
        # measured the tool's exit, and a non-zero one with no stdout byte is the tool's own whether or not the member may
        # be empty, so it is carried as a typed number here too: that lets a caller count a tool that
        # ran and exited 125 to 127 with no stdout on such a member (nmap's scan.xml), instead of reading the daemon
        # giving up into it. The stdout == 0 guard keeps this the same as the marked path, where the stdout refusal below
        # carries None; the honest wrapper writes an empty member frame only with stdout 0. The reason and words do not
        # change, and nothing about an exit 0 changes (exit_status stays None).
        raise FrameError("empty", f"member {name!r} may not be empty", exit_status=status if status != 0 and stdout == 0 else None)
    if stdout != 0:
        raise FrameError("empty", f"member {name!r} is empty but {stdout} bytes were read from the tool's stdout")
    if status != 0:
        # The tool ran, wrote nothing to stdout and exited non-zero: the wrapper measured that exit here (normally the
        # wrapper's own exit too). Carried as a typed number so a caller can tell a tool's own docker-exit from the
        # wrapper giving up without reading this message (run.py `_framed_started`).
        raise FrameError("empty", f"member {name!r} is empty but the tool exited {status}", exit_status=status)
    exits[name] = status
    return Member(name, b"", hashlib.sha256(b"").hexdigest(), "spoke" if stderr else "clean")


def largest_stream(manifest: Mapping[str, int]) -> int:
    """The most bytes a stream that keeps to `manifest` can be: every member declared and sent with a body at its cap.

    The header is the magic, the count and one entry per member (its name length, its name and its cap); each member
    frame is the type, the name length, the name, the body length, the body and its SHA-256; the final frame is the type,
    the exit status and the count. These are the sizes write() packs.
    """
    total = len(MAGIC) + _U16.size + 1 + _I32.size + _U16.size
    for name, cap in manifest.items():
        size = len(name.encode("ascii"))
        total += (1 + size + _U64.size) + (1 + 1 + size + _U64.size + cap + hashlib.sha256().digest_size)
    return total


def write(stream: Writable, members: Sequence[tuple[str, bytes | Measured]], status: int = 0,
          caps: Mapping[str, int] | None = None, magic: bytes = MAGIC, kill: str = "") -> None:
    """Write the header, one member frame per entry and the final frame.

    members is a sequence of (name, body), where a Measured body is sent as an empty member frame. Each member's cap is
    its own body length, 0 for a Measured one, unless caps names one. magic is MAGIC, MAGIC_V1 for a version 1
    stream, which has no empty member frame, or MAGIC_V4 for a version 4 stream. With a kill from KILLS, which only
    version 4 carries, every member is declared and none is sent, as the wrapper withholds a killed tool's output, and
    a kill frame naming it ends the stream; each body must then be b"". This is for making vectors and test streams.
    """
    caps = caps or {}
    if magic not in (MAGIC, MAGIC_V1, MAGIC_V4):
        raise ValueError(f"magic {magic!r} is not version 1, 2 or 4")
    if magic == MAGIC_V1 and any(isinstance(body, Measured) for _, body in members):
        raise ValueError("version 1 has no empty member frame")
    if kill and magic != MAGIC_V4:
        raise ValueError("only version 4 has a kill frame")
    if kill and kill not in KILLS:
        raise ValueError(f"unknown kill {kill!r}, not one of {KILLS!r}")
    if kill and any(body != b"" for _, body in members):
        raise ValueError("a killed run withholds every member, so each body must be b\"\"")
    stream.write(magic)
    stream.write(_U16.pack(len(members)))
    for name, body in members:
        raw = name.encode("ascii")
        stream.write(struct.pack(">B", len(raw)))
        stream.write(raw)
        stream.write(_U64.pack(caps.get(name, 0 if isinstance(body, Measured) else len(body))))
    if kill:
        stream.write(struct.pack(">B", KILL) + _I32.pack(status) + _U16.pack(0) + struct.pack(">B", KILLS.index(kill) + 1))
        return
    for name, body in members:
        raw = name.encode("ascii")
        if isinstance(body, Measured):
            stream.write(struct.pack(">BB", EMPTY, len(raw)) + raw)
            stream.write(_U64.pack(body.stdout) + _I32.pack(body.exit) + _U64.pack(body.stderr))
            continue
        stream.write(struct.pack(">B", MEMBER))
        stream.write(struct.pack(">B", len(raw)))
        stream.write(raw)
        stream.write(_U64.pack(len(body)))
        stream.write(body)
        stream.write(hashlib.sha256(body).digest())
    stream.write(struct.pack(">B", FINAL))
    stream.write(_I32.pack(status))
    stream.write(_U16.pack(len(members)))
