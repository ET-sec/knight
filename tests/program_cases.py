"""One rule for "this file holds more than one program", and the one table of made-up files that every tool is held to.

Three tools read a binary for Knight: re-identify (Python), REA's driver (JavaScript) and Ghidra's export entry (shell). Each
answers for one program. Each has to find out for itself, in its own language and before its reader starts, whether a file holds
more. So the rule is written here once, and `CASES` is the table each one's tests run against.

The rule. It reads headers alone, and gives one of five answers.

1. A file that starts as an Executable and Linkable Format (ELF) file is `one` program. When its type, the two bytes at 16, says
   core dump (4, in either byte order), it is `inside`: the memory of a program with all its libraries.
2. A file that starts with the bytes 4d 5a, and whose number at byte 60 leads to 50 45 00 00, is a Windows program, so `one`. Any
   other that starts so is `none`.
3. A file that starts with the number of a Mach-O program is asked rule 5.
4. A file that starts with the number of a universal table, 32 or 64 bit:
   - in the reversed byte order it is `broken`, since no Mac reads it, or `none` with a count of 0;
   - in the 32 bit form with a count of 45 or more it is a Java class, so `none`, unless an entry points at the start of a Mach-O
     program;
   - a count of 0 is `broken`, and a count of 2 or more is `several`;
   - with a count of 1 the program behind it is asked rule 5, by the table's own place and size. It is `broken` when that place
     lies over the table or past the end of the file, or holds no plain Mach-O program.
5. A Mach-O program is asked these questions, in this order, and the first that says yes decides:
   a. it ends within the first 24 bytes, where its kind and its counts stand: `broken`;
   b. its kind is a kernel collection (12) or a core dump (4): `inside`;
   c. its 32 or 64 bit first number does not agree with its processor's 64 bit mark (0x01000000): `broken`;
   d. it counts more than 4,096 load commands, or their area is larger than 1 MiB or ends past the program: `broken`.
   Then each load command in turn:
   e. it is shorter than 8 bytes or ends past the area: `broken`;
   f. it is LC_FILESET_ENTRY (0x80000035): `inside`;
   g. it is a segment of the other word size, or one shorter than a segment with no section: `broken`;
   h. it is a segment whose name starts with __PRELINK, where a zero byte counts as an underscore: `inside`;
   i. it is a segment whose length is not what its count of sections makes it: `broken`.
   When none says yes to the last command, it is `one`. The two limits of d are far above what a linker writes. They are there
   so that a tool can read the area once, whole, and walk it in any language; none reads the file anew for each command.
6. Every other file is `none`: no program of a kind these tools describe. An archive, Apple's shared library cache and a Windows
   crash dump hold many programs, and are `none` by their first bytes.

Why rule 5 is that strict. Ghidra 12.2 lays every program of such a file into one place and says nothing. It decides by that
command and by those names, not by the kind (MachoLoader.load, MachoPrelinkUtils). It takes the word size from the processor, not
from the first number (MachHeader), and steps over a segment by its count of sections, not by its length (parseSegments). A
file made to be walked one way by us and another way by Ghidra is therefore refused as `broken`.

What each tool does. A tool may refuse more than the rule, never less. `one` goes on. `inside` and `broken` are refused by all three.
`several` is refused by REA's driver and by Ghidra's entry, while re-identify describes each program, 16 at most, and asks each of
them rule 5. `none` is `unknown` at re-identify, which is no all-clear, and is refused by the two that start Ghidra, since Ghidra has
over twenty loaders and some read a text that may declare any function.

What no rule here can see. A program laid as plain bytes inside another one's section, segment or gap, or behind its end: an
installer, a program that unpacks itself, a kernel with a file system in it. So too a program that a table of one does not count,
as some old Apple tools wrote them: only re-identify hints at it, by its count of bytes outside every program. A Windows file with
code for two processors at once.
A Mac kernel built with empty __PRELINK segments is refused though it carries nothing.
"""

from __future__ import annotations

import struct
from typing import NamedTuple

ONE, SEVERAL, INSIDE, BROKEN, NONE = "one", "several", "inside", "broken", "none"
ARM64, X86_64, I386 = 0x0100000C, 0x01000007, 7
SEGMENT, SEGMENT_64, FILESET_ENTRY = 0x01, 0x19, 0x80000035
MAX_COMMANDS, MAX_AREA = 4096, 1 << 20


class Case(NamedTuple):
    """A made-up file, the rule's answer, and the exit code each tool ends with before its reader starts, 0 when it goes on."""

    name: str
    data: bytes
    answer: str
    re_identify: int
    rea: int
    ghidra: int


def segment(name: bytes = b"__TEXT", *, wide: bool = True, big: bool = False, sections: int = 0, slack: bytes = b"") -> bytes:
    """A segment command of `sections` empty sections, and `slack` bytes its length takes in beside them."""
    order, fixed, each = ">" if big else "<", 72 if wide else 56, 80 if wide else 68
    head = struct.pack(order + "II", SEGMENT_64 if wide else SEGMENT, fixed + sections * each + len(slack)) + name.ljust(16, b"\0")
    return head.ljust(fixed - 8, b"\0") + struct.pack(order + "II", sections, 0) + bytes(sections * each) + slack


def mac(*commands: bytes, cpu: int | None = None, kind: int = 2, wide: bool = True, big: bool = False, count: int | None = None,
        area: int | None = None) -> bytes:
    """A Mach-O program of these load commands, or of one plain segment. `count` and `area` lie about them."""
    body = b"".join(commands or (segment(wide=wide, big=big),))
    cpu = cpu if cpu is not None else ARM64 if wide else I386
    numbers = (0xFEEDFACF if wide else 0xFEEDFACE, cpu, 0, kind, len(commands or (b"",)) if count is None else count,
               len(body) if area is None else area, 0)
    return struct.pack((">" if big else "<") + "7I", *numbers) + (bytes(4) if wide else b"") + body


def table(*members: bytes, wide: bool = False, reversed_order: bool = False, count: int | None = None, cpus: tuple[int, ...] = (ARM64, X86_64),
          at: int | None = None) -> bytes:
    """A universal file of these programs, each at the next multiple of 512. `count` and `at`, the first one's place, lie."""
    order = "<" if reversed_order else ">"
    places, body = [], b""
    for member in members:
        places.append(1024 + len(body))
        body += member.ljust((len(member) + 511) // 512 * 512, b"\0")
    if at is not None:
        places[0] = at
    head = struct.pack(order + "II", 0xCAFEBABF if wide else 0xCAFEBABE, len(members) if count is None else count)
    for n, (member, place) in enumerate(zip(members, places, strict=True)):
        numbers = (cpus[n % len(cpus)], n // len(cpus), place, len(member), 9)
        head += struct.pack(order + "IIQQII", *numbers, 0) if wide else struct.pack(order + "5I", *numbers)
    return head.ljust(1024, b"\0") + body


def elf(kind: int = 3, *, big: bool = False) -> bytes:
    """An ELF file header with no section and no segment behind it."""
    return b"\x7fELF" + bytes([2, 2 if big else 1, 1]).ljust(12, b"\0") + struct.pack(
        (">" if big else "<") + "HHIQQQIHHHHHH", kind, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)


def windows() -> bytes:
    """A 64 bit Windows program's headers, with no section."""
    optional = struct.pack("<H", 0x20B).ljust(108, b"\0") + struct.pack("<I", 16) + bytes(128)
    return b"MZ".ljust(60, b"\0") + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, len(optional), 2) + optional


PLAIN = mac()
OTHER = mac(cpu=X86_64)
FILESET = mac(segment(), struct.pack("<II", FILESET_ENTRY, 32) + bytes(24))
PRELINKED = mac(segment(), segment(b"__DATA", sections=2), segment(b"__PRELINK_TEXT", sections=1))
EMPTY = struct.pack("<II", 0x32, 8)
JAVA = b"\xca\xfe\xba\xbe\0\0\0\x41" + b"\x0a\0\x02\0\x03\x07\0\x04" * 64

CASES = (
    # Programs that hold no other.
    Case("elf", elf(), ONE, 0, 0, 0),
    Case("windows", windows(), ONE, 0, 0, 0),
    Case("mac", PLAIN, ONE, 0, 0, 0),
    Case("mac, 32 bit", mac(wide=False), ONE, 0, 0, 0),
    Case("mac, big-endian", mac(big=True), ONE, 0, 0, 9),  # The export has no language for one.
    Case("mac, a segment named almost so", mac(segment(b"__PRELIN"), segment(b"_PRELINK")), ONE, 0, 0, 0),
    Case("mac, a section named so", mac(segment(sections=1)[:72] + b"__PRELINK_TEXT".ljust(80, b"\0")), ONE, 0, 0, 0),
    Case("mac, as many commands as may be", mac(segment(), *[EMPTY] * (MAX_COMMANDS - 1)), ONE, 0, 0, 0),
    Case("mac, as large an area as may be", mac(struct.pack("<II", 0x32, MAX_AREA).ljust(MAX_AREA, b"\0")), ONE, 0, 0, 0),
    Case("table of one", table(PLAIN), ONE, 0, 0, 0),
    Case("table of one, 64 bit", table(PLAIN, wide=True), ONE, 0, 0, 0),
    Case("table of one that ends with its program", table(PLAIN)[:1024 + len(PLAIN)], ONE, 0, 0, 0),
    Case("table of one for another processor", table(PLAIN, cpus=(X86_64,)), ONE, 15, 0, 0),  # A lie, and still one program.
    # A table of several.
    Case("table of two", table(PLAIN, OTHER), SEVERAL, 0, 6, 6),
    Case("table of two, 64 bit", table(PLAIN, OTHER, wide=True), SEVERAL, 0, 6, 6),
    Case("table of two, one with others inside", table(PLAIN, mac(segment(b"__PRELINK_INFO"), cpu=X86_64)), SEVERAL, 7, 6, 6),
    Case("table of two, one broken", table(PLAIN, mac(cpu=X86_64, count=2)), SEVERAL, 8, 6, 6),
    Case("table of 17", table(*[PLAIN] * 17), SEVERAL, 12, 6, 6),
    Case("table that counts 2 and ends", struct.pack(">II", 0xCAFEBABE, 2), SEVERAL, 13, 6, 6),
    Case("table that counts 45, one entry at a program", table(PLAIN, count=45), SEVERAL, 12, 6, 9),
    Case("table that counts 45, 64 bit", table(PLAIN, wide=True, count=45), SEVERAL, 12, 6, 9),
    # One program with others inside.
    Case("kernel collection", mac(kind=12), INSIDE, 7, 7, 7),
    Case("kernel collection, big-endian", mac(kind=12, big=True), INSIDE, 7, 7, 9),
    Case("kernel collection whose kind was changed", FILESET, INSIDE, 7, 7, 7),
    Case("older kernel with its drivers", PRELINKED, INSIDE, 7, 7, 7),
    Case("older kernel, 32 bit", mac(segment(b"__PRELINK_INFO", wide=False), wide=False), INSIDE, 7, 7, 7),
    Case("first phone kernel", mac(segment(b"__PRELINK")), INSIDE, 7, 7, 7),
    Case("older kernel, a zero byte in the name", mac(segment(b"\0_PRELINK_TEXT")), INSIDE, 7, 7, 7),
    Case("kernel collection of a false processor", mac(kind=12, cpu=I386), INSIDE, 7, 7, 7),  # The kind is asked first.
    Case("older kernel, a segment too long", mac(segment(b"__PRELINK_TEXT", slack=bytes(8))), INSIDE, 7, 7, 7),  # The name is.
    Case("mac core dump", mac(kind=4), INSIDE, 7, 7, 7),
    Case("elf core dump", elf(4), INSIDE, 7, 7, 7),
    Case("elf core dump, big-endian", elf(4, big=True), INSIDE, 7, 7, 7),
    Case("table of one kernel collection", table(mac(kind=12)), INSIDE, 7, 7, 7),
    Case("table of one changed collection, 64 bit", table(FILESET, wide=True), INSIDE, 7, 7, 7),
    Case("table of one older kernel", table(PRELINKED), INSIDE, 7, 7, 7),
    # Made to be walked in two ways, or cut short.
    Case("a segment behind another's sections", mac(segment(slack=segment(b"__PRELINK_TEXT"))), BROKEN, 8, 8, 9),
    Case("a segment of the other word size", mac(segment(), segment(b"__PRELINK_TEXT", wide=False)), BROKEN, 8, 8, 9),
    Case("64 bit by its number, 32 bit by its processor", mac(cpu=I386), BROKEN, 8, 8, 9),
    Case("32 bit by its number, 64 bit by its processor", mac(cpu=ARM64, wide=False), BROKEN, 8, 8, 9),
    Case("a command of no length", mac(segment(), bytes(8)), BROKEN, 8, 8, 9),
    Case("a command past the area", mac(struct.pack("<II", 0x32, 4096)), BROKEN, 8, 8, 9),
    Case("more commands than the area holds", mac(count=2), BROKEN, 8, 8, 9),
    Case("one command more than may be", mac(segment(), *[EMPTY] * MAX_COMMANDS), BROKEN, 8, 8, 9),
    Case("an area larger than may be", mac(struct.pack("<II", 0x32, MAX_AREA + 8).ljust(MAX_AREA + 8, b"\0")), BROKEN, 8, 8, 9),
    Case("an area past the end", mac(area=4096), BROKEN, 8, 8, 9),
    Case("mac, cut in its header", PLAIN[:20], BROKEN, 8, 8, 9),
    Case("table of one broken program", table(mac(count=2)), BROKEN, 8, 8, 9),
    Case("table of none", table(count=0), BROKEN, 12, 8, 9),
    Case("table of one table", table(table(PLAIN)), BROKEN, 14, 8, 9),
    Case("table of one archive", table(b"!<arch>\n".ljust(60, b"\0")), BROKEN, 14, 8, 9),
    Case("table of one elf", table(elf()), BROKEN, 14, 8, 9),
    Case("table of one, over the table", table(PLAIN, at=4), BROKEN, 13, 8, 9),
    Case("table of one, its program a byte short", table(PLAIN)[:1023 + len(PLAIN)], BROKEN, 13, 8, 9),
    Case("table of one, past the end", table(PLAIN, at=1 << 30), BROKEN, 13, 8, 9),
    Case("table of one, far past the end", table(PLAIN, wide=True, at=1 << 63), BROKEN, 13, 8, 9),
    Case("reversed table of one", table(PLAIN, reversed_order=True), BROKEN, 11, 8, 11),
    Case("reversed table of two", table(PLAIN, OTHER, reversed_order=True), BROKEN, 11, 8, 11),
    # No program of a kind these tools describe. Several of these hold many.
    Case("java class", JAVA, NONE, 0, 9, 9),
    Case("old dos program", b"MZ".ljust(64, b"\0"), NONE, 0, 9, 9),
    Case("archive of object files", b"!<arch>\n".ljust(68, b" "), NONE, 0, 9, 9),
    Case("apple's shared library cache", b"dyld_v1  arm64e\0".ljust(256, b"\0"), NONE, 0, 9, 9),
    Case("windows crash dump of a program", b"MDMP".ljust(64, b"\0"), NONE, 0, 9, 9),
    Case("windows crash dump of a machine", b"PAGEDU64".ljust(64, b"\0"), NONE, 0, 9, 9),
    Case("text that declares a program", b"<?xml version='1.0'?><PROGRAM>", NONE, 0, 9, 9),
    Case("shell script", b"#!/bin/sh\nexit 0\n", NONE, 0, 9, 9),
)
