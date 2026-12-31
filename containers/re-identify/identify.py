#!/usr/local/bin/python3
"""Knight's re-identify reader, run inside the hardened re-identify image.

It reads one file from standard input, where Knight's in-image wrapper hands
it the bytes it has checked, and prints one JSON object on stdout: the SHA-256
of its bytes, and each program in it with its place, its own hash, its
processor, its format, architecture and word size, its hardening flags, its
sections and, for a PE, its resource types. Nothing else is printed on stdout.
It takes no argument and opens no file.

LIEF does the reading, in one function, `read`, which gathers plain facts of
one program. Every decision is made in pure functions the tests call without
LIEF: `record` finds the programs, `summarize` turns the facts of one into its
part of the output, `capa_applies` says which binaries capa may read, and `rule_ids` keeps the capa rule ids that fit their
pattern. No string from the binary is ever decoded into the output: a section
name goes out as the hex of its bytes, and every other value is a number, a
bool, a word from a fixed set or a rule id held to RULE_ID.

capa reads x86 and x86-64 ELF and PE only. This image holds no capa: the
flare-capa wheel ships no rules, so `capa` is `not_built` where it would apply
and `not_applicable` elsewhere, and the rule id list is empty.

A universal Mach-O file is a table and then whole programs, and LIEF hands back
the first alone. So the program reads the table itself and asks LIEF once for
each; every other file is a list of one.

LIEF hands back what it had read when it stopped, and says so in its log alone.
So the program counts the parts from the file's own headers (`claimed`), and
refuses a file LIEF read only in part (`whole`).

A flag that is false can also mean the program could not see (README.md).

Every list is capped (MAX_SECTIONS, MAX_RESOURCES, MAX_RULES), a section name
is cut to MAX_NAME bytes, stdout holds at most MAX_STDOUT bytes, and the
program keeps its own deadline of DEADLINE_SECONDS. It checks the deadline
whenever Python code runs; a parse stuck inside LIEF's compiled code is ended
five seconds later by a watchdog thread, with exit 1. On any error it prints
one fixed line on stderr, naming no byte of the target, and exits with that
ending's own number (EXIT).

Acronyms: Executable and Linkable Format (ELF), Portable Executable (PE),
JavaScript Object Notation (JSON), Library to Instrument Executable Formats
(LIEF), relocation read-only (RELRO).
"""

from __future__ import annotations

import faulthandler
import hashlib
import json
import re
import signal
import struct
import sys
from itertools import islice
from typing import Any

FORMATS = ("elf", "pe", "macho", "unknown")
ARCHES = ("x86", "x86_64", "arm64", "arm", "other")
RELRO = ("none", "partial", "full", "n/a")
KEYS = ("format", "arch", "bits", "pie", "stripped", "nx", "canary", "fortify", "relro", "wx_segment", "sections",
        "sections_capped", "pe_resource_types", "pe_resource_types_capped", "capa", "capa_rule_ids", "capa_dropped", "artifact_sha256")
FLAGS = ("pie", "stripped", "nx", "canary", "fortify")
# The parser's own pattern (src/knight/parse.py IDENTIFY_RULE_ID); a test holds the two equal.
RULE_ID = re.compile(r"(?=[a-z0-9_/.-]{5,164}\Z)(?:[a-z0-9_][a-z0-9_-]*/)*[a-z0-9_][a-z0-9_-]*\.yml")
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_SECTIONS = 64
MAX_RESOURCES = 64
MAX_RULES = 256
MAX_NAME = 64
MAX_SIZE = 1 << 64
MAX_STDOUT = 256 * 1024
DEADLINE_SECONDS = 600
# Each ending has a number of its own, so Knight can tell them apart: the words on stderr end in sealed output. 1 is what
# the watchdog and Python itself end with. 6 was a file of several programs, which has a record now; no other ending takes it.
EXIT = {"unreadable": 2, "usage": 3, "no input": 4, "deadline": 5, "kernel collection": 7,
        "read in part": 8, "another kind": 9, "output over its cap": 10}


class Deadline(Exception):
    """The analysis ran past DEADLINE_SECONDS."""


class Collection(Exception):
    """The file holds other programs inside it and has no table that names them: a kernel collection, a kernel with its drivers
    linked in, or a core dump. The rule is the one of tests/program_cases.py, to which REA's driver and Ghidra's entry are to be held as well."""


class AnotherKind(Exception):
    """LIEF names the file as something other than an ELF, PE or Mach-O program."""


class ReadInPart(Exception):
    """LIEF did not hand back every part the file's own headers claim, or the headers cannot be followed."""


# A universal Mach-O file starts with one of these and a count of entries, one for each program: the 32 bit form and the
# 64 bit form, each with the numbers of an entry. The format is big-endian; the other order is counted too. A Java class
# starts as the 32 bit form does and has its version, 45 or more, where the count would be. A Mac takes a table of any count
# that fits one memory page, 16 KiB at most, so four times that is looked through for a program's start.
UNIVERSAL = {0xCAFEBABE: "IIIII", 0xCAFEBABF: "IIQQII"}
FIRST_JAVA_VERSION, TABLE_LOOKED_THROUGH = 45, 1 << 16
THIN = frozenset({b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"})


def programs(data: bytes) -> int:
    """How many programs a universal Mach-O header says the file holds; 0 for any other file. The header's word is taken, so
    an entry that points past the end counts too. Only where the header could be a Java class's are the entries read: it is a
    table when one of them points at the start of a thin program."""
    for order in (">", "<"):
        if len(data) >= 8:
            magic, count = struct.unpack_from(order + "II", data)
            if magic not in UNIVERSAL:
                continue
            if magic == 0xCAFEBABE and order == ">" and count >= FIRST_JAVA_VERSION:
                entry = struct.Struct(">" + UNIVERSAL[magic])
                fit = min(count, (min(len(data), TABLE_LOOKED_THROUGH) - 8) // entry.size)
                places = (entry.unpack_from(data, 8 + n * entry.size)[2] for n in range(fit))
                return count if any(data[at:at + 4] in THIN for at in places) else 0
            return count
    return 0


def _unpack(layout: str, data: bytes, at: int) -> tuple[int, ...]:
    """The numbers of `layout` at `at`, or ReadInPart when the file ends before them."""
    if at < 0 or at + struct.calcsize(layout) > len(data):
        raise ReadInPart
    return struct.unpack_from(layout, data, at)


# ELF, by EI_CLASS: the file header after its 16 identity bytes, a program header and a section header.
ELF_LAYOUTS = {1: ("HHIIIIIHHHHHH", "IIIIIIII", "IIIIIIIIII"), 2: ("HHIQQQIHHHHHH", "IIQQQQQQ", "IIQQQQIIQQ")}
PT_DYNAMIC, SHT_DYNSYM = 2, 11


def _elf_claims(data: bytes) -> dict[str, int]:
    """The sections, the segments, whether there is a dynamic table, and the symbols the largest dynamic symbol section
    holds. A file with no section table is whole without one. LIEF reads headers of the standard sizes alone and takes the
    counts from the file header alone, so a file that keeps either another way is one it reads in part. So is one with a
    section name outside its table, since LIEF stops naming there."""
    clazz, order = _unpack("BB", data, 4)
    if clazz not in ELF_LAYOUTS or order not in (1, 2):
        raise ReadInPart
    head, phdr, shdr = ((">" if order == 2 else "<") + layout for layout in ELF_LAYOUTS[clazz])
    _, _, _, _, phoff, shoff, _, _, phsize, phnum, shsize, shnum, names = _unpack(head, data, 16)
    claims = {"sections": shnum, "segments": phnum}
    if phnum:
        if phsize != struct.calcsize(phdr) or not phoff:
            raise ReadInPart
        if any([_unpack(phdr, data, phoff + n * phsize)[0] == PT_DYNAMIC for n in range(phnum)]):
            claims["dynamic"] = 1
    if not shnum:
        # A count too large for the header is kept as the first section header's size, where LIEF does not look. Any size
        # there means a table; an honest first header is all zeros.
        if shoff and shoff + struct.calcsize(shdr) <= len(data) and _unpack(shdr, data, shoff)[5]:
            raise ReadInPart
        return claims
    if shsize != struct.calcsize(shdr) or not shoff or not 0 < names < shnum:
        raise ReadInPart
    headers = [_unpack(shdr, data, shoff + n * shsize) for n in range(shnum)]
    table, size = headers[names][4], headers[names][5]
    if table + size > len(data) or any(header[0] >= size for header in headers):
        raise ReadInPart
    symbols = max((h[5] // (24 if clazz == 2 else 16) for h in headers if h[1] == SHT_DYNSYM), default=0)
    if symbols:
        claims["dynamic_symbols"] = symbols
    return claims


def _pe_claims(data: bytes) -> dict[str, int]:
    """The sections, the data directories, whether there is a load configuration, which the canary flag is read from, and
    whether there are resources, with the entries of their root when its place can be worked out. A section whose bytes
    reach past the end of the file is one of a file cut short: its headers stand at the front and are whole."""
    (at,) = _unpack("<I", data, 60)
    if data[at:at + 4] != b"PE\0\0":
        return {}
    _, sections, _, _, _, optional, _ = _unpack("<HHIIIHH", data, at + 4)
    (magic,) = _unpack("<H", data, at + 24)
    if magic not in (0x10B, 0x20B):
        raise ReadInPart
    first = at + 24 + (112 if magic == 0x20B else 96)
    (count,) = _unpack("<I", data, first - 4)
    claims = {"sections": sections, "directories": count}
    table = [_unpack("<8xIIII16x", data, at + 24 + optional + 40 * n) for n in range(sections)]
    # An uninitialised section may have a size and no place, and then holds nothing in the file.
    if any(raw and pointer and pointer + raw > len(data) for _, _, raw, pointer in table):
        raise ReadInPart
    resources, _ = _unpack("<II", data, first + 8 * 2) if count > 2 else (0, 0)
    config, size = _unpack("<II", data, first + 8 * 10) if count > 10 else (0, 0)
    if config and size:
        claims["load_config"] = 1
    if resources:
        claims["resources"] = 1
        for virtual, address, raw, pointer in table:
            if address <= resources < address + max(virtual, raw):
                named, numbered = _unpack("<HH", data, resources - address + pointer + 12)
                claims["resource_types"] = named + numbered
                break
    return claims


# A thin Mach-O file's magic number, by word size: the header's length, the segment command with where its section count
# is, and the length of that command's fixed part and of one section.
MACHO_LAYOUTS = {0xFEEDFACE: (28, 0x01, 48, 56, 68), 0xFEEDFACF: (32, 0x19, 64, 72, 80)}
# The two limits are the rule's (tests/program_cases.py), far above what a linker writes.
LC_SYMTAB, MAX_COMMANDS, MAX_COMMAND_AREA = 0x02, 4096, 1 << 20
# What says that a program holds others: its kind, a core dump or a kernel collection, the command that names each program of a
# collection, and a segment's name, as Ghidra's own loader asks it, where a zero byte counts as an underscore.
MH_CORE, MH_FILESET, LC_FILESET_ENTRY, PRELINK = 0x04, 0x0C, 0x80000035, b"__PRELINK"
CPU_64 = 0x01000000
SEGMENTS = {0x01, 0x19}


def _macho_claims(data: bytes) -> dict[str, int]:
    """The load commands, the sections of every segment command and the symbols. Raises Collection for a program that holds
    others, and ReadInPart for headers that could be walked another way than here: the word size by the processor and not by
    the first number, or a segment by its sections and not by its length, as Ghidra does."""
    order = next(o for o in "<>" if struct.unpack_from(o + "I", data)[0] in MACHO_LAYOUTS)
    magic, cpu, _, kind, commands, size = _unpack(order + "IIIIII", data, 0)
    start, segment, at_count, fixed, one = MACHO_LAYOUTS[magic]
    if kind in (MH_CORE, MH_FILESET):
        raise Collection
    if bool(cpu & CPU_64) != (magic == 0xFEEDFACF) or start + size > len(data) or commands > MAX_COMMANDS or size > MAX_COMMAND_AREA:
        raise ReadInPart
    claims = {"commands": commands, "sections": 0, "symbols": 0}
    at, end, tables = start, start + size, 0
    for _ in range(commands):
        command, length = _unpack(order + "II", data, at)
        if length < 8 or at + length > end:
            raise ReadInPart
        if command == LC_FILESET_ENTRY:
            raise Collection
        if command in SEGMENTS:
            if command != segment or length < fixed:
                raise ReadInPart
            if data[at + 8:at + 24].replace(b"\0", b"_").startswith(PRELINK):
                raise Collection
            (count,) = _unpack(order + "I", data, at + at_count)
            if fixed + count * one != length:
                raise ReadInPart
            claims["sections"] += count
        elif command == LC_SYMTAB:
            # LIEF reads the first of them alone, so a second could say anything.
            tables += 1
            if tables > 1:
                raise ReadInPart
            claims["symbols"] = _unpack(order + "I", data, at + 12)[0]
        at += length
    return claims


PT_LOAD, PF_X, PF_W = 1, 1, 2
IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE = 0x20000000, 0x80000000
VM_PROT_WRITE, VM_PROT_EXECUTE = 2, 4


def wx_segment(data: bytes, fmt: str) -> bool:
    """Whether a part of the program is both writable and executable as the loader maps it, from the headers the loader
    itself reads, which `claimed` has walked already. For an ELF those are the segments: its section table is no loader's
    business and can say anything. For a PE they are the sections, every one and not the 64 the output lists; but where
    those are said to lie closer than a page of 4,096 bytes, Windows maps the whole file as one piece that is readable,
    writable and executable (one researcher's account, not Microsoft's word, and not seen by Knight). For a Mach-O
    they are the segments with the protection they start with; the most a program may ask for later is not looked at, since
    honest old programs allow themselves everything there. A part of no size maps nothing."""
    if fmt == "elf":
        clazz, order = _unpack("BB", data, 4)
        head, phdr, _ = ((">" if order == 2 else "<") + layout for layout in ELF_LAYOUTS[clazz])
        header = _unpack(head, data, 16)
        flags, size = (1, 6) if clazz == 2 else (6, 5)
        segments = [_unpack(phdr, data, header[4] + n * struct.calcsize(phdr)) for n in range(header[9])]
        return any(s[0] == PT_LOAD and s[size] and s[flags] & PF_W and s[flags] & PF_X for s in segments)
    if fmt == "pe":
        (at,) = _unpack("<I", data, 60)
        _, sections, _, _, _, optional, _ = _unpack("<HHIIIHH", data, at + 4)
        if _unpack("<I", data, at + 24 + 32)[0] < 4096:  # SectionAlignment, at the same place in both widths.
            return True
        table = [_unpack("<8xI4xI16xI", data, at + 24 + optional + 40 * n) for n in range(sections)]
        return any((virtual or raw) and kind & IMAGE_SCN_MEM_WRITE and kind & IMAGE_SCN_MEM_EXECUTE for virtual, raw, kind in table)
    order = next(o for o in "<>" if struct.unpack_from(o + "I", data)[0] in MACHO_LAYOUTS)
    magic, _, _, _, commands, _ = _unpack(order + "IIIIII", data, 0)
    at, segment, at_count, _, _ = MACHO_LAYOUTS[magic]
    for _ in range(commands):
        command, length = _unpack(order + "II", data, at)
        if command == segment:
            (size,) = _unpack(order + ("Q" if segment == 0x19 else "I"), data, at + (32 if segment == 0x19 else 28))
            (starts,) = _unpack(order + "I", data, at + at_count - 4)
            if size and starts & VM_PROT_WRITE and starts & VM_PROT_EXECUTE:
                return True
        at += length
    return False


def claimed(data: bytes) -> dict[str, int]:
    """How many of each part the file's own headers say it holds, read from its bytes without LIEF; empty for a file of none
    of the three formats. Raises ReadInPart for headers that cannot be followed, and Collection for a file that holds others."""
    if data[:4] == b"\x7fELF":
        if data[16:18] in (b"\4\0", b"\0\4"):  # A core dump, in either byte order: a program's memory with its libraries.
            raise Collection
        return _elf_claims(data)
    if data[:2] == b"MZ" and len(data) >= 64:
        return _pe_claims(data)
    if len(data) >= 4 and any(struct.unpack_from(o + "I", data)[0] in MACHO_LAYOUTS for o in "<>"):
        return _macho_claims(data)
    return {}


# LIEF may take the number of dynamic symbols from the hash table, and a resource root may be larger than its header says.
AT_LEAST = frozenset({"dynamic_symbols", "resource_types"})


def whole(claims: dict[str, int], got: dict[str, int]) -> None:
    """Raise ReadInPart unless LIEF handed back every part the headers claim: as many, or no fewer for AT_LEAST."""
    for part, count in claims.items():
        found = got.get(part, 0)
        if found < count or (found > count and part not in AT_LEAST):
            raise ReadInPart


def _got(lief: Any, binary: Any, fmt: str) -> dict[str, int]:
    """How many of each part LIEF handed back, under the names `claimed` gives them."""
    if fmt == "elf":
        entries = list(binary.dynamic_entries)
        # The table's own last entry is NULL, so one that ends otherwise was cut.
        return {"sections": len(binary.sections), "segments": len(binary.segments), "dynamic_symbols": len(binary.dynamic_symbols),
                "dynamic": int(bool(entries) and entries[-1].tag == lief.ELF.DynamicEntry.TAG.NULL)}
    if fmt == "pe":
        root = binary.resources
        return {"sections": len(binary.sections), "directories": len(binary.data_directories),
                "load_config": int(binary.has_configuration), "resources": int(binary.has_resources),
                "resource_types": 0 if root is None else len(root.childs)}
    # LIEF adds symbols it learns of from the import and export tables, also when it could read none of the symbol table's.
    own = lief.MachO.Symbol.ORIGIN.SYMTAB
    return {"commands": len(binary.commands), "sections": len(binary.sections),
            "symbols": sum(symbol.origin == own for symbol in binary.symbols)}


def _read_whole(lief: Any, data: bytes, binary: Any, fmt: str, claims: dict[str, int]) -> Any:
    """`binary`, once it holds every part `claims` names, or ReadInPart. LIEF works out how many dynamic symbols an ELF has
    from its hash table, its relocations and its section header, and may take too few for a very large library, so an ELF
    short of those alone is read once more, counted by the section header."""
    got = _got(lief, binary, fmt)
    if fmt == "elf" and got["dynamic_symbols"] < claims.get("dynamic_symbols", 0):
        config = lief.ELF.ParserConfig()
        config.count_mtd = lief.ELF.ParserConfig.DYNSYM_COUNT.SECTION
        binary = lief.ELF.parse(data, config)
        if binary is None:
            raise ReadInPart
        got = _got(lief, binary, fmt)
    whole(claims, got)
    # A dynamic symbol table LIEF found and took nothing from: its symbols always start with an empty one.
    if fmt == "elf" and binary.has(lief.ELF.DynamicEntry.TAG.SYMTAB) and not got["dynamic_symbols"]:
        raise ReadInPart
    return binary


def capa_applies(fmt: str, arch: str) -> bool:
    """capa reads x86 and x86-64 ELF and PE alone."""
    return fmt in ("elf", "pe") and arch in ("x86", "x86_64")


def rule_ids(paths: list[str]) -> tuple[list[str], int]:
    """The rule ids that fully match RULE_ID, at most MAX_RULES of them, and how many were dropped."""
    kept: list[str] = []
    dropped = 0
    for path in paths:
        if isinstance(path, str) and RULE_ID.fullmatch(path) and len(kept) < MAX_RULES:
            kept.append(path)
        else:
            dropped += 1
    return kept, dropped


def _flag(value: Any) -> bool:
    return value is True


def _count(value: Any) -> int:
    return value if type(value) is int and 0 <= value < MAX_SIZE else 0


def _section(section: dict[str, Any]) -> dict[str, Any]:
    name = section.get("name")
    raw = bytes(name[:MAX_NAME]) if isinstance(name, (bytes, bytearray)) else b""
    return {"name_hex": raw.hex(), "size": _count(section.get("size")), "exec": _flag(section.get("exec")),
            "write": _flag(section.get("write"))}


def summarize(facts: dict[str, Any]) -> dict[str, Any]:
    """The output object for the facts `read` gathered: every key of KEYS and no other, each value from a fixed set,
    a number, a bool, hex or a rule id. Raises ValueError when the facts hold no SHA-256."""
    sha = facts.get("sha256")
    if not isinstance(sha, str) or SHA256.fullmatch(sha) is None:
        raise ValueError("no artifact sha256")
    fmt = facts.get("format") if facts.get("format") in FORMATS else "unknown"
    arch = facts.get("arch") if facts.get("arch") in ARCHES else "other"
    relro = facts.get("relro") if facts.get("relro") in RELRO else "n/a"
    sections = [s for s in facts.get("sections") or [] if isinstance(s, dict)]
    resources = [r for r in facts.get("pe_resource_types") or [] if type(r) is int and 0 <= r < 1 << 32]
    capa, kept, dropped = "not_applicable", [], 0
    if capa_applies(str(fmt), str(arch)):
        paths = facts.get("capa_paths")
        if isinstance(paths, list):
            capa = "ran"
            kept, dropped = rule_ids(paths)
        else:
            capa = "not_built"
    out: dict[str, Any] = {
        "format": fmt,
        "arch": arch,
        "bits": 64 if facts.get("bits") == 64 else 32,
        **{flag: _flag(facts.get(flag)) for flag in FLAGS},
        "relro": relro,
        "wx_segment": _flag(facts.get("wx_segment")),
        "sections": [_section(s) for s in sections[:MAX_SECTIONS]],
        "sections_capped": len(sections) > MAX_SECTIONS,
        "pe_resource_types": resources[:MAX_RESOURCES] if fmt == "pe" else [],
        "pe_resource_types_capped": fmt == "pe" and len(resources) > MAX_RESOURCES,
        "capa": capa,
        "capa_rule_ids": kept,
        "capa_dropped": dropped,
        "artifact_sha256": sha,
    }
    return {key: out[key] for key in KEYS}


def _name(name: str | bytes) -> str:
    """A symbol name as LIEF hands it, text or bytes, for the decisions alone: it never reaches the output."""
    return name if isinstance(name, str) else bytes(name).decode("latin-1")


def _elf(lief: Any, binary: Any, facts: dict[str, Any]) -> None:
    names = {_name(symbol.name) for symbol in binary.dynamic_symbols}
    facts["stripped"] = not binary.has_section(".symtab")
    facts["canary"] = "__stack_chk_fail" in names
    facts["fortify"] = any(n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail" for n in names)
    # Only a program header can ask for relocation read-only, so a file with none, such as an object file, has no word for it.
    relro = "none" if len(binary.segments) else "n/a"
    if binary.has(lief.ELF.Segment.TYPE.GNU_RELRO):
        tag, entry_flag = lief.ELF.DynamicEntry.TAG, lief.ELF.DynamicEntryFlags.FLAG
        flags, flags_1 = binary.get(tag.FLAGS), binary.get(tag.FLAGS_1)
        now = (binary.has(tag.BIND_NOW) or (flags is not None and flags.has(entry_flag.BIND_NOW))
               or (flags_1 is not None and flags_1.has(entry_flag.NOW)))
        relro = "full" if now else "partial"
    facts["relro"] = relro
    kinds = lief.ELF.Section.FLAGS
    facts["sections"] = [{"name": bytes(s.fullname), "size": s.size, "exec": s.has(kinds.EXECINSTR),
                          "write": s.has(kinds.WRITE)} for s in islice(binary.sections, MAX_SECTIONS + 1)]


def _pe(lief: Any, binary: Any, facts: dict[str, Any]) -> None:
    config = binary.load_configuration if binary.has_configuration else None
    facts["stripped"] = binary.header.numberof_symbols == 0
    facts["canary"] = config is not None and config.security_cookie != 0
    facts["relro"] = "n/a"
    kinds = lief.PE.Section.CHARACTERISTICS
    facts["sections"] = [{"name": bytes(s.fullname), "size": s.size, "exec": s.has_characteristic(kinds.MEM_EXECUTE),
                          "write": s.has_characteristic(kinds.MEM_WRITE)}
                         for s in islice(binary.sections, MAX_SECTIONS + 1)]
    root = binary.resources
    facts["pe_resource_types"] = [] if root is None else [n.id for n in islice(root.childs, MAX_RESOURCES + 1)]


def _macho(binary: Any, facts: dict[str, Any]) -> None:
    names = {_name(function.name) for function in binary.imported_functions}
    facts["stripped"] = not any(s.category == s.CATEGORY.LOCAL for s in binary.symbols)
    facts["canary"] = "___stack_chk_fail" in names
    facts["fortify"] = any(n.startswith("___") and n.endswith("_chk") and n != "___stack_chk_fail" for n in names)
    facts["relro"] = "n/a"
    sections = []
    for s in islice(binary.sections, MAX_SECTIONS + 1):
        protection = s.segment.init_protection if s.segment is not None else 0
        sections.append({"name": bytes(s.fullname), "size": s.size, "exec": bool(protection & 4),
                         "write": bool(protection & 2)})
    facts["sections"] = sections


def read(data: bytes) -> dict[str, Any]:
    """The plain facts of the binary whose bytes are `data`, read with LIEF: the only function that imports it. `record`
    hands it one program at a time. Raises Collection for one that holds others, ReadInPart for a program LIEF did not read
    whole, and AnotherKind for one LIEF names as something else."""
    claims = claimed(data)
    import lief

    lief.logging.disable()
    facts: dict[str, Any] = {"format": "unknown", "arch": "other", "bits": 32, "relro": "n/a", "sections": [],
                             "pe_resource_types": [], "capa_paths": None, "sha256": hashlib.sha256(data).hexdigest()}
    binary = lief.parse(data)
    kinds = {lief.Binary.FORMATS.ELF: "elf", lief.Binary.FORMATS.PE: "pe", lief.Binary.FORMATS.MACHO: "macho"}
    if binary is None:
        if claims:
            raise ReadInPart
        return facts
    # A Windows object file is another class in LIEF, with no `format` to ask for.
    fmt = kinds.get(getattr(binary, "format", None))
    if fmt is None:
        raise AnotherKind
    if not claims:
        raise ReadInPart
    binary = _read_whole(lief, data, binary, fmt, claims)
    # The abstract header: an ELF, PE or Mach-O binary's own header holds no architecture or word size.
    header = binary.abstract.header
    arch = lief.Header.ARCHITECTURES
    facts["format"] = fmt
    facts["arch"] = {arch.X86: "x86", arch.X86_64: "x86_64", arch.ARM64: "arm64", arch.ARM: "arm"}.get(
        header.architecture, "other")
    facts["bits"] = 64 if header.is_64 else 32
    facts["pie"] = bool(binary.is_pie)
    facts["nx"] = bool(binary.has_nx)
    facts["wx_segment"] = wx_segment(data, fmt)
    if facts["format"] == "elf":
        _elf(lief, binary, facts)
    elif facts["format"] == "pe":
        _pe(lief, binary, facts)
    else:
        _macho(binary, facts)
    return facts


# --- one record for every program of a file (M7, the universal record's plan) -------------------------------------

RECORD_KEYS = ("artifact_sha256", "container", "outside_bytes", "programs")
PROGRAM_KEYS = ("offset", "size", "sha256", "cpu_type", "cpu_subtype", "after_bytes", *(key for key in KEYS if key != "artifact_sha256"))
MAX_PROGRAMS = 16
# A processor subtype's top byte holds capability bits, which the table and the program may set apart.
SUBTYPE = 0x00FFFFFF
SHT_NOBITS = 8


class Refused(Exception):
    """Why no record is made of a universal file, and the place in its table, from 1, or 0 for the table as a whole."""

    def __init__(self, why: str, place: int = 0) -> None:
        super().__init__(why)
        self.why, self.place = why, place


# Each refusal with an exit code of its own past EXIT's, and what it says. None of them says the file is clean: it was not looked at.
REFUSALS = {
    "reversed table": (11, "the table is written in the reversed byte order, which no Mac reads"),
    "program count": (12, f"the table names no program, or more than {MAX_PROGRAMS}"),
    "program place": (13, "it lies outside the file, over the table or over another program"),
    "no plain program": (14, "it does not start as a plain Mac program does"),
    "processor": (15, "its processor is not the one the table names, or the table names that processor twice"),
    "read in part": (EXIT["read in part"], "it could not be read whole"),
    "kernel collection": (EXIT["kernel collection"], "it holds other programs inside it, as a kernel collection or a core dump does"),
    "another kind": (EXIT["another kind"], "it is of a kind this reader does not describe"),
}


def refusal(refused: Refused) -> tuple[int, str]:
    """The exit code and the one line for `refused`: fixed words and a place, and no byte of the file."""
    code, words = REFUSALS[refused.why]
    where = f"program {refused.place} of the file was not looked at: " if refused.place else "the file was not looked at: "
    return code, f"re-identify: {where}{words}"


def _places(data: bytes) -> list[tuple[int, int, int, int]]:
    """The offset, size, processor type and subtype of each program a universal header names, in the table's order. The
    whole table is held before any program is read: each inside the file, past the table, over no other, starting as a
    plain Mac program does, and for the processor that program's own first bytes name, each processor once."""
    if struct.unpack_from("<I", data)[0] in UNIVERSAL:
        raise Refused("reversed table")
    magic, count = struct.unpack_from(">II", data)
    if not 1 <= count <= MAX_PROGRAMS:
        raise Refused("program count")
    entry = struct.Struct(">" + UNIVERSAL[magic])
    end_of_table = 8 + count * entry.size
    if end_of_table > len(data):
        raise Refused("program place", 1 + (len(data) - 8) // entry.size)
    found: list[tuple[int, int, int, int]] = []
    seen: set[tuple[int, int]] = set()
    for place in range(1, count + 1):
        cpu, subtype, offset, size, *_ = entry.unpack_from(data, 8 + (place - 1) * entry.size)
        if offset < end_of_table or offset + size > len(data) or any(offset < o + s and o < offset + size for o, s, _, _ in found):
            raise Refused("program place", place)
        order = next((o for o in "<>" if size >= 28 and struct.unpack_from(o + "I", data, offset)[0] in MACHO_LAYOUTS), None)
        if order is None:
            raise Refused("no plain program", place)
        own_cpu, own_subtype = struct.unpack_from(order + "II", data, offset + 4)
        if (own_cpu, own_subtype & SUBTYPE) != (cpu, subtype & SUBTYPE) or (cpu, subtype & SUBTYPE) in seen:
            raise Refused("processor", place)
        seen.add((cpu, subtype & SUBTYPE))
        found.append((offset, size, own_cpu, own_subtype))
    return found


def _nonzero(data: bytes) -> int:
    return len(data) - data.count(0)


def _elf_end(data: bytes) -> int:
    clazz, order = _unpack("BB", data, 4)
    head, phdr, shdr = ((">" if order == 2 else "<") + layout for layout in ELF_LAYOUTS[clazz])
    _, _, _, _, phoff, shoff, _, _, phsize, phnum, shsize, shnum, _ = _unpack(head, data, 16)
    ends = [16 + struct.calcsize(head), phoff + phnum * phsize, shoff + shnum * shsize]
    offset, size = (2, 5) if clazz == 2 else (1, 4)
    ends += [p[offset] + p[size] for p in (_unpack(phdr, data, phoff + n * phsize) for n in range(phnum))]
    return max(ends + [s[4] + s[5] for s in (_unpack(shdr, data, shoff + n * shsize) for n in range(shnum)) if s[1] != SHT_NOBITS])


def _pe_end(data: bytes) -> int:
    (at,) = _unpack("<I", data, 60)
    _, sections, _, symbols, count, optional, _ = _unpack("<HHIIIHH", data, at + 4)
    (magic,) = _unpack("<H", data, at + 24)
    table = at + 24 + optional
    ends = [table + 40 * sections]
    ends += [pointer + raw for raw, pointer in (_unpack("<II", data, table + 40 * n + 16) for n in range(sections)) if raw and pointer]
    if symbols:
        # The symbol table, 18 bytes a symbol, and the string table behind it, whose first number is its own length.
        strings = symbols + 18 * count
        ends.append(strings + (_unpack("<I", data, strings)[0] if strings + 4 <= len(data) else 0))
    first = at + 24 + (112 if magic == 0x20B else 96)
    if _unpack("<I", data, first - 4)[0] > 4:
        # The certificate directory is the one whose address is a place in the file.
        ends.append(sum(_unpack("<II", data, first + 8 * 4)))
    return max(ends)


def _macho_end(data: bytes) -> int:
    order = next(o for o in "<>" if struct.unpack_from(o + "I", data)[0] in MACHO_LAYOUTS)
    magic, _, _, _, commands, size = _unpack(order + "IIIIII", data, 0)
    at, segment = MACHO_LAYOUTS[magic][:2]
    ends = [at + size]
    for _ in range(commands):
        command, length = _unpack(order + "II", data, at)
        # The segment command of the program's own word size alone: `_macho_claims` has refused the other kind.
        if command == segment:
            ends.append(sum(_unpack(order + ("QQ" if segment == 0x19 else "II"), data, at + (40 if segment == 0x19 else 32))))
        elif command == LC_SYMTAB:
            symbols, count, strings, bytes_of_them = _unpack(order + "IIII", data, at + 8)
            ends += [symbols + count * (16 if magic == 0xFEEDFACF else 12), strings + bytes_of_them]
        at += length
    return max(ends)


def after_bytes(data: bytes, fmt: str) -> int | None:
    """How many bytes that are not zero lie past the end of all the program's own headers describe: a second program put
    behind the first one, inside its size, shows here. A header that describes more than there is lies or is of a file cut
    short, and would cover what lies behind: ReadInPart. None, not measured, for a file of no format the reader knows."""
    ends = {"elf": _elf_end, "pe": _pe_end, "macho": _macho_end}
    if fmt not in ends:
        return None
    end = ends[fmt](data)
    if end > len(data):
        raise ReadInPart
    return _nonzero(data[end:])


def _program(data: bytes, offset: int, cpu: int, subtype: int) -> dict[str, Any]:
    """One program's entry: where it is, its own hash and processor, and all `summarize` says of it."""
    out = summarize(read(data))
    entry = {**out, "offset": offset, "size": len(data), "sha256": out["artifact_sha256"], "cpu_type": cpu, "cpu_subtype": subtype,
             "after_bytes": after_bytes(data, out["format"])}
    return {key: entry[key] for key in PROGRAM_KEYS}


def record(data: bytes) -> dict[str, Any]:
    """The record of a whole file: every program a universal Mach-O header names, LIEF asked once for each, or the one
    program any other file is, with how many non-zero bytes lie in no program. `cpu_type` and `cpu_subtype` are the Mach-O
    header's own numbers, 0 for a file of another format. Raises Refused for a universal file it makes no record of, and what
    `read` raises for any other."""
    sha = hashlib.sha256(data).hexdigest()
    if not programs(data) and not (len(data) >= 8 and data[:8] in (struct.pack(">II", m, 0) for m in UNIVERSAL)):
        cpu, subtype = 0, 0
        order = next((o for o in "<>" if len(data) >= 28 and struct.unpack_from(o + "I", data)[0] in MACHO_LAYOUTS), None)
        if order is not None:
            cpu, subtype = struct.unpack_from(order + "II", data, 4)
        return {"artifact_sha256": sha, "container": "single", "outside_bytes": 0, "programs": [_program(data, 0, cpu, subtype)]}
    places = _places(data)
    entry = struct.calcsize(">" + UNIVERSAL[struct.unpack_from(">I", data)[0]])
    outside, at = 0, 8 + len(places) * entry
    for offset, size, _, _ in sorted(places):
        outside += _nonzero(data[at:offset])
        at = offset + size
    described = []
    for place, (offset, size, cpu, subtype) in enumerate(places, start=1):
        try:
            described.append(_program(data[offset:offset + size], offset, cpu, subtype))
        except ReadInPart:
            raise Refused("read in part", place) from None
        except Collection:
            raise Refused("kernel collection", place) from None
        except AnotherKind:
            raise Refused("another kind", place) from None
    return {"artifact_sha256": sha, "container": "universal", "outside_bytes": outside + _nonzero(data[at:]), "programs": described}


def _deadline(signum: int, frame: Any) -> None:
    raise Deadline


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("re-identify: usage: identify.py, with the binary on standard input", file=sys.stderr)
        return EXIT["usage"]
    signal.signal(signal.SIGALRM, _deadline)
    signal.alarm(DEADLINE_SECONDS)
    try:
        handed = sys.stdin.buffer.read()
        if not handed:
            print("re-identify: no binary arrived on standard input", file=sys.stderr)
            return EXIT["no input"]
        text = json.dumps(record(handed), separators=(",", ":"), sort_keys=False)
    except Deadline:
        print(f"re-identify: the analysis ran past its {DEADLINE_SECONDS} second deadline", file=sys.stderr)
        return EXIT["deadline"]
    except Refused as refused:
        code, words = refusal(refused)
        print(words, file=sys.stderr)
        return code
    except Collection:
        print("re-identify: the file holds other programs inside it, as a kernel collection or a core dump does; take each program "
              "out and hand it over alone", file=sys.stderr)
        return EXIT["kernel collection"]
    except AnotherKind:
        print("re-identify: the file is of a kind this reader does not describe, such as an object file", file=sys.stderr)
        return EXIT["another kind"]
    except ReadInPart:
        print("re-identify: the file could not be read whole, so nothing is said of it; it is cut short, damaged, or made to "
              "look so", file=sys.stderr)
        return EXIT["read in part"]
    except Exception as exc:
        # The exception's class name is Python's or LIEF's own word, never text read from the target.
        print(f"re-identify: the binary could not be read ({type(exc).__name__})", file=sys.stderr)
        return EXIT["unreadable"]
    finally:
        signal.alarm(0)
    data = (text + "\n").encode("ascii")
    if len(data) > MAX_STDOUT:
        print(f"re-identify: the output passed its {MAX_STDOUT} byte cap", file=sys.stderr)
        return EXIT["output over its cap"]
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    # The alarm waits for Python to run, so a hang inside LIEF is ended by this thread instead, with exit 1 and where the
    # program stood, in lines of its own files alone.
    faulthandler.dump_traceback_later(DEADLINE_SECONDS + 5, exit=True)
    sys.exit(main(sys.argv))
