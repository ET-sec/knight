"""containers/re-identify/identify.py's decisions, held without LIEF (milestone M7).

The program reads a binary with LIEF in one function, `read`, and makes every decision in pure functions:
`summarize` turns the facts `read` gathers into the one JSON object the image prints, `capa_applies` says which
binaries capa may read, and `rule_ids` keeps the capa rule ids that fit their pattern and counts the rest. The tests
load the program by its path with bytecode writing off, so no __pycache__ lands in the build folder, and never import
LIEF: each one hands `summarize` a facts dict of its own.

What they hold: the program reads its binary from standard input and names no path, no string from a binary reaches the
output as text (a section name goes out as hex alone), capa applies to x86 and x86-64 ELF and PE only, every list is
capped, a rule id off its pattern is dropped and counted, and the output keys are exactly the documented set.

Acronyms: Executable and Linkable Format (ELF), Portable Executable (PE), JavaScript Object Notation (JSON).
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import struct
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

from knight import parse

FOLDER = Path(__file__).resolve().parent.parent / "containers/re-identify"
KEYS = {"format", "arch", "bits", "pie", "stripped", "nx", "canary", "fortify", "relro", "wx_segment", "sections",
        "sections_capped", "pe_resource_types", "pe_resource_types_capped", "capa", "capa_rule_ids", "capa_dropped", "artifact_sha256"}
CLOSED = {
    "format": {"elf", "pe", "macho", "unknown"},
    "arch": {"x86", "x86_64", "arm64", "arm", "other"},
    "relro": {"none", "partial", "full", "n/a"},
    "capa": {"ran", "not_applicable", "not_built"},
}
RULE_ID = re.compile(r"(?=[a-z0-9_/.-]{5,164}\Z)(?:[a-z0-9_][a-z0-9_-]*/)*[a-z0-9_][a-z0-9_-]*\.yml")
HEX = re.compile(r"(?:[0-9a-f]{2})*")
SHA = "ab" * 32


@pytest.fixture(scope="module")
def identify() -> ModuleType:
    spec = importlib.util.spec_from_file_location("re_identify_under_test", FOLDER / "identify.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    assert "lief" not in vars(module), "the program imports LIEF inside read() alone"
    return module


def facts(**changes: Any) -> dict[str, Any]:
    """The facts `read` would gather for a small x86-64 ELF, with `changes` over them."""
    base: dict[str, Any] = {
        "format": "elf", "arch": "x86_64", "bits": 64, "pie": True, "stripped": True, "nx": True, "canary": True,
        "fortify": True, "relro": "full", "wx_segment": False,
        "sections": [{"name": b".text", "size": 4096, "exec": True, "write": False}],
        "pe_resource_types": [], "capa_paths": None, "sha256": SHA,
    }
    base.update(changes)
    return base


def strings(value: Any, key: str = "") -> list[tuple[str, str]]:
    """Every string in `value` with the key it sits under, walking lists and objects."""
    if isinstance(value, str):
        return [(key, value)]
    if isinstance(value, dict):
        return [found for k, v in value.items() for found in strings(v, k)]
    if isinstance(value, list):
        return [found for v in value for found in strings(v, key)]
    return []


def _stdin(data: bytes) -> io.TextIOWrapper:
    """A standard input whose buffer holds `data`, as the wrapper's pipe hands the program its binary."""
    return io.TextIOWrapper(io.BytesIO(data))


def test_identify_reads_its_binary_from_stdin_and_names_no_path(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
    """The wrapper hands the image its binary on standard input, so the program takes no argument, opens
    no file and answers with the SHA-256 of the bytes it was handed."""
    binary = bytes(_elf())
    seen: list[bytes] = []

    def read(data: bytes) -> dict[str, Any]:
        seen.append(data)
        return facts(sha256=hashlib.sha256(data).hexdigest())

    # The deadline's alarm belongs to the process, which here is pytest's, so main sets a stand-in's.
    monkeypatch.setattr(identify, "signal", SimpleNamespace(SIGALRM=14, signal=lambda *_: None, alarm=lambda _: 0))
    monkeypatch.setattr(identify, "read", read)
    monkeypatch.setattr(sys, "stdin", _stdin(binary))
    assert identify.main(["identify.py"]) == 0
    out, err = capsysbinary.readouterr()
    assert seen == [binary] and err == b""
    assert json.loads(out)["artifact_sha256"] == hashlib.sha256(binary).hexdigest()
    # An argument is refused before standard input is read, and the refusal repeats nothing of it.
    monkeypatch.setattr(sys, "stdin", _stdin(binary))
    assert identify.main(["identify.py", "/work/target.bin"]) == identify.EXIT["usage"]
    out, err = capsysbinary.readouterr()
    assert out == b"" and err == b"re-identify: usage: identify.py, with the binary on standard input\n" and len(seen) == 1
    # No input is no binary: a call that hands the tool nothing gets /dev/null, and the answer is an error.
    monkeypatch.setattr(sys, "stdin", _stdin(b""))
    assert identify.main(["identify.py"]) == identify.EXIT["no input"]
    out, err = capsysbinary.readouterr()
    assert out == b"" and err == b"re-identify: no binary arrived on standard input\n" and len(seen) == 1
    # The program opens no file, and neither its README nor its Dockerfile tells anyone to mount one.
    source = (FOLDER / "identify.py").read_text(encoding="utf-8")
    assert not re.search(r"\bopen\(|\bPath\(|argv\[1\]|read_bytes", source)
    for name in ("README.md", "Dockerfile"):
        text = (FOLDER / name).read_text(encoding="utf-8")
        assert "standard input" in text and not re.search(r"(?i)path of the binary|mounted", text), name


def test_identify_output_holds_no_decoded_text(identify: ModuleType) -> None:
    name = "‮.text".encode() + b"\x1b[31m"
    out = identify.summarize(facts(sections=[{"name": name, "size": 16, "exec": True, "write": True}],
                                   capa_paths=["anti-analysis/obfuscation/x.yml", "Bad Path.yml"]))
    assert out["sections"] == [{"name_hex": name.hex(), "size": 16, "exec": True, "write": True}]
    found = strings(out)
    assert found, "the output holds strings to check"
    for key, text in found:
        assert (text in CLOSED.get(key, ()) or (key in ("name_hex", "artifact_sha256") and HEX.fullmatch(text))
                or (key == "capa_rule_ids" and RULE_ID.fullmatch(text))), (key, text)
    assert "‮" not in repr(out) and "\x1b" not in repr(out) and ".text" not in repr(out)


def test_off_set_values_fall_to_their_fixed_words(identify: ModuleType) -> None:
    out = identify.summarize(facts(format="\x1b[31melf", arch="mips", relro="partly", bits=16, pie="yes"))
    assert (out["format"], out["arch"], out["relro"], out["bits"], out["pie"]) == ("unknown", "other", "n/a", 32, False)
    with pytest.raises(ValueError):
        identify.summarize(facts(sha256="AB" * 32))


@pytest.mark.parametrize("fmt", ["elf", "pe"])
@pytest.mark.parametrize("arch", ["x86", "x86_64"])
def test_capa_runs_only_for_x86_and_x86_64_pe_and_elf(identify: ModuleType, fmt: str, arch: str) -> None:
    assert identify.capa_applies(fmt, arch) is True
    assert identify.summarize(facts(format=fmt, arch=arch))["capa"] == "not_built"
    assert identify.summarize(facts(format=fmt, arch=arch, capa_paths=[]))["capa"] == "ran"


@pytest.mark.parametrize(("fmt", "arch"), [("elf", "arm64"), ("macho", "x86_64"), ("unknown", "x86_64"),
                                           ("unknown", "other"), ("pe", "arm64"), ("elf", "arm")])
def test_capa_does_not_apply_elsewhere(identify: ModuleType, fmt: str, arch: str) -> None:
    assert identify.capa_applies(fmt, arch) is False
    out = identify.summarize(facts(format=fmt, arch=arch, capa_paths=["a.yml"]))
    assert (out["capa"], out["capa_rule_ids"], out["capa_dropped"]) == ("not_applicable", [], 0)


def test_sections_and_resources_are_capped(identify: ModuleType) -> None:
    many = [{"name": bytes([n % 256]), "size": n, "exec": False, "write": False} for n in range(1000)]
    out = identify.summarize(facts(format="pe", relro="n/a", sections=many, pe_resource_types=list(range(1000))))
    assert len(out["sections"]) == 64 and out["sections_capped"] is True
    assert out["sections"][63] == {"name_hex": "3f", "size": 63, "exec": False, "write": False}
    assert out["pe_resource_types"] == list(range(64)) and out["pe_resource_types_capped"] is True
    full = identify.summarize(facts(format="pe", relro="n/a", pe_resource_types=list(range(64))))
    assert len(full["pe_resource_types"]) == 64 and full["pe_resource_types_capped"] is False
    few = identify.summarize(facts(sections=many[:64]))
    assert len(few["sections"]) == 64 and few["sections_capped"] is False
    off = identify.summarize(facts(pe_resource_types=list(range(1000))))
    assert off["pe_resource_types"] == [] and off["pe_resource_types_capped"] is False, "off PE the list is empty"


def test_rule_ids_outside_the_pattern_are_dropped_and_counted(identify: ModuleType) -> None:
    good = ["anti-analysis/anti-vm/vm-detection/check-for-cpuid.yml", "host-interaction/file-system/read.yml"]
    kept, dropped = identify.rule_ids([good[0], "Host-Interaction/x.yml", "host interaction/x.yml",
                                       "a" * 161 + ".yml", good[1]])
    assert (kept, dropped) == (good, 3)
    assert identify.rule_ids(["a" * 160 + ".yml"]) == (["a" * 160 + ".yml"], 0)
    kept, dropped = identify.rule_ids([f"r/{n}.yml" for n in range(300)])
    assert (len(kept), dropped) == (256, 44)
    out = identify.summarize(facts(capa_paths=[good[0], "Bad.yml"]))
    assert (out["capa"], out["capa_rule_ids"], out["capa_dropped"]) == ("ran", [good[0]], 1)


def _printed(program: dict[str, Any], size: int = 4096) -> dict[str, Any]:
    """The whole output around what `summarize` says of a file of one program, as `record` lays it out."""
    sha = program["artifact_sha256"]
    inside = {"offset": 0, "size": size, "sha256": sha, "cpu_type": 0, "cpu_subtype": 0, "after_bytes": 0, **program}
    del inside["artifact_sha256"]
    return {"artifact_sha256": sha, "container": "single", "outside_bytes": 0, "programs": [inside]}


def test_the_reader_and_the_parser_hold_a_rule_id_to_one_pattern(identify: ModuleType) -> None:
    """The reader kept `/x.yml` and `a//b.yml`, which the parser refuses, and with them the whole record."""
    assert identify.RULE_ID.pattern == parse.IDENTIFY_RULE_ID.pattern == RULE_ID.pattern
    assert identify.KEYS == (*parse.IDENTIFY_PROGRAM_KEYS[6:], "artifact_sha256")
    kept, dropped = identify.rule_ids(["/x.yml", "a//b.yml", "-x.yml", "a/-b.yml", "a/.yml", "a/b.yml", "a/b.yml\n"])
    assert (kept, dropped) == (["a/b.yml"], 6)
    out = _printed(identify.summarize(facts(capa_paths=["/x.yml", "a/b.yml"], pe_resource_types=[])))
    [record] = parse.re_identify_v1((json.dumps(out, separators=(",", ":")) + "\n").encode())
    [one] = record["programs"]
    assert (one["capa_rule_ids"], one["capa_dropped"]) == (["a/b.yml"], 1)


def _universal(offsets: list[int], *, wide: bool = False, swapped: bool = False, size: int = 4096) -> bytes:
    """A universal Mach-O file's header with one entry per offset, over `size` bytes: 32 or 64 bit entries, in the big
    byte order the format uses or the other one, which LIEF reads as well."""
    order = "<" if swapped else ">"
    entry = "IIQQII" if wide else "IIIII"
    head = struct.pack(order + "II", 0xCAFEBABF if wide else 0xCAFEBABE, len(offsets))
    for offset in offsets:
        head += struct.pack(order + entry, *((0x01000007, 3, offset, 64, 12, 0) if wide else (0x01000007, 3, offset, 64, 12)))
    return head.ljust(size, b"\0")


def _elf(*, sections: int = 3, segments: int = 1, named: bool = True, wide: bool = True, big: bool = False) -> bytearray:
    """An ELF file's bytes: its header, `segments` program headers, the first one PT_DYNAMIC, and `sections` section headers,
    the second a dynamic symbol table of 4 symbols and the last the section names."""
    order = ">" if big else "<"
    head = struct.Struct(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"))
    phdr = struct.Struct(order + ("IIQQQQQQ" if wide else "IIIIIIII"))
    shdr = struct.Struct(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"))
    symbol = 24 if wide else 16
    phoff = 16 + head.size
    shoff = phoff + segments * phdr.size
    names = shoff + sections * shdr.size
    data = bytearray(b"\x7fELF" + bytes([2 if wide else 1, 2 if big else 1, 1]) + bytes(9))
    data += head.pack(3, 62, 1, 0, phoff if segments else 0, shoff if sections else 0, 0, phoff, phdr.size, segments, shdr.size,
                      sections, sections - 1 if sections and named else 0)
    for n in range(segments):
        data += phdr.pack(*((2 if n == 0 else 1), *[0] * 7))
    for n in range(sections):
        kind, size, entry = (11, 4 * symbol, symbol) if n == 1 else (3, 32, 0) if n == sections - 1 else (0, 0, 0)
        data += shdr.pack(0, kind, 0, 0, names, size, 0, 0, 0, entry)
    return data + bytes(128)


def _pe(*, sections: int = 2, directories: int = 16, load_config: bool = True, resources: int = 3, wide: bool = True) -> bytearray:
    """A PE file's bytes: the Disk Operating System (DOS) and PE headers, the data directories, the section table and a resource root."""
    optional = (112 if wide else 96) + 8 * directories
    table = 64 + 24 + optional
    raw = table + 40 * sections
    data = bytearray(b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0")
    data += struct.pack("<HHIIIHH", 0x8664, sections, 0, 0, 0, optional, 0)
    head = bytearray(struct.pack("<H", 0x20B if wide else 0x10B).ljust(optional, b"\0"))
    struct.pack_into("<I", head, 32, 4096)
    struct.pack_into("<I", head, 108 if wide else 92, directories)
    for index, at in ((2, 0x1000 if resources else 0), (10, 0x1100 if load_config else 0)):
        if index < directories:
            struct.pack_into("<II", head, (112 if wide else 96) + 8 * index, at, 64 if at else 0)
    data += head
    for n in range(sections):
        data += b".text\0\0\0" + struct.pack("<IIII", 0x400, 0x1000 * (n + 1), 0x400, raw) + bytes(16)
    return data + bytes(12) + struct.pack("<HH", 1, resources - 1 if resources else 0) + bytes(0x400)


def _macho(*, commands: int = 3, sections: int = 2, symbols: int = 5, kind: int = 2, wide: bool = True, big: bool = False) -> bytearray:
    """A thin Mach-O file's bytes: the header, one segment of `sections` sections, a symbol table, and empty commands."""
    order = ">" if big else "<"
    segment = struct.pack(order + "II", 0x19 if wide else 1, (72 + 80 * sections) if wide else (56 + 68 * sections))
    segment = segment.ljust(64 if wide else 48, b"\0") + struct.pack(order + "II", sections, 0)
    body = segment + bytes((80 if wide else 68) * sections) + struct.pack(order + "IIIIII", 2, 24, 0, symbols, 0, 0)
    body += struct.pack(order + "II", 0x32, 8) * (commands - 2)
    head = struct.pack(order + "IIIIIII", 0xFEEDFACF if wide else 0xFEEDFACE, 0x01000007 if wide else 7, 3, kind, commands, len(body), 0)
    return bytearray(head + (bytes(4) if wide else b"") + body)


def _two_symbol_tables() -> bytes:
    """A Mach-O with a second LC_SYMTAB of 0 symbols: LIEF reads the first, and a count kept from the last was 0."""
    data = _macho(commands=2)
    struct.pack_into("<II", data, 16, 3, struct.unpack_from("<I", data, 20)[0] + 24)
    return bytes(data + struct.pack("<IIIIII", 2, 24, 0, 0, 0, 0))


ELF_CLAIMS = {"sections": 3, "segments": 1, "dynamic": 1, "dynamic_symbols": 4}
PE_CLAIMS = {"sections": 2, "directories": 16, "load_config": 1, "resources": 1, "resource_types": 3}
MACHO_CLAIMS = {"commands": 3, "sections": 2, "symbols": 5}


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("big", [True, False])
def test_the_reader_counts_what_a_files_own_headers_claim(identify: ModuleType, wide: bool, big: bool) -> None:
    """LIEF 1.0.0 hands back what it read before it stopped, and tells nobody but its log. The
    reader counts the parts from the bytes itself, for each format, word size and byte order."""
    assert identify.claimed(bytes(_elf(wide=wide, big=big))) == ELF_CLAIMS
    assert identify.claimed(bytes(_macho(wide=wide, big=big))) == MACHO_CLAIMS
    assert identify.claimed(bytes(_pe(wide=wide))) == PE_CLAIMS
    assert identify.claimed(bytes(_pe(directories=3, wide=wide))) == {
        "sections": 2, "directories": 3, "resources": 1, "resource_types": 3}, "no tenth directory, so no load configuration"
    assert identify.claimed(bytes(_pe(resources=0, load_config=False))) == {"sections": 2, "directories": 16}
    # A universal header claims nothing here: `record` cuts each program out and hands it over alone.
    thin = bytes(_macho(wide=wide, big=big))
    universal = struct.pack(">IIIIIII", 0xCAFEBABE, 1, 7, 3, 64, len(thin), 0).ljust(64, b"\0") + thin
    assert identify.claimed(universal) == {}
    for other in (b"", b"MZ" + bytes(200), b"#!/bin/sh\n", b"\xca\xfe\xba\xbe\0\0\0\x41" + b"\x0a\0\x02\0\x03\x07\0\x04" * 64):
        assert identify.claimed(other) == {}, other[:4]


def _patched(data: bytearray, at: int, layout: str, value: int) -> bytes:
    struct.pack_into(layout, data, at, value)
    return bytes(data)


@pytest.mark.parametrize(("name", "data"), [
    ("an ELF header cut short", b"\x7fELF\2\1\1" + bytes(20)),
    ("an ELF of no known class", _patched(_elf(), 4, "B", 9)),
    ("an ELF of no known byte order", _patched(_elf(), 5, "B", 0)),
    ("section headers of another size", _patched(_elf(), 58, "<H", 80)),
    ("program headers of another size", _patched(_elf(), 54, "<H", 32)),
    ("a section count kept in the first section header", _patched(bytearray(_patched(_elf(), 60, "<H", 0)), 120 + 32, "<Q", 0xFF10)),
    ("a section table past the end", _patched(_elf(), 40, "<Q", 1 << 40)),
    ("a program table past the end", _patched(_elf(), 32, "<Q", 1 << 40)),
    ("a name table that is no section", _patched(_elf(), 62, "<H", 9)),
    ("no name table at all", bytes(_elf(named=False))),
    ("a section name outside its table", _patched(_elf(), 64 + 56 + 64, "<I", 1 << 20)),
    ("a small count kept in the first section header", _patched(bytearray(_patched(_elf(), 60, "<H", 0)), 120 + 32, "<Q", 1)),
    ("a PE cut after its signature", bytes(_pe())[:70]),
    ("a PE whose headers are whole and whose sections are cut off", bytes(_pe())[:-0x100]),
    ("two symbol tables, the second claiming none", _two_symbol_tables()),
    ("a PE optional header of no known kind", _patched(_pe(), 88, "<H", 7)),
    ("a PE section table past the end", _patched(_pe(), 70, "<H", 60_000)),
    ("a Mach-O header cut short", bytes(_macho())[:20]),
    ("load commands past the end", _patched(_macho(), 20, "<I", 1 << 20)),
    ("more load commands than there is room for", _patched(_macho(), 16, "<I", 900)),
    ("a load command of no size", _patched(_macho(), 36, "<I", 0)),
    ("more sections than their command holds", _patched(_macho(), 32 + 64, "<I", 77)),
])
def test_a_header_that_cannot_be_followed_is_a_file_read_in_part(identify: ModuleType, name: str, data: bytes) -> None:
    with pytest.raises(identify.ReadInPart):
        identify.claimed(data)


@pytest.mark.parametrize("claims", [ELF_CLAIMS, PE_CLAIMS, MACHO_CLAIMS])
def test_a_part_lief_did_not_hand_back_refuses_the_file(identify: ModuleType, claims: dict[str, int]) -> None:
    """Good protections and no sections was the finding: each part missing, on its own, refuses."""
    identify.whole(claims, claims)
    for part, count in claims.items():
        for got in (0, count - 1):
            with pytest.raises(identify.ReadInPart):
                identify.whole(claims, {**claims, part: got})
        with pytest.raises(identify.ReadInPart):
            identify.whole(claims, {k: v for k, v in claims.items() if k != part})
    # LIEF may count a dynamic symbol by the hash table and an entry of a resource root twice, so more of those is no fault;
    # more of any other part is another file. A Mach-O's symbols are counted by where they came from, so those are exact.
    for part in ("dynamic_symbols", "resource_types"):
        if part in claims:
            identify.whole(claims, {**claims, part: claims[part] + 9})
    with pytest.raises(identify.ReadInPart):
        identify.whole(claims, {**claims, "sections": claims["sections"] + 1})


def _symbol(name: str = "", origin: str = "SYMTAB", category: str = "LOCAL") -> SimpleNamespace:
    """A Mach-O symbol as LIEF hands one back, with where it came from."""
    return SimpleNamespace(name=name, origin=origin, category=category, CATEGORY=SimpleNamespace(LOCAL="LOCAL"))


def _stand_in_lief(answer: object) -> ModuleType:
    """A module with the names `read` asks LIEF 1.0.0 for before it takes any fact, whose parse hands back `answer`."""
    lief = ModuleType("lief")
    formats = SimpleNamespace(ELF="ELF", PE="PE", MACHO="MACHO")
    lief.logging = SimpleNamespace(disable=lambda: None)
    lief.Binary = SimpleNamespace(FORMATS=formats)
    lief.ELF = SimpleNamespace(
        DynamicEntry=SimpleNamespace(TAG=SimpleNamespace(NULL="NULL", SYMTAB="SYMTAB")),
        ParserConfig=type("ParserConfig", (), {"DYNSYM_COUNT": SimpleNamespace(SECTION="SECTION"), "count_mtd": "AUTO"}),
        parse=lambda data, config: answer)
    lief.MachO = SimpleNamespace(Symbol=SimpleNamespace(ORIGIN=SimpleNamespace(SYMTAB="SYMTAB")))
    lief.parse = lambda data: answer
    return lief


def test_read_refuses_what_lief_hands_back_half_read_and_main_says_so_in_fixed_words(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
    """The finding itself: a Mach-O whose protections LIEF gives and whose sections it does not."""
    half = {
        "macho, no sections": (_macho(), SimpleNamespace(
            format="MACHO", commands=[1] * 3, sections=[], symbols=[_symbol()] * 5, is_pie=True, has_nx=True)),
        "macho, a table not read and 50 symbols LIEF added": (_macho(), SimpleNamespace(
            format="MACHO", commands=[1] * 3, sections=[1] * 2, symbols=[_symbol(origin="DYLD_BIND")] * 50)),
        "pe, no resources": (_pe(), SimpleNamespace(
            format="PE", sections=[1] * 2, data_directories=[1] * 16, has_configuration=True, has_resources=False, resources=None)),
        "pe, no load configuration": (_pe(), SimpleNamespace(
            format="PE", sections=[1] * 2, data_directories=[1] * 16, has_configuration=False, has_resources=True,
            resources=SimpleNamespace(childs=[1] * 3))),
        "elf, no end to the dynamic table": (_elf(), SimpleNamespace(
            format="ELF", sections=[1] * 3, segments=[1], dynamic_entries=[SimpleNamespace(tag="NEEDED")],
            dynamic_symbols=[1] * 4, has=lambda tag: True)),
        "elf, a symbol table with no symbol": (_elf(sections=0), SimpleNamespace(
            format="ELF", sections=[], segments=[1], dynamic_entries=[SimpleNamespace(tag="NULL")], dynamic_symbols=[],
            has=lambda tag: tag == "SYMTAB")),
        "nothing at all": (_elf(), None),
    }
    monkeypatch.setattr(identify, "signal", SimpleNamespace(SIGALRM=14, signal=lambda *_: None, alarm=lambda _: 0))
    for name, (data, answer) in half.items():
        monkeypatch.setitem(sys.modules, "lief", _stand_in_lief(answer))
        with pytest.raises(identify.ReadInPart):
            identify.read(bytes(data))
        monkeypatch.setattr(sys, "stdin", _stdin(bytes(data)))
        assert identify.main(["identify.py"]) == identify.EXIT["read in part"], name
        out, err = capsysbinary.readouterr()
        assert out == b"" and err == (b"re-identify: the file could not be read whole, so nothing is said of it; it is cut "
                                      b"short, damaged, or made to look so\n"), name
    # A file of none of the three formats is not half read: it is unknown, as before.
    monkeypatch.setitem(sys.modules, "lief", _stand_in_lief(None))
    assert identify.read(b"#!/bin/sh\n")["format"] == "unknown"


def _names_of_every_header(lief: ModuleType) -> None:
    lief.Header = SimpleNamespace(ARCHITECTURES=SimpleNamespace(X86="X86", X86_64="X86_64", ARM64="ARM64", ARM="ARM"))


def _abstract(arch: str = "X86_64", is_64: bool = True) -> SimpleNamespace:
    return SimpleNamespace(header=SimpleNamespace(architecture=arch, is_64=is_64))


def _whole_pe(*, cookie: int = 1, symbols: int = 0, resources: int = 3) -> ModuleType:
    """LIEF's names for all that `read` takes from a PE of two sections, a load configuration and `resources` types."""
    section = SimpleNamespace(fullname=b".data", size=32, has_characteristic=lambda kind: kind == "MEM_WRITE")
    lief = _stand_in_lief(SimpleNamespace(
        format="PE", abstract=_abstract(), is_pie=True, has_nx=True, sections=[section] * 2, data_directories=[1] * 16,
        has_configuration=True, load_configuration=SimpleNamespace(security_cookie=cookie), has_resources=True,
        resources=SimpleNamespace(childs=[SimpleNamespace(id=n) for n in range(resources)]),
        header=SimpleNamespace(numberof_symbols=symbols)))
    lief.PE = SimpleNamespace(Section=SimpleNamespace(CHARACTERISTICS=SimpleNamespace(MEM_EXECUTE="MEM_EXECUTE", MEM_WRITE="MEM_WRITE")))
    _names_of_every_header(lief)
    return lief


def _whole_macho(symbols: list[SimpleNamespace], imports: tuple[str, ...]) -> ModuleType:
    """LIEF's names for all that `read` takes from an arm64 Mach-O of three commands and two sections."""
    code = SimpleNamespace(fullname=b"__text", size=64, segment=SimpleNamespace(init_protection=5))
    loose = SimpleNamespace(fullname=b"__data", size=8, segment=None)
    lief = _stand_in_lief(SimpleNamespace(
        format="MACHO", abstract=_abstract("ARM64"), is_pie=True, has_nx=True, commands=[1] * 3, sections=[code, loose],
        symbols=symbols, imported_functions=[SimpleNamespace(name=n) for n in imports]))
    _names_of_every_header(lief)
    return lief


def _whole_elf(sections: int, *, read: int = 4, by_section: int = 4) -> ModuleType:
    """LIEF's names for all that `read` takes from an ELF with good protections, and of `sections` sections. LIEF's own count
    hands back `read` dynamic symbols, and its count by the section header `by_section`."""
    lief = _stand_in_lief(None)
    tag = SimpleNamespace(NULL="NULL", SYMTAB="SYMTAB", FLAGS="FLAGS", FLAGS_1="FLAGS_1", BIND_NOW="BIND_NOW")
    asked: list[str] = []
    lief.ELF = SimpleNamespace(
        ParserConfig=lief.ELF.ParserConfig, asked=asked,
        DynamicEntry=SimpleNamespace(TAG=tag), DynamicEntryFlags=SimpleNamespace(FLAG=SimpleNamespace(BIND_NOW=8, NOW=1)),
        Segment=SimpleNamespace(TYPE=SimpleNamespace(GNU_RELRO="GNU_RELRO")),
        Section=SimpleNamespace(FLAGS=SimpleNamespace(EXECINSTR=4, WRITE=1)))
    lief.Header = SimpleNamespace(ARCHITECTURES=SimpleNamespace(X86="X86", X86_64="X86_64", ARM64="ARM64", ARM="ARM"))
    section = SimpleNamespace(fullname=b".text", size=16, has=lambda flag: flag == 4)
    names = ["", "__stack_chk_fail", "__printf_chk", "puts"]
    binary = SimpleNamespace(
        format="ELF", abstract=_abstract(), is_pie=True,
        has_nx=True, sections=[section] * sections, segments=[1], dynamic_entries=[SimpleNamespace(tag="NULL")],
        dynamic_symbols=[SimpleNamespace(name=n) for n in names[:read]],
        has=lambda what: what in ("SYMTAB", "BIND_NOW", "GNU_RELRO"), get=lambda what: None, has_section=lambda name: False)
    lief.parse = lambda data: binary

    def parse_with(data: bytes, config: Any) -> SimpleNamespace:
        asked.append(config.count_mtd)
        return SimpleNamespace(**{**vars(binary), "dynamic_symbols": [SimpleNamespace(name=n) for n in names[:by_section]]})

    lief.ELF.parse = parse_with
    return lief


def test_an_elf_whose_symbols_lief_counts_short_is_read_again_by_its_section_header(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """LIEF works out how many dynamic symbols there are from the hash table, the relocations and the section
    header, and for a very large library takes a smaller number. The reader asks once more, by the section header alone."""
    for read in (0, 1, 3):
        lief = _whole_elf(3, read=read)
        monkeypatch.setitem(sys.modules, "lief", lief)
        out = identify.summarize(identify.read(bytes(_elf())))
        assert (out["canary"], out["fortify"], lief.ELF.asked) == (True, True, ["SECTION"]), read
        # Short both ways is a file read in part, and so is a second reading that hands back nothing.
        monkeypatch.setitem(sys.modules, "lief", _whole_elf(3, read=read, by_section=3))
        with pytest.raises(identify.ReadInPart):
            identify.read(bytes(_elf()))
        lief = _whole_elf(3, read=read)
        lief.ELF.parse = lambda data, config: None
        monkeypatch.setitem(sys.modules, "lief", lief)
        with pytest.raises(identify.ReadInPart):
            identify.read(bytes(_elf()))
    whole = _whole_elf(3)
    monkeypatch.setitem(sys.modules, "lief", whole)
    identify.read(bytes(_elf()))
    assert whole.ELF.asked == [], "a file LIEF counts right is read once"


def test_an_elf_with_no_program_header_has_no_word_for_relro(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """An object file or a kernel module is not loaded by its program headers, so "none" said of it was not seen."""
    lief = _whole_elf(3, read=4)
    binary = lief.parse(b"")
    binary.segments, binary.dynamic_entries = [], []
    binary.has = lambda what: False
    monkeypatch.setitem(sys.modules, "lief", lief)
    out = identify.record(bytes(_elf(segments=0)))
    assert out["programs"][0]["relro"] == "n/a"
    assert parse.re_identify_v1((json.dumps(out, separators=(",", ":")) + "\n").encode()) == [out]


def _load(flags: int, *, size: int = 4096, kind: int = 1, wide: bool = True, big: bool = False) -> bytes:
    """An ELF's bytes with one segment more than `_elf` gives, of these flags and `size` bytes in memory."""
    data = _elf(segments=2, wide=wide, big=big)
    phdr = struct.Struct((">" if big else "<") + ("IIQQQQQQ" if wide else "IIIIIIII"))
    phoff = struct.unpack_from((">" if big else "<") + ("Q" if wide else "I"), data, 32 if wide else 28)[0]
    row = (kind, flags, 0, 0, 0, 0, size, 0) if wide else (kind, 0, 0, 0, 0, size, flags, 0)
    phdr.pack_into(data, phoff + phdr.size, *row)
    return bytes(data)


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("big", [True, False])
def test_an_elf_segment_that_is_writable_and_executable_is_said(identify: ModuleType, wide: bool, big: bool) -> None:
    for flags, said in ((7, True), (3, True), (5, False), (6, False), (4, False), (0, False)):
        assert identify.wx_segment(_load(flags, wide=wide, big=big), "elf") is said, flags
    # A segment of no size maps nothing, and one that is not loaded, the stack's own row above all, is another fact (nx).
    assert identify.wx_segment(_load(7, size=0, wide=wide, big=big), "elf") is False
    assert identify.wx_segment(_load(7, kind=0x6474E551, wide=wide, big=big), "elf") is False
    assert identify.wx_segment(bytes(_elf(segments=0, wide=wide, big=big)), "elf") is False


def test_a_tidy_section_list_hides_no_segment_that_is_writable_and_executable(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Linux loads an ELF by its segments and never reads its section table, so a file with one
    section, executable and not writable, and a segment that is both read as a program with no such memory."""
    lief = _whole_elf(3)
    lief.parse(b"").segments = [1, 1]
    monkeypatch.setitem(sys.modules, "lief", lief)
    data = _load(7)
    out = identify.record(data)
    [program] = out["programs"]
    assert program["wx_segment"] is True and program["nx"] is True and not any(s["exec"] and s["write"] for s in program["sections"])
    assert parse.re_identify_v1((json.dumps(out, separators=(",", ":")) + "\n").encode()) == [out]
    assert identify.record(_load(5))["programs"][0]["wx_segment"] is False


def test_a_pe_section_past_the_list_and_a_mach_o_segment_are_looked_at_too(identify: ModuleType) -> None:
    data = _pe(sections=70)
    table = 64 + 24 + 112 + 8 * 16
    assert identify.wx_segment(bytes(data), "pe") is False
    for flags, said in ((0x60000020, False), (0xC0000040, False), (0xE0000020, True)):
        struct.pack_into("<I", data, table + 40 * 69 + 36, flags)
        assert identify.wx_segment(bytes(data), "pe") is said, hex(flags)
    struct.pack_into("<I", data, table + 40 * 69 + 8, 0)
    struct.pack_into("<I", data, table + 40 * 69 + 16, 0)
    assert identify.wx_segment(bytes(data), "pe") is False
    # Sections closer than a page: Windows maps the file whole, writable and executable, however tidy its table is.
    for width in (True, False):
        close = _pe(wide=width)
        for alignment, said in ((4096, False), (8192, False), (4095, True), (512, True), (0, True)):
            struct.pack_into("<I", close, 64 + 24 + 32, alignment)
            assert identify.wx_segment(bytes(close), "pe") is said, (width, alignment)
    for wide in (True, False):
        for big in (True, False):
            order, start = ">" if big else "<", 32 if wide else 28
            thin = _macho(wide=wide, big=big)
            struct.pack_into(order + ("Q" if wide else "I"), thin, start + (32 if wide else 28), 4096)
            for most, starts, said in ((7, 5, False), (7, 3, False), (7, 7, True), (7, 6, True)):
                struct.pack_into(order + "II", thin, start + (56 if wide else 40), most, starts)
                assert identify.wx_segment(bytes(thin), "macho") is said, (wide, big, most, starts)
            struct.pack_into(order + ("Q" if wide else "I"), thin, start + (32 if wide else 28), 0)
            assert identify.wx_segment(bytes(thin), "macho") is False


def test_what_the_reader_takes_from_a_pe(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """`_pe` had no test. The names are LIEF's own, read in its source; the image's first run is what proves them."""
    monkeypatch.setitem(sys.modules, "lief", _whole_pe())
    out = identify.summarize(identify.read(bytes(_pe())))
    assert (out["format"], out["arch"], out["bits"], out["relro"]) == ("pe", "x86_64", 64, "n/a")
    assert (out["pie"], out["nx"], out["canary"], out["stripped"], out["fortify"]) == (True, True, True, True, False)
    assert out["sections"] == [{"name_hex": b".data".hex(), "size": 32, "exec": False, "write": True}] * 2
    assert (out["pe_resource_types"], out["pe_resource_types_capped"]) == ([0, 1, 2], False)
    monkeypatch.setitem(sys.modules, "lief", _whole_pe(cookie=0, symbols=7, resources=65))
    out = identify.summarize(identify.read(bytes(_pe(resources=65))))
    assert (out["canary"], out["stripped"]) == (False, False)
    assert (len(out["pe_resource_types"]), out["pe_resource_types_capped"]) == (64, True)


def test_what_the_reader_takes_from_a_mach_o(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """L15 for `_macho`, and symbols LIEF adds from other tables are beside the file's own five, never for them."""
    own = [_symbol(category="EXTERNAL")] * 5
    monkeypatch.setitem(sys.modules, "lief", _whole_macho([*own, _symbol(origin="DYLD_BIND", category="NONE")], ("___stack_chk_fail", "___memcpy_chk")))
    out = identify.summarize(identify.read(bytes(_macho())))
    assert (out["format"], out["arch"], out["relro"], out["stripped"]) == ("macho", "arm64", "n/a", True)
    assert (out["canary"], out["fortify"]) == (True, True)
    assert out["sections"] == [{"name_hex": b"__text".hex(), "size": 64, "exec": True, "write": False},
                               {"name_hex": b"__data".hex(), "size": 8, "exec": False, "write": False}]
    monkeypatch.setitem(sys.modules, "lief", _whole_macho([_symbol()] * 5, ("_puts",)))
    out = identify.summarize(identify.read(bytes(_macho())))
    assert (out["stripped"], out["canary"], out["fortify"]) == (False, False, False)


def test_a_kind_lief_names_and_the_reader_does_not_describe_says_so(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
    """A Windows object file has no `format` in LIEF and ended as "could not be read (AttributeError)"."""
    monkeypatch.setattr(identify, "signal", SimpleNamespace(SIGALRM=14, signal=lambda *_: None, alarm=lambda _: 0))
    for data, answer in ((b"\x64\x86" + bytes(60), SimpleNamespace()), (bytes(_elf()), SimpleNamespace(format="OAT"))):
        monkeypatch.setitem(sys.modules, "lief", _stand_in_lief(answer))
        monkeypatch.setattr(sys, "stdin", _stdin(data))
        assert identify.main(["identify.py"]) == identify.EXIT["another kind"]
        out, err = capsysbinary.readouterr()
        assert out == b"" and err == b"re-identify: the file is of a kind this reader does not describe, such as an object file\n"


def test_every_ending_has_an_exit_code_of_its_own_and_the_deadline_and_the_output_cap_hold(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
    """Knight can tell the refusals apart by their number, since the tool's words end in sealed output."""
    codes = list(identify.EXIT.values())
    assert len(set(codes)) == len(codes) and not {0, 1} & set(codes) and max(codes) < 64
    calls: list[tuple[str, object]] = []
    monkeypatch.setattr(identify, "signal", SimpleNamespace(
        SIGALRM=14, signal=lambda *a: calls.append(("signal", a)), alarm=lambda n: calls.append(("alarm", n))))
    with pytest.raises(identify.Deadline):
        identify._deadline(14, None)

    def ends(read: object) -> int:
        monkeypatch.setattr(identify, "read", read)
        monkeypatch.setattr(sys, "stdin", _stdin(b"x"))
        return identify.main(["identify.py"])

    def late(data: bytes) -> dict[str, Any]:
        raise identify.Deadline

    assert ends(late) == identify.EXIT["deadline"]
    assert capsysbinary.readouterr().err == b"re-identify: the analysis ran past its 600 second deadline\n"
    assert calls == [("signal", (14, identify._deadline)), ("alarm", 600), ("alarm", 0)]
    monkeypatch.setattr(identify, "MAX_STDOUT", 10)
    assert ends(lambda data: facts(format="unknown", arch="other", sections=[])) == identify.EXIT["output over its cap"]
    assert capsysbinary.readouterr() == (b"", b"re-identify: the output passed its 10 byte cap\n")

    def broken(data: bytes) -> dict[str, Any]:
        raise RuntimeError("a name of the target")

    assert ends(broken) == identify.EXIT["unreadable"]
    assert capsysbinary.readouterr() == (b"", b"re-identify: the binary could not be read (RuntimeError)\n")
    # An alarm waits for Python, so a hang inside LIEF is ended by a watchdog that does not, armed where the program starts.
    source = (FOLDER / "identify.py").read_text(encoding="utf-8")
    start = source.index('if __name__ == "__main__":')
    assert "faulthandler.dump_traceback_later(DEADLINE_SECONDS + 5, exit=True)" in source[start:]
    text = (FOLDER / "README.md").read_text(encoding="utf-8")
    for name, code in identify.EXIT.items():
        assert f"| {code} | {name} |" in text, name


def test_the_lock_file_admits_the_two_wheels_the_image_installs_and_dependabot_watches_the_pin() -> None:
    """requirements.txt let pip take any of LIEF's 77 files, and nothing proposed a raise."""
    lock = json.loads((FOLDER / "tool.lock").read_text(encoding="utf-8"))
    pinned = re.findall(r"--hash=sha256:([0-9a-f]{64})", (FOLDER / "requirements.txt").read_text(encoding="utf-8"))
    assert sorted(pinned) == sorted(a["sha256"] for a in lock["artifacts"]) and len(pinned) == 2
    updates = yaml.safe_load((FOLDER.parents[1] / ".github" / "dependabot.yml").read_text(encoding="utf-8"))["updates"]
    assert [u["cooldown"] for u in updates if (u["package-ecosystem"], u.get("directory")) == ("pip", "/containers/re-identify")] == [{"default-days": 7}]


@pytest.mark.parametrize("data", [bytes(_elf(sections=0)), _patched(_elf(), 60, "<H", 0)],
                         ids=["no section table", "a table's place and a count of 0"])
def test_an_honest_stripped_elf_with_no_section_table_is_described(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    """A program runs without section headers, and a tool may take them out. That is no file read in part."""
    monkeypatch.setitem(sys.modules, "lief", _whole_elf(0))
    out = identify.summarize(identify.read(data))
    assert (out["format"], out["arch"], out["sections"], out["sections_capped"]) == ("elf", "x86_64", [], False)
    assert (out["pie"], out["nx"], out["canary"], out["fortify"], out["relro"]) == (True, True, True, True, "full")


@pytest.mark.parametrize(("sections", "capped"), [(64, False), (65, True), (1000, True)])
def test_an_honest_file_with_more_sections_than_our_own_cap_is_described_and_says_it_was_cut(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, sections: int, capped: bool) -> None:
    """The counts compared are the file's and LIEF's, before the reader cuts its own list at 64."""
    monkeypatch.setitem(sys.modules, "lief", _whole_elf(sections))
    out = identify.summarize(identify.read(bytes(_elf(sections=sections))))
    assert len(out["sections"]) == 64 and out["sections_capped"] is capped
    # One section fewer from LIEF, far past the cap, is still a file read in part.
    monkeypatch.setitem(sys.modules, "lief", _whole_elf(sections - 1))
    with pytest.raises(identify.ReadInPart):
        identify.read(bytes(_elf(sections=sections)))


def test_an_honest_pe_with_more_resource_types_than_our_own_cap_is_not_read_in_part(identify: ModuleType) -> None:
    claims = identify.claimed(bytes(_pe(resources=200)))
    assert claims["resource_types"] == 200
    identify.whole(claims, {"sections": 2, "directories": 16, "load_config": 1, "resources": 1, "resource_types": 200})


@pytest.mark.parametrize("data", [bytes(_macho(kind=12)), bytes(_macho(kind=12, wide=False, big=True))])
def test_a_kernel_collection_is_refused_as_many_programs(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes], data: bytes) -> None:
    """One Mac file that holds others, with no universal header, was described by its outer program alone."""
    monkeypatch.setitem(sys.modules, "lief", None)
    with pytest.raises(identify.Collection):
        identify.read(data)
    monkeypatch.setattr(identify, "signal", SimpleNamespace(SIGALRM=14, signal=lambda *_: None, alarm=lambda _: 0))
    monkeypatch.setattr(sys, "stdin", _stdin(data))
    assert identify.main(["identify.py"]) == identify.EXIT["kernel collection"]
    out, err = capsysbinary.readouterr()
    assert out == b"" and err == (b"re-identify: the file holds other programs inside it, as a kernel collection or a core dump does; "
                                  b"take each program out and hand it over alone\n")


def test_a_file_of_one_program_is_not_refused(identify: ModuleType) -> None:
    """One entry, a thin Mach-O, an ELF, a header cut short and a Java class are all left to LIEF. A Java class starts with
    the same four bytes and has its version, 45 or more, where the count would be: the reader once refused one real
    class in twelve, whose bytes held two numbers that looked like places in the file."""
    java = b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"\x0a\x00\x02\x00\x03\x07\x00\x04" * 64
    small_numbers = b"\xca\xfe\xba\xbe\x00\x03\x00\x2d" + bytes(400)
    assert identify.programs(_universal([1024])) == 1
    for data in (java, small_numbers, b"\xca\xfe\xba\xbe\x00\x00\x00\x2d" + bytes(400), b"\xcf\xfa\xed\xfe" + bytes(64), b"\x7fELF" + bytes(64), b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbe\0\0", b""):
        assert identify.programs(data) <= 1, data[:8]


def test_a_header_that_claims_billions_of_programs_is_answered_at_once(identify: ModuleType) -> None:
    """The count alone decides, and no entry is read. A Java class has its version there, 45 or more; every smaller count is a
    universal file, though LIEF reads no table of more than 30."""
    entries = struct.pack(">IIIII", 7, 3, 64, 64, 12) * 1000
    for count, programs in ((0, 0), (1, 1), (2, 2), (30, 30), (31, 31), (44, 44), (45, 0), (0xFFFFFFFF, 0)):
        assert identify.programs(struct.pack(">II", 0xCAFEBABE, count) + entries) == programs, count
    # A header that says two is refused though the second is past the end, as a download cut short leaves it.
    assert identify.programs(_universal([1024, 1 << 31])) == 2


@pytest.mark.parametrize("count", [45, 60, 200])
@pytest.mark.parametrize("wide", [False, True])
def test_a_table_of_more_entries_than_a_java_version_is_still_a_table(identify: ModuleType, count: int, wide: bool) -> None:
    """45 entries or more read as a Java class, so two programs and 43 small fillers ended as "unknown". A Mac asks
    only that the table fits a page. One entry that points at a thin program's start makes it a table; the 64 bit form is no
    Java class whatever its count."""
    thin = bytes(_macho())
    at = 16384
    offsets = [at if n in (0, count - 1) else 8192 + n for n in range(count)]
    data = _universal(offsets, wide=wide, size=at) + thin
    assert identify.programs(data) == count
    with pytest.raises(identify.Refused) as refused:
        identify.record(data)
    assert (refused.value.why, refused.value.place) == ("program count", 0)
    # The same header over bytes that start no program: a Java class in the 32 bit form, a broken table in the other.
    assert identify.programs(_universal(offsets, wide=wide, size=at) + bytes(len(thin))) == (count if wide else 0)
    swapped = _universal(offsets, wide=wide, swapped=True, size=at)
    assert identify.programs(swapped) == count, "no Java class is written in the other byte order"


def test_a_windows_section_with_a_size_and_no_place_in_the_file_is_no_cut(identify: ModuleType) -> None:
    """An uninitialised section may be written with its size and place 0. Nothing of it is in the file to miss."""
    data = _pe()
    table = 64 + 24 + 112 + 8 * 16
    struct.pack_into("<II", data, table + 40 + 16, 1 << 20, 0)
    assert identify.claimed(bytes(data)) == PE_CLAIMS
    struct.pack_into("<II", data, table + 40 + 16, 1 << 20, 64)
    with pytest.raises(identify.ReadInPart):
        identify.claimed(bytes(data))


def test_the_readme_says_what_the_reader_refuses_and_what_false_means() -> None:
    text = " ".join((FOLDER / "README.md").read_text(encoding="utf-8").split())
    for named in ("A universal Mach-O file is a short table and then whole programs", "`outside_bytes`", "`after_bytes`", "False also means the reader could not see",
                  "only dynamic names are read", "`pe_resource_types_capped`", "read only in part", "kernel collection",
                  "What is still not seen", "LIEF says so in its log alone", "A true flag is the file's own word",
                  "no network at all", "is passed no argument", "at most 256 rule ids", "at most 64 MiB", "over 30 data directories"):
        assert named in text, named


def test_output_keys_are_exactly_the_documented_set(identify: ModuleType) -> None:
    assert set(identify.summarize(facts())) == KEYS
    assert set(identify.summarize(facts(format="unknown", arch="other", sections=[]))) == KEYS
    assert set(identify.KEYS) == KEYS and len(identify.KEYS) == len(KEYS)
