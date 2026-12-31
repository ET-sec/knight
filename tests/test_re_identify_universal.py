"""The record of every program of a file: the table and header reader (the universal record's plan).

A universal Mach-O file is a short table and then whole programs, one for each processor. LIEF hands back one of them and
says nothing of the rest or of what it could not read, so containers/re-identify/identify.py reads the table and each program's own headers
itself, and asks LIEF once for each program. The tool prints this record and Knight's parser reads it.
LIEF is a stand-in here, as in tests/test_re_identify.py; the image's first run is what proves its names.

Acronyms: Executable and Linkable Format (ELF), Portable Executable (PE).
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

import program_cases
from knight import parse, parsers
from test_re_identify import _elf, _macho, _pe, _stand_in_lief, _stdin, _symbol, _whole_elf, _whole_macho, _whole_pe, identify

__all__ = ["identify"]

ROOT = Path(__file__).resolve().parents[1]
ARM64, X86_64 = 0x0100000C, 0x01000007


def program(cpu: int = ARM64, subtype: int = 0, *, big: bool = False, tail: bytes = b"", **shape: Any) -> bytes:
    """A thin program for a processor, with one segment that covers it whole, and `tail` behind what its headers describe."""
    data = _macho(big=big, **shape)
    order = ">" if big else "<"
    struct.pack_into(order + "II", data, 4, cpu, subtype)
    struct.pack_into(order + "QQ", data, 32 + 40, 0, len(data))
    return bytes(data) + tail


def universal(*members: bytes, wide: bool = False, table: list[tuple[int, int]] | None = None, **changes: Any) -> bytes:
    """A universal file of these programs, each at the next multiple of 1,024. `table` names other processors than theirs,
    and `changes` other counts, offsets or sizes."""
    layout = struct.Struct(">IIQQII" if wide else ">IIIII")
    at, places, body = 1024, [], b""
    for member in members:
        places.append((at, len(member)))
        body += member.ljust((len(member) + 1023) // 1024 * 1024, b"\0")
        at = 1024 + len(body)
    head = struct.pack(">II", 0xCAFEBABF if wide else 0xCAFEBABE, changes.get("count", len(members)))
    for n, (member, (offset, size)) in enumerate(zip(members, places, strict=True)):
        order = "<" if member[:1] != b"\xfe" else ">"
        cpu, subtype = table[n] if table else struct.unpack_from(order + "II", member, 4)
        numbers = [cpu, subtype, changes.get("offsets", {}).get(n, offset), changes.get("sizes", {}).get(n, size), 10]
        head += layout.pack(*numbers, *([0] if wide else []))
    return head.ljust(1024, b"\0") + body


def lief_for(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """A LIEF that reads every program these tests make whole, and what it was asked to read."""
    asked: list[bytes] = []
    lief = _whole_macho([_symbol()] * 5, ("___stack_chk_fail",))
    answer = lief.parse(b"")

    def parse(data: bytes) -> SimpleNamespace:
        asked.append(data)
        order = "<" if data[:1] != b"\xfe" else ">"
        arch = "ARM64" if struct.unpack_from(order + "I", data, 4)[0] == ARM64 else "X86_64"
        return SimpleNamespace(**{**vars(answer), "abstract": SimpleNamespace(header=SimpleNamespace(architecture=arch, is_64=True))})

    lief.parse = parse
    monkeypatch.setitem(sys.modules, "lief", lief)
    return asked


@pytest.mark.parametrize("wide", [False, True])
def test_two_programs_give_two_entries_and_lief_is_asked_once_for_each(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, wide: bool) -> None:
    asked = lief_for(monkeypatch)
    first, second = program(ARM64), program(X86_64, 3, big=True)
    data = universal(first, second, wide=wide)
    record = identify.record(data)
    assert tuple(record) == identify.RECORD_KEYS and asked == [first, second]
    assert (record["artifact_sha256"], record["container"], record["outside_bytes"]) == (hashlib.sha256(data).hexdigest(), "universal", 0)
    assert [tuple(p) for p in record["programs"]] == [identify.PROGRAM_KEYS] * 2
    assert [(p["offset"], p["size"], p["sha256"], p["cpu_type"], p["cpu_subtype"], p["arch"], p["after_bytes"]) for p in record["programs"]] == [
        (1024, len(first), hashlib.sha256(first).hexdigest(), ARM64, 0, "arm64", 0),
        (2048, len(second), hashlib.sha256(second).hexdigest(), X86_64, 3, "x86_64", 0)]
    assert "artifact_sha256" not in identify.PROGRAM_KEYS and set(identify.KEYS) - {"artifact_sha256"} <= set(identify.PROGRAM_KEYS)


def test_arm64_beside_arm64e_is_ordinary_and_the_capability_bits_do_not_count(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    lief_for(monkeypatch)
    plain, e = program(ARM64, 0), program(ARM64, 0x80000002)
    record = identify.record(universal(plain, e, table=[(ARM64, 0), (ARM64, 2)]))
    assert [p["cpu_subtype"] for p in record["programs"]] == [0, 0x80000002]
    with pytest.raises(identify.Refused) as caught:
        identify.record(universal(program(ARM64, 2), e))
    assert (caught.value.why, caught.value.place) == ("processor", 2)


def test_a_universal_file_of_one_program_is_universal(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    lief_for(monkeypatch)
    record = identify.record(universal(program()))
    assert (record["container"], len(record["programs"]), record["programs"][0]["offset"]) == ("universal", 1, 1024)


def test_bytes_in_no_program_and_bytes_behind_one_are_counted(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """A second program hidden inside the first one's size shows in its after_bytes, and one between two programs, or behind
    the last, in outside_bytes. Padding is zeros and counts nowhere."""
    lief_for(monkeypatch)
    hidden = program(X86_64, 3)
    carrier = program(ARM64, tail=bytes(16) + hidden)
    data = bytearray(universal(carrier, program(X86_64, 3)))
    record = identify.record(bytes(data))
    assert [p["after_bytes"] for p in record["programs"]] == [len(hidden) - hidden.count(0), 0] and record["outside_bytes"] == 0
    data[1000:1003] = b"abc"
    assert identify.record(bytes(data) + b"\0\0xy")["outside_bytes"] == 5


def _raised(at: int, layout: str, value: int, tail: bytes = b"hidden" * 9) -> bytes:
    """A program with bytes behind it and one number of its headers raised to cover them."""
    data = bytearray(program(ARM64, tail=tail))
    struct.pack_into(layout, data, at, value)
    return bytes(data)


def _covered_by_a_segment_of_the_other_kind() -> bytes:
    """A 64 bit program whose third command is a 32 bit segment over the bytes behind it, which no loader maps."""
    data = _macho(commands=2)
    command = struct.pack("<II", 0x01, 56).ljust(56, b"\0")
    whole = len(data) + len(command) + 54
    command = command[:32] + struct.pack("<II", 0, whole) + command[40:]
    struct.pack_into("<II", data, 16, 3, struct.unpack_from("<I", data, 20)[0] + len(command))
    struct.pack_into("<II", data, 4, ARM64, 0)
    struct.pack_into("<QQ", data, 32 + 40, 0, len(data) + len(command))
    return bytes(data) + command + b"hidden" * 9


def test_a_header_that_lies_about_a_programs_end_hides_nothing_behind_it(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """A segment or a string table raised past the end of the program took what lies behind it for its own."""
    lief_for(monkeypatch)
    honest = program(ARM64, tail=b"hidden" * 9)
    [one] = identify.record(honest)["programs"]
    assert one["after_bytes"] == 54
    symtab = 32 + struct.unpack_from("<I", honest, 36)[0]
    for lying in (_raised(32 + 48, "<Q", len(honest) + 1), _raised(symtab + 20, "<I", len(honest) + 1)):
        with pytest.raises(identify.ReadInPart):
            identify.record(lying)
        with pytest.raises(identify.Refused) as caught:
            identify.record(universal(lying))
        assert (caught.value.why, caught.value.place) == ("read in part", 1)
    # A segment of the other word size is a command no honest program has, and Ghidra reads it by the program's own size.
    with pytest.raises(identify.ReadInPart):
        identify.record(_covered_by_a_segment_of_the_other_kind())


@pytest.mark.parametrize("case", program_cases.CASES, ids=[case.name for case in program_cases.CASES])
def test_re_identify_answers_every_file_of_the_one_table(identify: ModuleType, monkeypatch: pytest.MonkeyPatch, case: program_cases.Case) -> None:
    """A Mac program with others linked inside came out as one, since its kind alone was asked. The
    same table is run against REA's driver and Ghidra's entry. LIEF is not asked here: the headers decide before it."""
    monkeypatch.setitem(sys.modules, "lief", None)
    monkeypatch.setattr(identify, "_program", lambda data, offset, cpu, subtype: identify.claimed(data))
    try:
        identify.record(case.data)
        code = 0
    except identify.Refused as refused:
        code, _ = identify.refusal(refused)
    except identify.Collection:
        code = identify.EXIT["kernel collection"]
    except identify.ReadInPart:
        code = identify.EXIT["read in part"]
    assert code == case.re_identify


def test_no_tools_column_of_the_table_lets_through_what_the_rule_refuses() -> None:
    cases = program_cases.CASES
    assert len({case.name for case in cases}) == len(cases) == len({case.data for case in cases})
    assert {case.answer for case in cases} == {"one", "several", "inside", "broken", "none"}
    # What each answer may end with, so that a row which says one thing and means another is seen.
    may = {"one": ({0, 15}, {0}, {0, 9}), "several": ({0, 7, 8, 12, 13}, {6}, {6, 9}), "inside": ({7}, {7}, {7, 9}),
           "broken": ({8, 11, 12, 13, 14, 15}, {8}, {9, 11}), "none": ({0}, {9}, {9})}
    for case in cases:
        for code, allowed in zip((case.re_identify, case.rea, case.ghidra), may[case.answer], strict=True):
            assert code in allowed, case.name


def test_the_rules_two_limits_are_the_readers(identify: ModuleType) -> None:
    assert (identify.MAX_COMMANDS, identify.MAX_COMMAND_AREA) == (program_cases.MAX_COMMANDS, program_cases.MAX_AREA)


def test_the_pages_say_the_rule_and_what_it_cannot_see() -> None:
    page = (ROOT / "docs" / "tools" / "reverse-engineering.md").read_text(encoding="utf-8")
    limits = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    readme = " ".join((ROOT / "containers/re-identify" / "README.md").read_text(encoding="utf-8").split())
    assert "`tests/program_cases.py`" in page and "`tests/program_cases.py`" in readme
    for named in ("`LC_FILESET_ENTRY`", "`__PRELINK`", "core dump", "no all-clear"):
        assert named in page, named
    for named in ("an installer", "code for two processors at once", "empty `__PRELINK` segments"):
        assert named in limits, named
    assert "holds other programs inside it" in parse.IDENTIFY_ENDINGS[7]


def test_the_words_say_what_neither_count_can_show() -> None:
    """0 in both is no word that a file hides nothing."""
    readme = " ".join((ROOT / "containers/re-identify" / "README.md").read_text(encoding="utf-8").split())
    limits = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    for text in (readme, limits):
        assert "laid inside a segment, or in a gap between two parts" in text
    for text in (readme, limits):
        assert "0 in both never says that a file hides nothing" in text and "null" in text
    # A table of 45 entries or more whose programs are no plain ones reads as a Java class.
    assert "45 entries or more whose programs are archives" in readme


def _with_command_of_no_size() -> bytes:
    data = bytearray(program(X86_64, 3))
    second = 32 + struct.unpack_from("<I", data, 36)[0]
    struct.pack_into("<I", data, second + 4, 0)
    return bytes(data)


BAD_TABLES = [
    ("reversed table", 0, lambda: struct.pack("<II", 0xCAFEBABE, 2) + bytes(4096)),
    ("program count", 0, lambda: struct.pack(">II", 0xCAFEBABE, 0) + bytes(4096)),
    ("program count", 0, lambda: universal(*[program(n, 0) for n in range(1, 18)])),
    ("program place", 2, lambda: universal(program(), program(X86_64, 3), offsets={1: 1 << 20})),
    ("program place", 2, lambda: universal(program(), program(X86_64, 3), sizes={1: 1 << 20})),
    ("program place", 1, lambda: universal(program(), program(X86_64, 3), offsets={0: 16})),
    ("program place", 2, lambda: universal(program(), program(X86_64, 3), offsets={1: 1040})),
    ("program place", 3, lambda: struct.pack(">II", 0xCAFEBABE, 9) + bytes(40)),
    ("no plain program", 1, lambda: universal(universal(program()), program(X86_64, 3), table=[(ARM64, 0), (X86_64, 3)])),
    ("no plain program", 2, lambda: universal(program(), bytes(_elf()), table=[(ARM64, 0), (X86_64, 3)])),
    ("no plain program", 1, lambda: universal(program()[:20], table=[(ARM64, 0)])),
    ("processor", 1, lambda: universal(program(), table=[(X86_64, 3)])),
    ("processor", 2, lambda: universal(program(), program(), table=[(ARM64, 0), (ARM64, 0)])),
    ("read in part", 2, lambda: universal(program(), _with_command_of_no_size())),
    ("read in part", 1, lambda: universal(program()[:60], table=[(ARM64, 0)])),
    ("kernel collection", 2, lambda: universal(program(), program(X86_64, 3, kind=12))),
]


@pytest.mark.parametrize(("why", "place", "make"), BAD_TABLES)
def test_a_universal_file_that_is_not_what_it_says_is_refused_by_name_and_place(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, why: str, place: int, make: Any) -> None:
    lief_for(monkeypatch)
    with pytest.raises(identify.Refused) as caught:
        identify.record(make())
    assert (caught.value.why, caught.value.place) == (why, place)
    code, line = identify.refusal(caught.value)
    assert code == identify.REFUSALS[why][0] and "was not looked at" in line and "clean" not in line and "\n" not in line
    assert (f"program {place} of" in line) == bool(place)


def test_a_program_lief_reads_in_part_refuses_the_whole_file(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """The table is honest and LIEF hands back the second program with a section missing."""
    lief_for(monkeypatch)
    whole = sys.modules["lief"].parse

    def parse(data: bytes) -> SimpleNamespace:
        answer = whole(data)
        if answer.abstract.header.architecture == "X86_64":
            answer.sections = answer.sections[:1]
        return answer

    sys.modules["lief"].parse = parse
    with pytest.raises(identify.Refused) as caught:
        identify.record(universal(program(), program(X86_64, 3)))
    assert (caught.value.why, caught.value.place) == ("read in part", 2)


def test_every_refusal_has_a_code_of_its_own(identify: ModuleType) -> None:
    new = {why: code for why, (code, _) in identify.REFUSALS.items() if why not in identify.EXIT}
    assert len(set(new.values())) == len(new) == 5 and not set(new.values()) & set(identify.EXIT.values())
    assert all(code == identify.EXIT[why] for why, (code, _) in identify.REFUSALS.items() if why in identify.EXIT)


def test_every_other_file_is_a_list_of_one(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """ELF, PE, a plain Mac program and an unknown file: one program at offset 0, whose hash is the file's."""
    java = b"\xca\xfe\xba\xbe\0\0\0\x41" + bytes(64)
    lief_for(monkeypatch)
    mac = sys.modules["lief"]
    for data, lief, fmt, cpu in ((bytes(_elf()), _whole_elf(3), "elf", 0), (bytes(_pe()), _whole_pe(), "pe", 0), (program(X86_64, 3), mac, "macho", X86_64),
                                 (b"hello", _stand_in_lief(None), "unknown", 0), (java, _stand_in_lief(None), "unknown", 0)):
        monkeypatch.setitem(sys.modules, "lief", lief)
        record = identify.record(data)
        [one] = record["programs"]
        assert (record["container"], record["outside_bytes"], one["format"], one["cpu_type"]) == ("single", 0, fmt, cpu)
        assert (one["offset"], one["size"], one["sha256"]) == (0, len(data), record["artifact_sha256"])
        assert one["after_bytes"] == (None if fmt == "unknown" else 0)
    # What `read` refuses of a file that is no universal one keeps its own name.
    monkeypatch.setitem(sys.modules, "lief", mac)
    with pytest.raises(identify.ReadInPart):
        identify.record(program()[:60])


def _answer(identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes], data: bytes) -> tuple[int, bytes, bytes]:
    """What the program ends with and prints when it is handed `data`."""
    monkeypatch.setattr(identify, "signal", SimpleNamespace(SIGALRM=14, signal=lambda *_: None, alarm=lambda _: 0))
    monkeypatch.setattr(sys, "stdin", _stdin(data))
    code = identify.main(["identify.py"])
    return code, *capsysbinary.readouterr()


# Each test below failed before: main printed one program's keys beside the whole file's hash, and refused a file of
# two; the parser knew no other record; and no words stood in Knight for the tool's exit codes.
def test_what_the_tool_prints_is_the_record_the_parser_keeps(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
    lief_for(monkeypatch)
    mac = sys.modules["lief"]
    behind = universal(program(ARM64, tail=b"\0hidden"), program(X86_64, 3), wide=True) + b"xy"
    for data, lief, container, formats in (
            (universal(program(), program(X86_64, 3, big=True)), mac, "universal", ["macho", "macho"]),
            (behind, mac, "universal", ["macho", "macho"]), (universal(program()), mac, "universal", ["macho"]),
            (program(X86_64, 3), mac, "single", ["macho"]), (bytes(_elf()), _whole_elf(3), "single", ["elf"]),
            (bytes(_pe()), _whole_pe(), "single", ["pe"]), (b"hello", _stand_in_lief(None), "single", ["unknown"])):
        monkeypatch.setitem(sys.modules, "lief", lief)
        code, out, err = _answer(identify, monkeypatch, capsysbinary, data)
        assert (code, err) == (0, b""), formats
        [record] = parse.re_identify_v1(out)
        assert record == identify.record(data) == json.loads(out)
        assert (record["container"], [p["format"] for p in record["programs"]]) == (container, formats)
        parsers.check_records("re_identify_v1", [json.loads(json.dumps(record, sort_keys=True))])
    monkeypatch.setitem(sys.modules, "lief", mac)
    [kept] = parse.re_identify_v1(_answer(identify, monkeypatch, capsysbinary, behind)[1])
    assert (kept["outside_bytes"], [p["after_bytes"] for p in kept["programs"]]) == (2, [6, 0])


# --- Knight holds the record to the table it reads itself ------------------------------------
# Each test below failed before: the check compared the file's hash alone, so an image that was compromised could leave a program
# out, move one, call the file one program, or say that nothing lies outside them.
def _two(monkeypatch: pytest.MonkeyPatch, identify: ModuleType, wide: bool = False) -> tuple[bytes, dict[str, Any]]:
    """A universal file of two programs with five bytes outside them, and the tool's honest record of it."""
    lief_for(monkeypatch)
    data = bytearray(universal(program(ARM64, tail=b"\0hidden"), program(X86_64, 0x80000003), wide=wide, table=[(ARM64, 0), (X86_64, 3)]))
    data[1000:1003] = b"abc"
    data += b"xy"
    record = identify.record(bytes(data))
    assert record["outside_bytes"] == 5
    return bytes(data), record


def _check(data: bytes, record: dict[str, Any]) -> None:
    """The parser first, as the run loop's arm does, then the check."""
    records = parse.re_identify_v1((json.dumps(record, separators=(",", ":")) + "\n").encode())
    parse.re_identify_check(records, hashlib.sha256(data).hexdigest(), data)


def test_an_honest_record_of_every_kind_of_file_passes_the_check(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    for wide in (False, True):
        _check(*_two(monkeypatch, identify, wide))
    mac = sys.modules["lief"]
    java = b"\xca\xfe\xba\xbe\0\0\0\x41" + bytes(64)
    for data, lief in ((universal(program()), mac), (program(X86_64, 3), mac), (bytes(_elf()), _whole_elf(3)), (bytes(_pe()), _whole_pe()),
                       (b"hello", _stand_in_lief(None)), (b"MZ", _stand_in_lief(None)), (java, _stand_in_lief(None))):
        monkeypatch.setitem(sys.modules, "lief", lief)
        _check(data, identify.record(data))


FORGED = {
    "a program left out": (lambda r: {**r, "programs": r["programs"][:1]}, "not the ones"),
    "a program moved": (lambda r: {**r, "programs": [r["programs"][0], {**r["programs"][1], "offset": r["programs"][1]["offset"] + 1}]}, "not the ones"),
    "a program cut short": (lambda r: {**r, "programs": [{**r["programs"][0], "size": 100, "after_bytes": 0}, r["programs"][1]]}, "not the ones"),
    "the programs in another order": (lambda r: {**r, "programs": r["programs"][::-1]}, "not the ones"),
    "another processor": (lambda r: {**r, "programs": [{**r["programs"][0], "cpu_type": 7}, r["programs"][1]]}, "not the ones"),
    "another subtype": (lambda r: {**r, "programs": [{**r["programs"][0], "cpu_subtype": 1}, r["programs"][1]]}, "not the ones"),
    "another hash": (lambda r: {**r, "programs": [{**r["programs"][0], "sha256": "0" * 64}, r["programs"][1]]}, "sha256"),
    "nothing outside": (lambda r: {**r, "outside_bytes": 0}, "outside_bytes"),
    "one program that is the whole file": (
        lambda r: {**r, "container": "single", "outside_bytes": 0, "programs": [{**r["programs"][0], "offset": 0, "sha256": r["artifact_sha256"]}]}, "container"),
}


@pytest.mark.parametrize("forged", FORGED)
def test_a_record_that_is_not_the_files_own_table_is_refused(identify: ModuleType, monkeypatch: pytest.MonkeyPatch, forged: str) -> None:
    data, record = _two(monkeypatch, identify)
    _check(data, record)
    change, words = FORGED[forged]
    with pytest.raises(parse.ParseError, match=words):
        _check(data, change(record))


def test_a_universal_file_inside_one_described_by_its_first_program_is_refused(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every offset, size and hash of the forged record agrees, and only the first four bytes give it away."""
    lief_for(monkeypatch)
    inner = universal(program())
    data = universal(inner, table=[(ARM64, 0)])
    [honest] = identify.record(program())["programs"]
    forged = {"artifact_sha256": hashlib.sha256(data).hexdigest(), "container": "universal", "outside_bytes": 0,
              "programs": [{**honest, "offset": 1024, "size": len(inner), "sha256": hashlib.sha256(inner).hexdigest()}]}
    with pytest.raises(parse.ParseError, match="format is not what its first bytes say"):
        _check(data, forged)


@pytest.mark.parametrize("head", [struct.pack("<II", 0xCAFEBABE, 2), struct.pack(">II", 0xCAFEBABE, 0), struct.pack(">II", 0xCAFEBABE, 17),
                                  struct.pack(">II", 0xCAFEBABE, 44), struct.pack(">II", 0xCAFEBABF, 45), struct.pack(">II", 0xCAFEBABE, 16)],
                         ids=["reversed", "none", "17", "44", "45 wide", "cut short"])
@pytest.mark.parametrize("container", ["single", "universal"])
def test_no_record_stands_for_a_file_whose_table_the_tool_refuses(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, head: bytes, container: str) -> None:
    lief_for(monkeypatch)
    data = head + bytes(200)
    with pytest.raises(identify.Refused):
        identify.record(data)
    unknown = json.loads((ROOT / "tests" / "fixtures" / "re-identify" / "unknown.json").read_text(encoding="ascii"))
    sha = hashlib.sha256(data).hexdigest()
    [one] = unknown["programs"]
    forged = {**unknown, "artifact_sha256": sha, "programs": [{**one, "size": len(data), "sha256": sha}]}
    if container == "universal":
        [mac] = identify.record(program())["programs"]
        forged = {**forged, "container": container, "programs": [{**mac, "offset": 100, "size": 60, "after_bytes": 0}]}
    with pytest.raises(parse.ParseError, match="a table the tool makes no record of"):
        _check(data, forged)


def test_a_program_the_table_puts_past_the_end_of_the_file_is_refused(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """The record repeats the table's own word, so the two agree and the file does not hold it."""
    lief_for(monkeypatch)
    honest = program()
    data = universal(honest, sizes={0: 1 << 20})
    [one] = identify.record(honest)["programs"]
    forged = {"artifact_sha256": hashlib.sha256(data).hexdigest(), "container": "universal", "outside_bytes": 0,
              "programs": [{**one, "offset": 1024, "size": 1 << 20, "sha256": hashlib.sha256(data[1024:]).hexdigest()}]}
    with pytest.raises(parse.ParseError, match="not the ones"):
        _check(data, forged)


def _forged(data: bytes, one: dict[str, Any], container: str = "universal", outside: int = 0, **program: Any) -> dict[str, Any]:
    """A record of one program that agrees with every byte of `data` but in what `program` changes."""
    entry = {**one, **program}
    piece = data[entry["offset"]:entry["offset"] + entry["size"]]
    return {"artifact_sha256": hashlib.sha256(data).hexdigest(), "container": container, "outside_bytes": outside,
            "programs": [{**entry, "sha256": hashlib.sha256(piece).hexdigest()}]}


# Each test below failed before: the check read four bytes of a program, held the processor to the table alone, held
# no Windows program to its letters, and took every table for one of 20 bytes an entry.
def test_a_program_for_another_processor_than_the_table_names_is_refused(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """The honest tool refuses the file, and a forged record that repeats the table's own word passed."""
    lief_for(monkeypatch)
    for big in (False, True):
        member = program(X86_64, 3, big=big)
        data = universal(member, table=[(ARM64, 0)])
        with pytest.raises(identify.Refused):
            identify.record(data)
        [one] = identify.record(member)["programs"]
        with pytest.raises(parse.ParseError, match="processor is not the one its own first bytes name"):
            _check(data, _forged(data, one, offset=1024, cpu_type=ARM64, cpu_subtype=0))
        with pytest.raises(parse.ParseError, match="not the ones"):
            _check(data, _forged(data, one, offset=1024))


@pytest.mark.parametrize("change", [{"cpu_type": X86_64}, {"cpu_subtype": 1}, {"cpu_subtype": 0x80000002}], ids=["type", "subtype", "capability bits"])
def test_a_single_mac_program_given_another_processor_is_refused(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, change: dict[str, int]) -> None:
    lief_for(monkeypatch)
    data = program(ARM64, 2)
    honest = identify.record(data)
    _check(data, honest)
    with pytest.raises(parse.ParseError, match="processor is not the one its own first bytes name"):
        _check(data, _forged(data, honest["programs"][0], "single", **change))


def test_a_windows_program_called_unknown_is_refused(identify: ModuleType) -> None:
    """On the tool's own small Windows file."""
    data = bytes(_pe())
    unknown = json.loads((ROOT / "tests" / "fixtures" / "re-identify" / "unknown.json").read_text(encoding="ascii"))
    with pytest.raises(parse.ParseError, match="format is not what its first bytes say"):
        _check(data, _forged(data, unknown["programs"][0], "single", size=len(data)))


def test_a_program_inside_a_64_bit_table_or_too_small_for_a_header_is_refused(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Both are files the honest tool refuses, and every number of each forged record is the file's own."""
    lief_for(monkeypatch)
    member = program()
    [one] = identify.record(member)["programs"]
    # The table ends at byte 40, and the program begins at 32: its first eight bytes are the entry's last two numbers.
    inside = struct.pack(">IIIIQQ", 0xCAFEBABF, 1, ARM64, 0, 32, len(member)) + member
    # Two bytes long: the rest of the "header" lies in no program, and its four non-zero bytes are counted there.
    small = bytearray(universal(member[:2], table=[(ARM64, 0)]))
    small[1024:1036] = member[:12]
    for data, outside, place in ((inside, 0, {"offset": 32}), (bytes(small), 4, {"offset": 1024, "size": 2, "after_bytes": 0})):
        with pytest.raises(identify.Refused):
            identify.record(data)
        with pytest.raises(parse.ParseError, match="over the file's own table or is too small"):
            _check(data, _forged(data, one, outside=outside, **place))


def test_the_check_reads_no_more_of_a_file_as_numbers_than_its_bound(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """The price: 8, 16 entries of 32 at most, and 12 of each program."""
    lief_for(monkeypatch)
    members = [program(X86_64, n) for n in range(16)]
    data = universal(*members, wide=True)
    record = identify.record(data)
    read: list[int] = []
    door = parse._identify_bytes
    monkeypatch.setattr(parse, "_identify_bytes", lambda data, at, size: read.append(size) or door(data, at, size))
    _check(data, record)
    assert sum(read) == parse.IDENTIFY_MAX_READ == 712 and len(record["programs"]) == 16
    # A header that claims billions of programs costs its first eight bytes and the first twelve of the file.
    read.clear()
    java = b"\xca\xfe\xba\xbe\xff\xff\xff\xff" + bytes(64)
    monkeypatch.setitem(sys.modules, "lief", _stand_in_lief(None))
    _check(java, identify.record(java))
    assert sum(read) == 20
    # A Windows program costs eight more: where its letters stand, and the letters.
    read.clear()
    monkeypatch.setitem(sys.modules, "lief", _whole_pe())
    _check(bytes(_pe()), identify.record(bytes(_pe())))
    assert sum(read) == 28


def test_the_tool_and_the_parser_name_the_same_keys_words_and_bounds(identify: ModuleType) -> None:
    assert (identify.RECORD_KEYS, identify.PROGRAM_KEYS) == (parse.IDENTIFY_KEYS, parse.IDENTIFY_PROGRAM_KEYS)
    assert (identify.MAX_PROGRAMS, identify.SUBTYPE, identify.MAX_STDOUT) == (parse.IDENTIFY_MAX_PROGRAMS, parse.IDENTIFY_SUBTYPE, parse.IDENTIFY_MAX_INPUT)
    assert (identify.FORMATS, identify.ARCHES, identify.RELRO) == (parse.IDENTIFY_FORMATS, parse.IDENTIFY_ARCHES, parse.IDENTIFY_RELRO)


@pytest.mark.parametrize(("why", "place", "make"), BAD_TABLES)
def test_main_ends_a_refused_universal_file_with_its_own_code_and_one_fixed_line(
        identify: ModuleType, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes], why: str, place: int, make: Any) -> None:
    lief_for(monkeypatch)
    code, out, err = _answer(identify, monkeypatch, capsysbinary, make())
    refused, line = identify.refusal(identify.Refused(why, place))
    assert (code, out, err) == (refused, b"", line.encode() + b"\n")


def test_knight_has_words_for_every_ending_of_the_tool_and_for_no_other(identify: ModuleType) -> None:
    """The tool's own words end in sealed output, so the call's reason is made of its exit code."""
    codes = set(identify.EXIT.values()) | {code for code, _ in identify.REFUSALS.values()}
    assert set(parse.IDENTIFY_ENDINGS) == codes
    looked = {identify.EXIT[why] for why in ("usage", "no input", "output over its cap")}
    for code, words in parse.IDENTIFY_ENDINGS.items():
        assert ("not looked at" in words) == (code not in looked), code
        assert "clean" not in words and "\n" not in words
        assert parse.re_identify_ending(code) == f"re-identify: {words}"
    # 1 is what the watchdog and Python itself end with, and what is no number of the tool's has no words here.
    for other in (0, 1, 6, 64, 137, -9, None, "8", True):
        assert parse.re_identify_ending(other) is None


def test_a_linux_file_that_holds_debug_information_alone_is_refused_as_read_in_part(identify: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """`objcopy --only-keep-debug` leaves the program headers of the program it was cut from, whose parts end past
    the end of the file. It is not looked at, and the README says so."""
    monkeypatch.setitem(sys.modules, "lief", _whole_elf(3))
    data = _elf()
    struct.pack_into("<Q", data, struct.unpack_from("<Q", data, 32)[0] + 32, len(data) * 4)  # p_filesz of the first segment
    with pytest.raises(identify.ReadInPart):
        identify.record(bytes(data))
    readme = " ".join((ROOT / "containers/re-identify" / "README.md").read_text(encoding="utf-8").split())
    assert "`objcopy --only-keep-debug`" in readme


def test_what_lies_behind_an_elf_and_a_pe_is_counted(identify: ModuleType) -> None:
    for data, fmt in ((bytes(_elf()).rstrip(b"\0"), "elf"), (bytes(_pe()), "pe")):
        assert identify.after_bytes(data + bytes(4096), fmt) == 0, fmt
        assert identify.after_bytes(data + bytes(4096) + b"hidden", fmt) == 6, fmt
    assert identify.after_bytes(b"anything", "unknown") is None, "a file nobody could follow was not measured"
    # A Windows section with a size and no place in the file ends nowhere in it.
    data = _pe()
    struct.pack_into("<II", data, 64 + 24 + 112 + 8 * 16 + 40 + 16, 1 << 20, 0)
    assert identify.after_bytes(bytes(data), "pe") == 0
