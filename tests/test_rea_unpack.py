"""The files REA takes out of a package: Knight's driver run under a Node with a stand-in for REA that writes them, and the parser that takes them apart.
What REA itself does with a package was seen in its image on 2026-12-30: it lists each entry with its kind, writes the files into the folder it is told,
refuses the whole of a package that holds a path leading out of it, and leaves a link out without a word."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

import pytest
import reapieces
import test_rea_driver
from test_rea_driver import ELF, _calls, _refused, drive, node  # noqa: F401 - fixtures

from knight import parse

PACKAGE = b"PK\x03\x04 a made-up package"
TRUE, OTHER = ELF, b"#!/bin/sh\nexit 0\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _listing(*kinds: str) -> dict[str, Any]:
    """REA's list of a package's entries, in the form of 7.2.0: the package first, with no parent, then one of each of `kinds`."""
    rows = [{"entry_kind": "file", "parent_occurrence_id": None, "logical_path": "."}, *({"entry_kind": kind, "parent_occurrence_id": "occ_1", "logical_path": f"{n}"} for n, kind in enumerate(kinds))]
    return {"result": {"content": [], "structuredContent": {"normalized_result": {"substeps": [{"evidence": {"normalized_result": {"occurrences": rows}}}]}}}}


def _run(drive: Any, held: dict[str, bytes | str], begin: int = 0, kinds: tuple[str, ...] = (), **steps: Any) -> Any:  # noqa: F811
    """One call over a package REA takes `held` out of: bytes for a file, text for a link to that place."""
    writes = {name: {"link": data} if isinstance(data, str) else base64.b64encode(data).decode() for name, data in held.items()}
    return drive(PACKAGE, args=("unpack", str(begin)), steps={"inspect_artifact": _listing(*kinds), "extract_artifact": {"writes": writes}, **steps})


def _record(ran: Any) -> dict[str, Any]:
    assert ran.code == 0, ran.err
    [record] = parse.rea_pieces_v1(ran.out)
    return record


def test_the_files_of_a_package_come_back_whole_the_programs_first_and_none_twice(drive: Any) -> None:  # noqa: F811
    ran = _run(drive, {"a.txt": b"hello\n", "bin/again": TRUE, "bin/one": TRUE, "none": b"", "self": PACKAGE, "z.sh": OTHER}, kinds=("file",) * 6)
    record = _record(ran)
    assert parse.rea_pieces(ran.out, record) == [TRUE, b"hello\n", OTHER]
    assert record["pieces"] == [{"sha256": _sha(data), "size": len(data)} for data in (TRUE, b"hello\n", OTHER)]
    assert (record["files"], record["same"], record["empty"], record["begin"], record["large"], record["next"]) == (6, 2, 1, 0, 0, None)
    assert record["listed"] == {"file": 6, "directory": 0, "symlink": 0, "slice": 0, "metadata": 0}
    assert [row["answered"] for row in record["asked"]] == [1] * 6 + [0] * 5, "no application is among them"
    # No name out of the package is in the line, and nothing is left behind.
    line = ran.out.partition(b"\n")[0]
    assert not [name for name in (b"a.txt", b"bin/", b"z.sh") if name in line] and ran.left == []


def test_the_package_is_opened_by_its_path_with_no_engine_named(drive: Any) -> None:  # noqa: F811
    calls = dict(_calls(_run(drive, {"in": b"x"})))
    assert list(calls) == list(parse.REA_UNPACKING[:6]) and set(calls["open_binary"]) == {"path"}
    assert calls["extract_artifact"]["output_root"] == calls["inspect_desktop_application"]["path"] == calls["inspect_oci_image_layout"]["path"]


def test_a_link_and_what_it_leads_to_never_come_back_and_the_line_counts_it(drive: Any) -> None:  # noqa: F811
    record = _record(_run(drive, {"in": b"y\n", "link": "/etc/passwd", "folder": "/etc"}, kinds=("file", "symlink", "symlink")))
    assert record["pieces"] == [{"sha256": _sha(b"y\n"), "size": 2}] and record["files"] == 1
    assert (record["listed"]["file"], record["listed"]["symlink"]) == (1, 2)


def test_a_package_rea_refuses_reads_as_refused_and_not_as_an_empty_one(drive: Any) -> None:  # noqa: F811
    record = _record(_run(drive, {}, inspect_artifact={"refused": True}, extract_artifact={"refused": True}))
    asked = {row["question"]: (row["answered"], row["refused"], row["unasked"]) for row in record["asked"]}
    assert asked["extract_artifact"] == asked["inspect_artifact"] == (0, 1, 0) and record["listed"] is None and record["pieces"] == []
    # With no folder there is nothing to ask the two folder questions about.
    assert asked["inspect_desktop_application"] == asked["inspect_oci_image_layout"] == (0, 0, 1)


def _refusal(details: Any) -> dict[str, Any]:
    """REA's answer to a package it takes nothing out of, in the form of 7.2.0: an object written as text, whose message quotes the package."""
    return {"result": {"content": [{"type": "text", "text": json.dumps({"error": {"message": 'not normalized: "../outside"', "details": details}})}], "isError": True}}


@pytest.mark.parametrize("answer, word", [
    (_refusal({"reason": "path"}), "path"), (_refusal({"reason": "limit"}), "limit"), (_refusal({"reason": "../outside"}), "other"), (_refusal({"reason": ["path"]}), "other"),
    (_refusal(None), "other"), ({"result": {"content": [], "isError": True}}, "other"), ({"result": {"content": [{"type": "text", "text": "no"}], "isError": True}}, "other"),
    ({"error": True}, "other"),
])
def test_why_rea_refused_a_package_is_one_of_three_words_and_never_reas_own_text(drive: Any, answer: dict[str, Any], word: str) -> None:  # noqa: F811
    ran = _run(drive, {}, inspect_artifact=answer, extract_artifact=answer)
    assert _record(ran)["refused"] == word and b"outside" not in ran.out.partition(b"\n")[0]


def test_a_package_rea_took_apart_names_no_reason(drive: Any) -> None:  # noqa: F811
    assert _record(_run(drive, {"in": b"x"}, inspect_artifact=_refusal({"reason": "limit"})))["refused"] is None


def test_the_files_of_a_firmware_image_stand_behind_those_of_the_package(drive: Any) -> None:  # noqa: F811
    ran = _run(drive, {"in": b"one"}, extract_uefi_firmware={"writes": {"volume/a.efi": base64.b64encode(b"two").decode()}})
    assert parse.rea_pieces(ran.out, _record(ran)) == [b"one", b"two"]


def test_a_package_of_many_files_is_gone_through_in_several_calls_and_none_is_lost(drive: Any) -> None:  # noqa: F811
    held = {f"{n:03}": f"file {n}".encode() for n in range(150)}
    found, at, calls = [], 0, 0
    while at is not None:
        ran = _run(drive, held, begin=at)
        record = _record(ran)
        parse.rea_pieces_check([record], _sha(PACKAGE), at)
        found += parse.rea_pieces(ran.out, record)
        assert record["next"] is None or record["next"] > at
        at, calls = record["next"], calls + 1
    assert calls == 3 and sorted(found) == sorted(held.values())


def test_a_file_too_large_for_any_call_is_passed_over_by_the_one_that_begins_with_it(drive: Any) -> None:  # noqa: F811
    big = b"x" * (parse.REA_MAX_PIECE_BYTES + 1)
    first = _record(_run(drive, {"a": b"small", "b": big, "c": b"last"}))
    assert (len(first["pieces"]), first["large"], first["next"]) == (1, 0, 1)
    second = _record(_run(drive, {"a": b"small", "b": big, "c": b"last"}, begin=1))
    assert ([row["sha256"] for row in second["pieces"]], second["large"], second["next"]) == ([_sha(b"last")], 1, None)


def test_a_call_that_begins_behind_the_last_file_brings_none(drive: Any) -> None:  # noqa: F811
    record = _record(_run(drive, {"a": b"one"}, begin=7))
    assert (record["files"], record["begin"], record["pieces"], record["next"]) == (1, 7, [], None)


def test_nothing_of_a_folder_rea_was_still_writing_in_is_handed_over(drive: Any) -> None:  # noqa: F811
    # What lay there when REA was given up on came out as the package's files, a half written one among them, and nothing said so.
    ran = drive(PACKAGE, args=("unpack", "0"), clocks={"late": 3000}, steps={"extract_artifact": {"writes": {"half": base64.b64encode(b"half a fi").decode()}, "hangs": True}})
    record = _record(ran)
    assert (record["files"], record["pieces"], parse.rea_pieces_cut(record)) == (0, [], True)
    assert [row for row in record["asked"] if row["question"] == "extract_artifact"] == [{"question": "extract_artifact", "answered": 0, "refused": 0, "over": 1, "unasked": 0}]


def test_an_answer_too_large_to_keep_costs_the_answer_and_not_the_files(drive: Any) -> None:  # noqa: F811
    record = _record(drive(PACKAGE, args=("unpack", "0"), steps={"extract_artifact": {"writes": {"in": base64.b64encode(b"whole").decode()}, "big": parse.REA_MAX_ANSWER}}))
    assert record["files"] == 1 and parse.rea_pieces_cut(record), "the files are there, and no answer of REA's says that they are all"


def test_a_link_in_the_place_of_the_folder_itself_is_not_followed(drive: Any) -> None:  # noqa: F811
    record = _record(drive(PACKAGE, args=("unpack", "0"), steps={"extract_artifact": {"outside": "/etc"}}))
    assert (record["files"], record["pieces"]) == (0, [])


PLIST = b"bplist00 a made-up list"
SAVED = b"bplist00 a made-up saved object of NSKeyedArchiver"
MACHO = bytes.fromhex("cffaedfe0c000001") + bytes(24)
# A universal file with a program for each of two processors behind its table, the table's order the other way round than the driver's choice.
UNIVERSAL = bytes.fromhex("cafebabe00000002") + b"".join(cpu.to_bytes(4, "big") + bytes(4) + place.to_bytes(4, "big") + (32).to_bytes(4, "big") + bytes(4)
                                                         for cpu, place in ((0x01000007, 64), (0x0100000C, 96))) + bytes(16) + bytes.fromhex("cffaedfe07000001") + bytes(24) + MACHO


@pytest.mark.parametrize(("place", "main", "program", "arch"), [
    ("Demo.app/Contents", "Demo.app/Contents/MacOS/Demo", MACHO, "arm64"), ("Payload/Demo.app", "Payload/Demo.app/Demo", MACHO, "arm64"),
    ("Demo.app/Contents", "Demo.app/Contents/MacOS/Demo", UNIVERSAL, "arm64"),
    ("Demo.app/Contents", "Demo.app/Contents/MacOS/Demo", bytes.fromhex("cffaedfe07000001") + bytes(24), "x86_64"),
], ids=["mac", "phone", "universal", "intel"])
def test_an_application_among_the_files_is_opened_and_its_program_after_it(drive: Any, place: str, main: str, program: bytes, arch: str) -> None:  # noqa: F811
    held = {f"{place}/Info.plist": PLIST, f"{place}/Main.nib": SAVED, f"{place}/Resources/state.data": SAVED, main: program, "note": b"x"}
    ran = _run(drive, held)
    calls = _calls(ran)
    assert [name for name, _ in calls] == list(parse.REA_UNPACKING)
    (app,), (saved,), (_, opened), (traced,) = ([given for name, given in calls if name == asked] for asked in
                                                ("open_bundle_resources", "inspect_keyed_archive", "open_binary", "trace_dylib_resolution"))
    folder = place.removesuffix("/Contents")
    assert app["path"].endswith(f"/out/{folder}") and opened["path"].endswith(f"/out/{main}") and traced == {"architecture": arch}
    assert saved == {"path": f"{place}/Resources/state.data".removeprefix(f"{folder}/"), "limit": 20000}, "a nib is the other question's"
    # The names go to REA alone.
    assert not [name for name in (b"Demo", b"state.data", b"Payload") if name in ran.out.partition(b"\n")[0]] and _record(ran)["files"] == 5


def test_the_application_is_taken_and_not_a_helper_inside_it_nor_a_program_beside_its_own(drive: Any) -> None:  # noqa: F811
    # "Frameworks" stands before "Info.plist" and "Agent" before "Demo", so the first by name was the wrong one twice.
    helper = "Demo.app/Contents/Frameworks/Demo Helper.app/Contents"
    held = {f"{helper}/Info.plist": PLIST, f"{helper}/MacOS/Demo Helper": MACHO, "Demo.app/Contents/Info.plist": PLIST, "Demo.app/Contents/MacOS/Agent": MACHO + b"1",
            "Demo.app/Contents/MacOS/Demo": MACHO + b"2"}
    calls = _calls(_run(drive, held))
    assert [given["path"].rpartition("/out/")[2] for name, given in calls if name in ("open_bundle_resources", "open_binary")][1:] == ["Demo.app", "Demo.app/Contents/MacOS/Demo"]


def test_nothing_is_asked_of_an_application_or_a_program_rea_did_not_open(drive: Any) -> None:  # noqa: F811
    held: dict[str, bytes | str] = {"Demo.app/Contents/Info.plist": PLIST, "Demo.app/Contents/state": SAVED}
    asked = {row["question"]: row for row in _record(_run(drive, held, open_bundle_resources={"refused": True}))["asked"][6:]}
    assert asked["open_bundle_resources"]["refused"] == 1 and all(asked[name]["unasked"] == 1 for name in parse.REA_UNPACKING[7:])


@pytest.mark.parametrize("last", ["open_bundle_resources", "inspect_keyed_archive", "trace_dylib_resolution"])
def test_an_application_that_ends_rea_costs_its_answers_and_not_the_files(drive: Any, last: str) -> None:  # noqa: F811
    # The run ended there with no file, and so did every call after it: a package with such an application in it stayed shut for good.
    held: dict[str, bytes | str] = {"Demo.app/Contents/Info.plist": PLIST, "Demo.app/Contents/state": SAVED, "Demo.app/Contents/MacOS/Demo": MACHO}
    record = _record(_run(drive, held, **{last: {"exit": 1}}))
    assert record["files"] == 3 and len(record["pieces"]) == 3 and not parse.rea_pieces_cut(record)
    at = len(parse.REA_UNPACKING) - 1 - parse.REA_UNPACKING[::-1].index(last)
    assert record["asked"][at]["over"] == 1 and all(row["unasked"] == 1 for row in record["asked"][at + 1:])


@pytest.mark.parametrize("step", ["inspect_artifact", "extract_artifact", "extract_uefi_firmware"])
def test_rea_ending_before_the_files_are_out_still_ends_the_run(drive: Any, step: str) -> None:  # noqa: F811
    _refused(_run(drive, {"a.txt": b"x"}, **{step: {"exit": 1}}), "REA did not run to the end")


def test_an_answer_too_large_to_keep_and_a_later_end_leave_the_files(drive: Any) -> None:  # noqa: F811
    writes = {place: base64.b64encode(data).decode() for place, data in {"Demo.app/Contents/Info.plist": PLIST, "a.txt": b"x"}.items()}
    record = _record(drive(PACKAGE, args=("unpack", "0"), steps={"extract_artifact": {"writes": writes, "big": parse.REA_MAX_ANSWER}, "open_bundle_resources": {"exit": 1}}))
    assert record["files"] == 2 and parse.rea_pieces_cut(record)


@pytest.mark.parametrize("held", [{"a.txt": b"x"}, {"Demo.app/readme": b"x"}, {"D\u00e9mo.app/Contents/Info.plist": PLIST}, {"Demo.app/Contents/Info.plist": "/etc/passwd"}],
                         ids=["none", "no-list", "a-name-that-is-no-plain-text", "a-link"])
def test_with_no_application_its_questions_are_told_as_not_asked(drive: Any, held: dict[str, bytes | str]) -> None:  # noqa: F811
    record = _record(_run(drive, held))
    assert [(row["question"], row["unasked"]) for row in record["asked"][-5:]] == [(name, 1) for name in parse.REA_UNPACKING[-5:]] and record["files"] <= 1


def test_an_entry_of_a_kind_rea_has_no_word_for_ends_the_run(drive: Any) -> None:  # noqa: F811
    _refused(_run(drive, {"in": b"x"}, kinds=("file", "socket")), "an answer of another shape")


# --- the parser ------------------------------------------------------------------------------------------------------

def _made(held: list[bytes], answers: bytes = reapieces.ANSWERS, **changed: Any) -> bytes:
    """An output in the driver's form, the line's own values changed by `changed`."""
    return reapieces.output(_sha(PACKAGE), held, answers, **changed)


def test_the_made_up_output_is_read_and_every_cut_of_it_is_refused() -> None:
    whole = _made([b"one", b"\n\n{}", TRUE])
    assert len(parse.rea_pieces_v1(whole)[0]["pieces"]) == 3
    for end in range(len(whole)):
        with pytest.raises(parse.ParseError):
            parse.rea_pieces_v1(whole[:end])


@pytest.mark.parametrize("data, why", [
    (_made([b"one", b"two"]) + b"x", "bytes stand behind the last file"),
    (_made([b"one", b"two"])[:-3] + b"tow", "a file is not the one the line names"),
    (_made([b"one", b"one"]), "not each another one"),
    (_made([PACKAGE]), "not each another one"),
    (_made([b"one"], files=2), "do not add up"),
    (_made([b"one"], begin=1), "do not add up"),
    (_made([b"one"], files=3, next=2), "do not add up"),
    (_made([b"one"], files=2, next=2), "do not add up"),
    (_made([], files=9, begin=5, next=5), "next is not behind"),
    (_made([], files=9, begin=5, next=3), "next is not behind"),
    (_made([b"one"], artifact_sha256=[]), "artifact_sha256 is not"),
    (_made([b"one"], artifact_sha256={}), "artifact_sha256 is not"),
    (_made([b"one"], same=2), "do not add up"),
    (_made([b"one"], files=3, large=2), "do not add up"),
    (_made([b"one"], pieces=[{"sha256": _sha(b"one"), "size": 0}]), "size is not a whole number"),
    (_made([b"one"], pieces=[{"sha256": _sha(b"one"), "size": True}]), "size is not a whole number"),
    (_made([b"one"], pieces=[{"sha256": _sha(b"one"), "size": 3, "name": "../x"}]), "pieces is not a list"),
    (_made([bytes([n]) for n in range(65)]), "pieces is not a list"),
    (_made([b"one"], action="functions"), "action is not one of"),
    (_made([b"one"], listed={"file": 1}), "listed does not count"),
    (_made([b"one"], answers=b'{"a":1}\n{"b":2}\n'), "the answer is not REA's answers"),
    (_made([b"one"], answer_sha256="0" * 64), "answer_sha256 is not"),
    (_made([b"one"], refused="../x"), "refused is not one of"),
    (_made([b"one"], refused="path", asked=json.loads(_made([b"one"]).split(b"\n")[0])["asked"]), "do not agree"),
    (_made([], asked=[{"question": name, "answered": int(n == 0), "refused": int(n == 2), "over": 0, "unasked": 0} for n, name in enumerate(parse.REA_UNPACKING)],
           answers=b'{"a":1}\n{"b":2}\n'), "do not agree"),
])
def test_an_output_off_its_form_is_refused_in_words_that_quote_nothing(data: bytes, why: str) -> None:
    with pytest.raises(parse.ParseError, match=re.escape(why)) as caught:
        parse.rea_pieces_v1(data)
    assert "../x" not in str(caught.value)


def test_the_check_holds_the_output_to_the_package_and_the_place_of_the_call() -> None:
    records = parse.rea_pieces_v1(_made([b"one"], files=2, begin=1))
    parse.rea_pieces_check(records, _sha(PACKAGE), 1)
    for sha256, begin, why in ((_sha(b"other"), 1, "not of the artifact"), (None, 1, "names no artifact"), (_sha(PACKAGE), 0, "does not begin where"), (_sha(PACKAGE), None, "does not begin where")):
        with pytest.raises(parse.ParseError, match=why):
            parse.rea_pieces_check(records, sha256, begin)


def test_the_drivers_caps_and_words_are_the_parsers() -> None:
    text = test_rea_driver.DRIVER.read_text(encoding="utf-8")
    assert f"MAX_PIECES = {parse.REA_MAX_PIECES};" in text and "MAX_PIECE_BYTES = 40 * 1024 * 1024;" in text and parse.REA_MAX_PIECE_BYTES == 40 * 1024 * 1024
    assert f"const ENTRIES = {json.dumps(list(parse.REA_ENTRIES))};" in text
    assert f"const REASONS = new Set({json.dumps(list(parse.REA_REFUSED[:-1]))});" in text and parse.REA_REFUSED[-1] == "other"
    table = (test_rea_driver.DRIVER.parent / "questions.mjs").read_text(encoding="utf-8")
    named = table[table.index("export const UNPACKING"):]
    assert tuple(re.findall(r'^  \["([a-z_]+)", ', named[:named.index("]);")], re.M)) == parse.REA_UNPACKING
