"""What Knight asks REA, held to what REA offers: the driver's table (containers/rea/driver/questions.mjs), the list of every tool
with its reason (containers/rea/questions.yaml), the parser's list (parse.REA_QUESTIONS) and the profile's actions say the same.

The table is JavaScript, so a test reads it with this machine's Node. Nothing of REA runs here."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
REA = ROOT / "containers/rea"
TABLE = REA / "driver" / "questions.mjs"
# What none of the tools Knight asks may do. The words are those of REA's own names for a tool that starts, steers or changes something:
# the first word of a name says what it does, and the others name a tool that runs a program wherever they stand.
ACTS = frozenset({"start", "stop", "close", "capture", "observe", "set", "unset", "annotate", "define", "install", "uninstall", "push", "pull", "execute",
                  "instrument", "load", "unload", "resume", "act", "export", "extract", "import", "update", "record", "reset", "sample", "goto"})
RUNNERS = frozenset({"gdb", "frida", "adb", "cutter", "rizin"})


def _acts(name: str) -> bool:
    words = name.split("_")
    return words[0] in ACTS or bool(RUNNERS & set(words))


def _table(request: pytest.FixtureRequest, tmp_path: Path) -> dict[str, Any]:
    node = shutil.which("node")
    if node is None:
        said = f"{request.node.name} NOT RUN: no Node on this machine"
        if os.environ.get("CI"):
            pytest.fail(f"{said}, and CI does not leave REA's questions unread")
        pytest.skip(said)
    script = tmp_path / "dump.mjs"
    script.write_text("const table = await import(process.argv[2]);\nconsole.log(JSON.stringify({ ...table, filled: undefined }));\n", encoding="utf-8")
    done = subprocess.run([node, str(script), str(TABLE)], capture_output=True, text=True, timeout=60, check=True, env={"PATH": os.environ["PATH"]})
    said_: dict[str, Any] = json.loads(done.stdout)
    return said_


@pytest.fixture
def table(request: pytest.FixtureRequest, tmp_path: Path) -> dict[str, Any]:
    return _table(request, tmp_path)


def _list() -> dict[str, dict[str, dict[str, Any]]]:
    held: dict[str, dict[str, dict[str, Any]]] = yaml.safe_load((REA / "questions.yaml").read_text(encoding="utf-8"))
    return held


def _names(half: dict[str, dict[str, Any]]) -> list[str]:
    return [name for group in half.values() for name in group["tools"]]


def test_the_table_the_list_the_parser_and_the_profile_name_the_same_questions(table: dict[str, Any]) -> None:
    asked = {action: tuple(name for name, _ in rows) for action, rows in table["QUESTIONS"].items()}
    assert asked == parse.REA_QUESTIONS and tuple(asked) == parse.REA_ACTIONS
    unpacking = tuple(name for name, _ in table["UNPACKING"])
    assert unpacking == parse.REA_UNPACKING and table["UNPACK"] == parse.REA_UNPACK not in asked
    assert {name for names in (*asked.values(), unpacking) for name in names} | set(table["OPENING"]) == set(_names(_list()["asked"]))
    held = yaml.safe_load((ROOT / "profiles/re/rea.static.yaml").read_text(encoding="utf-8"))
    assert held["inputs"]["action"]["values"] == list(asked) and held["inputs"]["address"] == {"type": "int", "min": 0, "max": 2**64 - 1, "default": 0}
    assert set(asked) - set(table["WITH_GHIDRA"]) == set(parse.REA_WITHOUT_GHIDRA)
    assert set(table["OF_ONE_PROGRAM"]) == set(asked) - {"other_file"} and set(table["TAKES_ADDRESS"]) <= {*asked, table["UNPACK"]}


def test_every_tool_of_reas_stands_in_the_list_once_and_each_group_left_out_says_why() -> None:
    held = _list()
    assert set(held) == {"version", "asked", "left_out"}
    names = _names(held["asked"]) + _names(held["left_out"])
    assert len(names) == len(set(names)) == 288
    for group in (*held["asked"].values(), *held["left_out"].values()):
        assert set(group) == {"why", "tools"} and group["why"].endswith(".") and group["tools"] == sorted(group["tools"])
    profile = yaml.safe_load((ROOT / "profiles/re/rea.static.yaml").read_text(encoding="utf-8"))
    assert str(held["version"]) == profile["version"], "a new REA is read against this list first"


def test_no_question_knight_asks_starts_steers_or_changes_anything(table: dict[str, Any]) -> None:
    asked = _names(_list()["asked"])
    # Two write, and only the files of a package, into a folder of the call's own that is gone with it: `unpack` asks them and no other action does.
    writing = ["extract_artifact", "extract_uefi_firmware"]
    assert [name for name in asked if _acts(name)] == writing
    assert [name for rows in table["QUESTIONS"].values() for name, _ in rows if name in writing] == []
    into = {name: {key for key, value in given.items() if value in ("$OUT", "$FIRMWARE")} for name, [given] in table["UNPACKING"] if name in writing}
    assert into == {"extract_artifact": {"output_root"}, "extract_uefi_firmware": {"output_directory"}}
    # The words above are the ones the tools that are left out for it carry, so the check can fail.
    acting = _list()["left_out"]["runs_or_steers_a_program"]["tools"] + _list()["left_out"]["writes_into_the_analysis"]["tools"]
    assert len(acting) == 32 and [name for name in acting if not _acts(name)] == []


def test_an_input_holds_knights_own_words_the_file_an_address_or_an_answer_of_the_same_run(table: dict[str, Any]) -> None:
    found: set[str] = set()

    def walk(value: Any) -> None:
        for one in value.values() if isinstance(value, dict) else value if isinstance(value, list) else ():
            walk(one)
        if isinstance(value, str) and value.startswith("$"):
            found.add(value.split(".")[0].split(":")[0])

    for rows in (*table["QUESTIONS"].values(), table["UNPACKING"]):
        for _, inputs in rows:
            assert isinstance(inputs, list) and inputs, "a question with no input is never asked"
            walk(inputs)
    # The last six are for the files REA takes out of a package: folders of the call's own, and in one of them an application, a saved object and a program.
    assert found == {"$PATH", "$AT", "$ARCH", "$FROM", "$OUT", "$MADE", "$FIRMWARE", "$APP", "$SAVED", "$MAIN"}
    assert not {"$APP", "$SAVED", "$MAIN", "$OUT", "$MADE", "$FIRMWARE"} & {word for word in found if word in json.dumps(table["QUESTIONS"])}
    # An answer a question builds on is asked for before it, in the same action.
    for rows in table["QUESTIONS"].values():
        before: list[str] = []
        for name, inputs in rows:
            text = json.dumps(inputs)
            assert all(f"$FROM:{other}" not in text or other in before for other in _names(_list()["asked"]))
            before.append(name)


# The questions REA answers in pages, with the largest page each form of REA 7.2.0 allows, read in REA's source. find_xrefs_to_name gives all it
# has when no page is named, a table's rows are never asked for, a file of events comes in the largest page by itself, and a file in Binary
# Application Markup Language (BAML) with too many records is refused, which is counted.
PAGES = {"inspect_native_dispatch_metadata": {"max_records": 20_000}, "trace_native_values": {"limit": 5_000}, "search_bytes": {"limit": 1_000},
         "search_instructions": {"limit": 1_000}, "inspect_native_initializers": {"limit": 4_096}, "inspect_elf_unwind_ranges": {"limit": 4_096},
         "inspect_dwarf_units": {"limit": 256}, "inspect_pe_unwind_ranges": {"limit": 4_096}, "inspect_macho_function_starts": {"limit": 4_096},
         "inspect_kernel_build_config": {"limit": 4_096}}
NO_FIRST_PAGE = {"find_xrefs_to_name", "inspect_sqlite_database", "inspect_evtx_archive", "inspect_baml"}


def test_a_question_answered_in_pages_is_asked_for_the_largest_and_the_pages_say_it_is_the_first(table: dict[str, Any]) -> None:
    # Failed before: REA's own first page, 64 rows of some tools, was counted as the answer and no word said that there was more.
    tools = json.loads(THEIRS.read_text(encoding="utf-8"))["tools"]
    paged = {"limit", "cursor", "max_records", "row_limit"}
    asked = {name: inputs for rows in table["QUESTIONS"].values() for name, inputs in rows}
    assert {name for name in asked if any(paged & set(form["takes"]) for form in tools[name])} == set(PAGES) | NO_FIRST_PAGE
    for name, held in PAGES.items():
        assert all({key: given.get(key) for key in held} == held for given in asked[name]), name
    readme = " ".join((REA / "README.md").read_text(encoding="utf-8").split())
    gaps = (ROOT / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    assert "asks for the largest page and reads no second one" in readme and "asks for the largest page and reads no second one" in gaps


def test_the_functions_looked_for_are_the_ones_the_knowledge_base_lists(table: dict[str, Any]) -> None:
    [names] = [inputs for name, inputs in table["QUESTIONS"]["look_for"] if name == "find_xrefs_to_name"]
    assert [one["name"] for one in names] == (ROOT / "containers/ghidra/export/sinks.txt").read_text(encoding="utf-8").split()


def test_the_image_holds_the_table_beside_the_driver() -> None:
    lines = (REA / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert "COPY --chmod=0444 driver/questions.mjs /opt/knight/driver/questions.mjs" in lines
    assert 'from "./questions.mjs"' in (REA / "driver" / "driver.mjs").read_text(encoding="utf-8")


def test_the_pages_give_the_numbers_of_the_list() -> None:
    held = _list()
    asked, left = len(_names(held["asked"])), len(_names(held["left_out"]))
    assert asked + left == 288
    readme = " ".join((REA / "README.md").read_text(encoding="utf-8").split())
    assert f"REA 7.2.0 offers 288 tools, and `questions.yaml` names each one: {asked} are asked, and {left} are not" in readme
    assert f"Of the 288 tools REA 7.2.0 offers, the driver asks {asked}, which only read" in (ROOT / "docs/tools/reverse-engineering.md").read_text(encoding="utf-8")
    assert f"The {left} of REA's 288 tools Knight does not ask" in (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    assert [action for action in parse.REA_ACTIONS if f"| `{action}` | " not in readme] == []


# REA's own list, cut from the file its package carries (`from` and `sha256` in the fixture): each tool with the inputs it takes, the ones
# it wants and the closed words of an input. A new REA brings a new file, and these two tests say what moved.
THEIRS = ROOT / "tests" / "fixtures" / "rea" / "tools-7.2.0.json"


def test_the_list_holds_every_tool_rea_offers_and_none_it_does_not() -> None:
    theirs = set(json.loads(THEIRS.read_text(encoding="utf-8"))["tools"])
    held = _list()
    ours = set(_names(held["asked"]) + _names(held["left_out"]))
    assert (sorted(theirs - ours), sorted(ours - theirs)) == ([], []), "REA's list and Knight's differ"


def test_each_question_gives_rea_inputs_it_takes_and_every_one_it_wants(table: dict[str, Any]) -> None:
    tools = json.loads(THEIRS.read_text(encoding="utf-8"))["tools"]
    wrong = []
    for action, rows in (*table["QUESTIONS"].items(), (table["UNPACK"], table["UNPACKING"])):
        for name, inputs in rows:
            for given in inputs:
                fits = any(set(form["wants"]) <= set(given) <= set(form["takes"])
                           and all(given[key] in words for key, words in form["words"].items() if key in given and not str(given[key]).startswith("$")) for form in tools[name])
                if not fits:
                    wrong.append((action, name, given))
    assert wrong == []
