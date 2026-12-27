"""knight data status on the command line (data map, DM2b): the text, --json held to
config/schemas/data-status.schema.json, --engagement, and the exit codes: 0 always but for a bad engagement name, 2."""
from __future__ import annotations

import json
import os
from pathlib import Path

from knight import cli, datastatus, records, schema
from test_datastatus import ENG, EVIL_LINK, build, guard, put

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "config/schemas" / "data-status.schema.json"


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = cli.main(["data", "status", *argv])
    out, err = capsys.readouterr()
    return code, out, err


def body(text: str) -> list[str]:
    """Every line but the first, which names the time the numbers were read."""
    return text.splitlines()[1:]


def problems(shown: dict) -> list[str]:
    found: list[str] = []
    loaded = json.loads(SCHEMA.read_text(encoding="utf-8"))
    schema.validate(shown, loaded, loaded, "data status", found)
    return found


def test_the_text_is_the_counter_s_text(capsys):
    """Failed before its change: knight had no data command."""
    build()
    code, out, err = run(capsys)
    assert code == 0 and err == ""
    assert out.startswith("knight data status, read at ")
    assert body(out) == body(datastatus.text(datastatus.view()))
    assert f"engagement {ENG}: open" in out and "close due: not set: no retention period (DM3)" in out


def test_json_is_one_ascii_object_held_to_its_schema_with_the_facts_of_the_text(capsys, tmp_path):
    build()
    put(records.report_dir(ENG) / "notes.txt", 9)
    os.symlink(tmp_path, records.report_dir(ENG) / EVIL_LINK)
    code, out, _err = run(capsys, "--json")
    assert code == 0 and out.endswith("\n") and out.count("\n") == 1 and out.isascii()
    shown = json.loads(out)
    assert shown["schema"] == datastatus.SCHEMA == "knight.data-status/1"
    assert problems(shown) == []
    _code, text, _err = run(capsys)
    assert body(datastatus.text(shown)) == body(text)
    assert "\x1b" not in json.dumps(shown, ensure_ascii=False)


def test_the_schema_refuses_what_the_counter_never_prints(capsys):
    build()
    shown = json.loads(run(capsys, "--json")[1])
    assert problems({**shown, "extra": 1}) == ["data status: unknown field 'extra'"]
    [eng] = shown["engagements"]
    eng["state"] = "deleted"
    assert any("state" in p for p in problems(shown))


def test_engagement_names_one(capsys):
    build()
    build("dm-other")
    shown = json.loads(run(capsys, "--json")[1])
    assert [e["engagement"] for e in shown["engagements"]] == ["dm-acme", "dm-other"]
    shown = json.loads(run(capsys, "--engagement", "dm-other", "--json")[1])
    assert [e["engagement"] for e in shown["engagements"]] == ["dm-other"]


def test_an_empty_home_exits_0(capsys):
    code, out, _err = run(capsys)
    assert code == 0 and "no engagement has files in this Knight home" in out


def test_a_bad_engagement_name_exits_2(capsys):
    code, out, err = run(capsys, "--engagement", "../x")
    assert code == 2 and out == "" and err.startswith("refuse: ")


def test_the_command_opens_nothing_under_the_sealed_store_or_the_keys_folder(capsys, monkeypatch):
    """Through the command: the same numbers with every opener refusing those folders."""
    build()
    before = run(capsys)[1]
    guard(monkeypatch, [records.engagement_dir(ENG), records.keys_dir(ENG)])
    code, after, _err = run(capsys)
    assert code == 0 and body(after) == body(before)


def test_the_page_says_what_the_command_prints():
    """Failed before its change: there was no page. docs/data-status.md names the command's options, every field of
    its JSON object, each state, close due as it prints and the schema file, and docs/README.md lists the page."""
    page = (ROOT / "docs" / "data-status.md").read_text(encoding="utf-8")
    loaded = json.loads(SCHEMA.read_text(encoding="utf-8"))
    engagement = loaded["$defs"]["engagement"]["properties"]
    for name in [*loaded["properties"], *engagement, *loaded["properties"]["machine"]["properties"]]:
        assert f"`{name}`" in page, name
    for state in engagement["state"]["enum"]:
        assert f"`{state}`" in page, state
    assert f"`{datastatus.CLOSE_DUE}`" in page and "`--engagement`" in page and "`--json`" in page
    assert "config/schemas/data-status.schema.json" in page and "`knight.data-status/1`" in page
    assert "](data-status.md)" in (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
