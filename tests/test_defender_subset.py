"""The defender exports held to their sources (milestone M4): the MITRE Adversarial Tactics,
Techniques, and Common Knowledge (ATT&CK) Navigator layer validates against the pinned layer schema and names only
technique ids the shipped profiles declare, and every value in the layer and in the comma separated values (CSV)
activity log is held to the audit chain entry it came from.

The exports read the verified audit chain alone, never the rendered report. A technique id comes from the `call`
entry's `attack_ids`, a call's time, target, addresses and outcome from the `call` entry itself, and a verdict word
from the newest `joust_verdict` entry of the step. The tests here read the chain on their own and rebuild what each
value must be from those entries: an export that carries a value from anywhere else, or a column the chain does not
hold, fails them.

Every call is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held, and
every verdict by `joust.write`. The schema check uses jsonschema, a dev requirement, and fails when it is missing, so
it always counts in its shard.
"""

from __future__ import annotations

import csv
import importlib
import io
import json
import re

import pytest
import yaml
from opabin import needs_opa

from test_joust_match import DEST, SOURCE, alerts, clock, committed, inside, line, pulled, pulls  # noqa: F401 - fixtures
from test_run import ROOT, SCAN, docker, home, verified  # noqa: F401 - fixtures
from knight import audit, cli, failure, joust, output, parse, run

ENGAGEMENT = "lab-001"
NAABU = dict(SCAN, tool="naabu")
SCHEMA = ROOT / "config/schemas" / "navigator-layer.schema.json"
# A refused call whose target opens with a formula character and holds a terminal escape: the log guards and cleans it.
PLANTED = '=HYPERLINK("http://example.com/KNIGHT-SUBSET-91c2")\x1b[31m'
# The one apostrophe the log puts before a cell that opens with one of these (Decision 9 of the plan).
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
# The Joust's statuses from least detected to most: the order "worst verdict" follows.
WORST_FIRST = ("invisible", "logged_silent", "alerted")



def a_pull() -> dict:
    """The pull entry a write is handed: a new `joust_pull` entry for a file of its own, the chain's next hex digit 64
    times, so a second write judges a step again rather than finding it judged by that file already (ALREADY_PULLED)."""
    return pulled("0123456789abcdef"[len(pulls())])

def defender():
    return importlib.import_module("knight.defender")


def no_attack_profiles() -> tuple[str, ...]:
    """scripts/check_repo.py NO_ATTACK_PROFILES, read from the checker itself, so the layer test and the check that lets
    those analyze profiles name no ATT&CK id hold one list."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_for_the_layer", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.NO_ATTACK_PROFILES


def validator():
    """A JSON Schema draft 2020-12 validator over the pinned layer schema. jsonschema is a dev requirement; without it
    the test fails, never skips, so the shard count cannot drop under the floor unseen."""
    try:
        import jsonschema
    except ImportError:
        pytest.fail("jsonschema is not installed: install the dev requirements, pip install --require-hashes -r requirements-dev.txt")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def judged(step, priority=None):
    """The step's verdict against the threshold Warning: alerted at Warning, logged_silent at Debug, invisible with no alert."""
    return joust.judge(step, alerts(line(inside(step), priority)) if priority else [], "Warning")


def engagement(verified):  # noqa: F811 - the fixture's value
    """A chain with two judged steps, one judged twice, and a refused call with a planted target. It gives the entry
    number of the head before the newest pull, so a test can pin an export there too."""
    committed(verified)
    committed(verified, NAABU)
    refused = run.execute(dict(SCAN, target=PLANTED), verified[0], verified[2])
    assert refused.status == "refused"
    one, two = joust.steps(audit.entries(ENGAGEMENT))[0]
    joust.write(ENGAGEMENT, [judged(one), judged(two, "Debug")], a_pull())
    older = audit.entries(ENGAGEMENT)[-1]["seq"]
    # The newer pull judges nmap's step again: its newest verdict is alerted, its older one invisible.
    joust.write(ENGAGEMENT, [judged(one, "Warning")], a_pull())
    return older


def navigator(tmp_path, capsys, *more, name="layer.json"):
    out = tmp_path / "exports" / name
    capsys.readouterr()
    code = cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(out), *more])
    assert code == 0, capsys.readouterr().err
    return json.loads(out.read_text(encoding="utf-8")), out.read_text(encoding="utf-8")


def activity_log(tmp_path, capsys, *more, name="log.csv"):
    out = tmp_path / "exports" / name
    capsys.readouterr()
    code = cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(out), *more])
    assert code == 0, capsys.readouterr().err
    rows = list(csv.reader(io.StringIO(out.read_bytes().decode("utf-8"), newline="")))
    return rows[0], rows[1:]


def chain(at=None):
    """The verified chain up to and including entry `at`, or all of it."""
    entries = audit.entries(ENGAGEMENT)
    return entries if at is None else entries[: at + 1]


def newest_verdicts(cut):
    """The newest `joust_verdict` entry of each step, by its call entry's number, read in chain order."""
    latest = {}
    for entry in cut:
        if entry["kind"] == joust.VERDICT:
            latest[entry["data"]["call_entry"]] = entry
    return latest


# --- the layer --------------------------------------------------------------------------------------------------


def layer_from_chain(cut):
    """The layer the chain entries `cut` give, built here from the entries alone: each technique id from the call
    entries the newest verdicts name, each status from those verdict entries, the head from the last entry. Every
    other value is one of the module's fixed words."""
    d = defender()
    statuses: dict[str, list[str]] = {}
    judged = {step["call_entry"] for step in joust.steps(cut)[0]}
    for seq, verdict in sorted(newest_verdicts(cut).items()):
        call = cut[seq]
        assert call["seq"] == seq and call["kind"] == "call" and seq in judged and verdict["seq"] > seq
        for technique in dict.fromkeys(call["data"]["attack_ids"]):
            statuses.setdefault(technique, []).append(verdict["data"]["status"])
    techniques = []
    for technique in sorted(statuses):
        seen = statuses[technique]
        worst = next(status for status in WORST_FIRST if status in seen)
        named = ", ".join(f"{seen.count(status)} {status}" for status in joust.STATUSES if status in seen)
        techniques.append({"techniqueID": technique, "enabled": True, "score": d.SCORES[worst], "color": d.COLORS[worst],
                           "comment": f"{len(seen)} {'step' if len(seen) == 1 else 'steps'}: {named}"})
    head = cut[-1]
    return {
        "name": d.NAME,
        "domain": "enterprise-attack",
        "versions": {"layer": "4.5", "navigator": "4.9.0"},
        "description": d.DESCRIPTION,
        "techniques": techniques,
        "legendItems": [{"label": status, "color": d.COLORS[status]} for status in joust.STATUSES],
        "metadata": [{"name": "audit chain entry", "value": str(head["seq"])}, {"name": "audit chain entry hash", "value": head["hash"]}],
    }


@needs_opa
def test_the_layer_validates_against_the_pinned_layer_schema(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    check = validator()
    older = engagement(verified)
    current, _ = navigator(tmp_path, capsys)
    pinned, _ = navigator(tmp_path, capsys, "--at", str(older), name="older.json")
    assert current["techniques"], current
    for doc in (current, pinned):
        assert sorted(check.iter_errors(doc), key=str) == []
    # The schema's id pattern is the one the module and scripts/check_repo.py hold every id to.
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert schema["$defs"]["technique"]["properties"]["techniqueID"]["pattern"] == f"^{defender().ATTACK_ID.pattern}$"
    assert schema["properties"]["versions"]["properties"]["layer"] == {"const": defender().LAYER_VERSION}
    # The validator refuses what the layer format refuses, so a pass above means something.
    first = current["techniques"][0]
    bad = [
        {**current, "versions": {**current["versions"], "layer": "4.4"}},
        {**current, "versions": {"layer": "4.5"}},
        {**current, "versions": {**current["versions"], "navigator": "4.8.9"}},
        {**current, "versions": {**current["versions"], "attack": "18"}},
        {**current, "techniques": [{**first, "tactic": "discovery"}]},
        {**current, "techniques": [{**first, "techniqueID": "T12"}]},
        {**current, "techniques": [{**first, "techniqueID": "T1046.1"}]},
        {**current, "domain": "cloud-attack"},
        {key: value for key, value in current.items() if key != "name"},
        {**current, "source_address": SOURCE},
    ]
    for doc in bad:
        assert not check.is_valid(doc), doc
    for release in ("4.9.0", "4.10.2", "5.2.0", "10.0.0"):
        assert check.is_valid({**current, "versions": {"layer": "4.5", "navigator": release}}), release
    for release in ("4.8.0", "3.9.0", "4.9", "4.09.0", "v4.9.0"):
        assert not check.is_valid({**current, "versions": {"layer": "4.5", "navigator": release}}), release


@needs_opa
def test_the_layer_names_only_ids_the_shipped_profiles_declare(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    declared: dict[str, list[str]] = {}
    unnamed = no_attack_profiles()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        # An ai or mcp profile may name MITRE ATLAS ids under atlas alone, and then declares no ATT&CK id
        # for the layer; so does an analyze profile of check_repo's NO_ATTACK_PROFILES, which tries no technique, and a profile
        # of lane re, which reads a file and tries nothing (check_repo.py READING_LANES). attack is read whenever it is there,
        # as before, so any other profile that names neither still fails.
        exempt = "atlas" in data or path.parent.name == "re" or (path.relative_to(ROOT).as_posix() in unnamed and data.get("class") == "analyze")
        declared[f"{path.parent.name}/{path.stem}"] = data["attack"] if "attack" in data or not exempt else []
    assert declared["scout/nmap"] and declared["scout/naabu"]
    engagement(verified)
    doc, _ = navigator(tmp_path, capsys)
    ids = [tech["techniqueID"] for tech in doc["techniques"]]
    assert ids
    every = {i for named in declared.values() for i in named}
    assert set(ids) <= every, sorted(set(ids) - every)
    # Each id is one the profile of a judged call declares: the run loop copied it from that profile file.
    judged_profiles = {f"{chain()[seq]['data']['lane']}/{chain()[seq]['data']['tool']}" for seq in newest_verdicts(chain())}
    assert set(ids) == {i for name in judged_profiles for i in declared[name]}


@needs_opa
def test_every_layer_value_is_held_to_the_chain_entry_it_came_from(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    older = engagement(verified)
    for more, at in (((), None), (("--at", str(older)), older)):
        doc, raw = navigator(tmp_path, capsys, *more, name=f"layer-{at}.json")
        cut = chain(at)
        assert doc == layer_from_chain(cut)
        # The newest verdict counts: at the current head nmap's step is alerted, at the older head invisible.
        statuses = {tech["techniqueID"]: tech["comment"] for tech in doc["techniques"]}
        assert statuses["T1595.001"] == ("1 step: 1 alerted" if at is None else "1 step: 1 invisible")
        # No value of a call or verdict entry beyond its ids and status reaches the layer: no time, target or address.
        for entry in cut:
            if entry["kind"] in ("call", joust.VERDICT):
                assert entry["time"] not in raw
                for key in ("target", "resolved_address", "source_address", "address"):
                    value = entry["data"].get(key)
                    if isinstance(value, str) and value:
                        assert value not in raw, (entry["seq"], key)
        assert re.findall(r"[0-9a-f]{64}", raw) == [cut[-1]["hash"]]


# --- the activity log -------------------------------------------------------------------------------------------


def held_cell(value):
    """The cell a chain value gives: its terminal escapes shown, each half of a surrogate pair, which UTF-8 cannot
    encode, shown as the same kind of escape, then cut to the parser field cap; a value that is no text gives an empty
    cell."""
    if not isinstance(value, str):
        return ""
    shown = "".join(f"\\u{ord(char):04x}" if 0xD800 <= ord(char) <= 0xDFFF else char for char in output.terminal(value))
    return shown[: parse.MAX_FIELD]


def unguard(cell, value):
    """`cell` with the one apostrophe the formula guard adds taken off, when the chain value calls for it."""
    if held_cell(value).startswith(FORMULA_STARTS):
        assert cell.startswith("'"), cell
        return cell[1:]
    return cell


def ids_of(data):
    """The technique ids cell a call entry's data gives: each id that is a technique id, once, in the entry's order.
    The cell passes neither the terminal escapes nor the formula guard, so the id pattern is all that it may hold."""
    named = data.get("attack_ids")
    if not isinstance(named, list):
        return None
    return " ".join(dict.fromkeys(i for i in named if isinstance(i, str) and defender().ATTACK_ID.fullmatch(i)))


def word_of(verdict):
    """The verdict cell a step's newest verdict entry gives: its status when that is one of the three words Knight
    writes, else nothing. The cell passes neither the terminal escapes nor the formula guard."""
    status = verdict["data"].get("status") if verdict else None
    return status if isinstance(status, str) and status in joust.STATUSES else None


def counted(verdict, key, part=None):
    """A count cell a step's newest verdict entry gives, when its word is given: `key` of its data, or `part` of that,
    as text; a priority of None, and any value of a verdict that gives no word, is no text."""
    if word_of(verdict) is None:
        return None
    value = verdict["data"][key] if part is None else verdict["data"][key][part]
    return None if value is None else str(value)


# Each column the log may hold and the chain value it is read from: the call entry, and the step's newest verdict
# entry for the verdict word. A column with no reader here is one the chain does not hold.
FROM_CHAIN = {
    "entry": lambda call, verdict: str(call["seq"]),
    "time_utc": lambda call, verdict: call["time"],
    "lane": lambda call, verdict: call["data"].get("lane"),
    "tool": lambda call, verdict: call["data"].get("tool"),
    "profile": lambda call, verdict: call["data"].get("profile"),
    "target": lambda call, verdict: call["data"].get("target"),
    "resolved_address": lambda call, verdict: call["data"].get("resolved_address"),
    "source_address": lambda call, verdict: call["data"].get("source_address"),
    "technique_ids": lambda call, verdict: ids_of(call["data"]),
    "status": lambda call, verdict: call["data"].get("status"),
    "failure_class": lambda call, verdict: failure.of(call["data"]) if call["data"].get("status") != "done" else None,
    "verdict": lambda call, verdict: word_of(verdict),
    "shared_matches": lambda call, verdict: counted(verdict, "shared"),
    "unattributed_alerts": lambda call, verdict: counted(verdict, "unattributed", "count"),
    "unattributed_highest": lambda call, verdict: counted(verdict, "unattributed", "highest_priority"),
    "one_address_alerts": lambda call, verdict: counted(verdict, "one_address", "count"),
    "one_address_highest": lambda call, verdict: counted(verdict, "one_address", "highest_priority"),
    "cloud_subject": lambda call, verdict: call["data"].get("subject") if call["data"].get("lane") == "cloud-audit" else None,
}


@needs_opa
def test_every_log_cell_is_held_to_the_chain_entry_it_came_from(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    older = engagement(verified)
    for more, at in (((), None), (("--at", str(older)), older)):
        header, rows = activity_log(tmp_path, capsys, *more, name=f"log-{at}.csv")
        assert [column for column in header if column not in FROM_CHAIN] == []
        assert tuple(header) == tuple(FROM_CHAIN) == defender().LOG_COLUMNS
        cut = chain(at)
        calls = [entry for entry in cut if entry["kind"] == "call"]
        verdicts = newest_verdicts(cut)
        # One row per call entry of the chain up to the head, in chain order, each naming its entry.
        assert [row[0] for row in rows] == [str(call["seq"]) for call in calls]
        for row, call in zip(rows, calls, strict=True):
            for column, cell in zip(header, row, strict=True):
                value = FROM_CHAIN[column](call, verdicts.get(call["seq"]))
                assert unguard(cell, value) == held_cell(value), (call["seq"], column, cell, value)
        nmap, naabu, refused = calls
        by_entry = {row[0]: dict(zip(header, row, strict=True)) for row in rows}
        # The cells, each from its own call entry: the entry's time, its guard's source address,
        # its target and its ids; and the newest verdict's word.
        assert by_entry[str(nmap["seq"])]["time_utc"] == nmap["time"] != naabu["time"]
        assert by_entry[str(nmap["seq"])]["source_address"] == SOURCE == nmap["data"]["source_address"]
        assert by_entry[str(nmap["seq"])]["resolved_address"] == DEST == nmap["data"]["resolved_address"]
        assert by_entry[str(nmap["seq"])]["technique_ids"] == "T1046 T1595.001"
        assert by_entry[str(nmap["seq"])]["verdict"] == ("alerted" if at is None else "invisible")
        assert by_entry[str(naabu["seq"])]["verdict"] == "logged_silent"
        assert by_entry[str(refused["seq"])]["target"] == "'" + output.terminal(PLANTED)
        assert by_entry[str(refused["seq"])]["verdict"] == "" and by_entry[str(refused["seq"])]["source_address"] == ""


# --- the docs ---------------------------------------------------------------------------------------------------


def column_words(column):
    """How the docs name a log column in prose."""
    return {"entry": "entry number", "time_utc": "time"}.get(column, column.replace("_", " "))


def test_the_limitations_row_for_the_exports_says_what_the_tests_hold():
    from test_limitations import _gap_rows, _row_with

    gap, effect, closed = _row_with(_gap_rows(), "A defender export")
    assert "audit chain" in gap and "unsigned" in gap, gap
    # Both commands, and the one source the chain tests above hold every value to.
    for words in ("`knight joust navigator`", "`knight audit attempts --format csv`", "verified audit chain",
                  "the newest `joust_verdict` entry of each step", "`attack_ids`"):
        assert words in effect, words
    # Each log column the log tests hold to its call entry, the call's own time and source address among them.
    missing = [column for column in defender().LOG_COLUMNS if column_words(column) not in effect]
    assert missing == [], missing
    assert "Coordinated Universal Time (UTC)" in effect
    # What the layer chain test finds absent, and what neither file carries.
    for words in ("no host, address, path or time", "no signature", "appends nothing to the audit chain", "SHA-256",
                  "no ATT&CK release", "Falco file a person supplied", "(../threat-model.md)"):
        assert words in effect, words
    assert "prove" not in effect.lower()
    assert "By design" in closed and "not yet scheduled" in closed, closed


def test_the_report_doc_names_both_commands_and_both_files():
    text = (ROOT / "docs" / "report.md").read_text(encoding="utf-8")
    assert "\n## Defender exports\n" in text
    section = text.split("\n## Defender exports\n", 1)[1].split("\n## ", 1)[0]
    for words in ("`knight joust navigator ENGAGEMENT --out FILE`", "`knight audit attempts ENGAGEMENT --format csv --out FILE`",
                  "ATT&CK Navigator layer", "activity log", "`--at SEQ`", "verified audit chain", "`ci.write_bytes`",
                  "appends nothing to the chain", "[known-gaps.md](engineering/known-gaps.md)", "(threat-model.md)"):
        assert words in section, words
    # The layer version carries its fact marker, and every log column is named as the header row names it.
    assert f"{defender().LAYER_VERSION}<!--fact:navigator_layer_version-->" in section
    missing = [column for column in defender().LOG_COLUMNS if f"`{column}`" not in section]
    assert missing == [], missing
    # The section names the tests that hold it, and each one exists in a defender test module.
    named = set(re.findall(r"`(test_[a-z0-9_]+)`", section))
    held = set()
    for module in ("test_defender_layer.py", "test_defender_log.py", "test_defender_subset.py"):
        held |= set(re.findall(r"^def (test_[a-z0-9_]+)\(", (ROOT / "tests" / module).read_text(encoding="utf-8"), re.M))
    assert named and named <= held, sorted(named - held)
    assert "prove" not in section.lower()
