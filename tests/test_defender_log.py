"""`knight audit attempts --format csv`: the activity log, one comma separated values (CSV) row per `call` entry of
the verified audit chain up to one head (milestone M4).

Every cell is read from the chain: the call entry's own Coordinated Universal Time (UTC) time, lane, tool, profile,
target, resolved address, source address, technique ids (`attack_ids`), status and failure class, and the status word
of the newest `joust_verdict` entry of the step. Each cell passes `output.terminal`, then the spreadsheet formula guard,
and is capped at the parser field cap. The file is written by `ci.write_bytes`, owner-only and outside the Knight home,
and nothing is appended to the chain.

Every call here is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held,
every Joust verdict by `joust.write`, and the replay verdict through the helpers tests/test_findings.py writes them
with, as `knight verify` does. The one open source intelligence (OSINT) lookup entry is appended through
`audit.append`, as tests/test_sarif.py appends one. So are the two forged entries, each of which verifies by hash and
copies a real entry but for one value: a verdict entry with a status Knight never writes, and a call entry whose
target holds half of a surrogate pair. The module under test is imported inside each test, so a missing name fails
each test on its own.
"""

from __future__ import annotations

import csv
import importlib
import io
import json
import os
import stat

import pytest
from opabin import needs_opa

import test_findings
from test_joust_match import SOURCE, alerts, clock, committed, inside, line, pulled, pulls  # noqa: F401 - fixtures
from test_run import SCAN, docker, home, verified  # noqa: F401 - fixtures
from knight import audit, cli, failure, findings, joust, parse, profile, run

ENGAGEMENT = "lab-001"
NAABU = dict(SCAN, tool="naabu")
COLUMNS = ("entry", "time_utc", "lane", "tool", "profile", "target", "resolved_address", "source_address", "technique_ids", "status",
           "failure_class", "verdict", "shared_matches", "unattributed_alerts", "unattributed_highest", "one_address_alerts",
           "one_address_highest", "cloud_subject")
MARK = "KNIGHT-CSV-4b7e"



def a_pull() -> dict:
    """The pull entry a write is handed: a new `joust_pull` entry for a file of its own, the chain's next hex digit 64
    times, so a second write judges a step again rather than finding it judged by that file already (ALREADY_PULLED)."""
    return pulled("0123456789abcdef"[len(pulls())])

def defender():
    return importlib.import_module("knight.defender")


def calls():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]


def export(tmp_path, capsys, *more, name="log.csv"):
    out = tmp_path / "exports" / name
    capsys.readouterr()
    code = cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(out), *more])
    return code, capsys.readouterr(), out


def table(out):
    raw = out.read_bytes()
    rows = list(csv.reader(io.StringIO(raw.decode("utf-8"), newline="")))
    return rows[0], rows[1:]


def expected(entry, verdict=""):
    """The row the chain entry gives, each cell read from the entry itself. A verdict word here comes from a verdict
    whose counts beside its status are all 0 (one step judged alone, its alerts all with both addresses), so its five
    count cells read 0, 0, no priority, 0, no priority; a row with no word has five empty count cells. No call of these tests
    is of the cloud-audit lane, so the last cell is empty."""
    d = entry["data"]
    cls = failure.of(d) if d.get("status") != "done" else None
    counts = ["0", "0", "", "0", ""] if verdict else [""] * 5
    return [str(entry["seq"]), entry["time"], d["lane"], d["tool"], d.get("profile") or "", d["target"], d.get("resolved_address") or "",
            d.get("source_address") or "", " ".join(d.get("attack_ids") or []), d["status"], cls or "", verdict, *counts, ""]


def judged(step, priority=None):
    return joust.judge(step, alerts(line(inside(step), priority)) if priority else [], "Warning")


# --- what the log holds ----------------------------------------------------------------------------------------


@needs_opa
def test_one_row_per_call_entry_in_chain_order_with_the_declared_columns(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    committed(verified, NAABU)
    one, two = joust.steps(audit.entries(ENGAGEMENT))[0]
    # Only nmap's step is judged, twice: the newest verdict's word is the one the row carries.
    joust.write(ENGAGEMENT, [judged(one)], a_pull())
    joust.write(ENGAGEMENT, [judged(one, "Warning")], a_pull())
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    header, rows = table(out)
    assert tuple(header) == COLUMNS == defender().LOG_COLUMNS
    nmap, naabu = calls()
    assert rows == [expected(nmap, "alerted"), expected(naabu)]
    # These cells come from the call entry: its own time, its guard's source address and its ids.
    assert rows[0][1] == nmap["time"] and rows[0][1].endswith("Z")
    assert rows[0][7] == SOURCE == nmap["data"]["source_address"]
    assert rows[0][8] == "T1046 T1595.001" and rows[1][8] == "T1046"
    assert [int(row[0]) for row in rows] == sorted(e["seq"] for e in (nmap, naabu))
    assert f"{len(rows)} rows, one per call entry" in captured.out


@needs_opa
def test_a_refused_and_a_failed_call_each_get_a_row_with_status_and_failure_class(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    docker.stdout = b'<!DOCTYPE n [<!ENTITY a "x">]><nmaprun/>'
    failed = run.execute(dict(SCAN), verified[0], verified[2])
    assert failed.status == "failed"
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    _, rows = table(out)
    first, second = calls()
    assert rows == [expected(first), expected(second)]
    assert (rows[0][9], rows[0][10]) == ("refused", refused.failure_class) and rows[0][10]
    assert (rows[1][9], rows[1][10]) == ("failed", "target_caused")
    # A call refused before its commit has no guard, so no source address, and no ids: those cells are empty.
    assert rows[0][7] == "" and first["data"]["source_address"] is None


def test_a_done_call_that_stopped_halfway_is_partial_in_the_log_and_a_failed_one_stays_failed(home, tmp_path, capsys):  # noqa: F811
    for status in ("done", "failed"):
        audit.append(ENGAGEMENT, "call", {"lane": "web", "tool": "playwright", "profile": "browse", "target": "juice-shop.lab.test", "status": status,
                                          "reasons": [], "partial": {"step": 2, "of": 4}})
    code, _, out = export(tmp_path, capsys)
    head, rows = table(out)
    assert code == 0 and [r[head.index("status")] for r in rows] == ["partial", "failed"]


def test_a_cloud_call_names_the_account_it_read_and_no_other_lanes_call_does(home):  # noqa: F811
    """The provider's host is one for every account, so without the account a client's own people could not tell whose settings a
    row read. The column stands last, so a column an importer finds by its place is where it was."""
    test_findings.scan()
    d = defender()
    before = len(d.log_rows(audit.entries(ENGAGEMENT), d.head(audit.entries(ENGAGEMENT))).rows)
    one = {"lane": "cloud-audit", "tool": "github-org", "profile": "settings", "target": "api.github.com", "run_id": "c1", "status": "done", "cloud_account": "reader-seven"}
    for subject in ("acme-lab", run.CLOUD_SUBJECT_NO_ID, "=1+1", None):
        audit.append(ENGAGEMENT, "call", {**one, "subject": subject})
    audit.append(ENGAGEMENT, "call", {**one, "lane": "scout", "subject": "acme-lab"})
    audit.append(ENGAGEMENT, "call_started", {**{k: one[k] for k in ("lane", "tool", "target", "run_id")}, "call_id": "a" * 32, "plan": None, "daemon": None,
                                              "address": "192.0.2.10", "subject": "acme-lab"})
    entries = audit.entries(ENGAGEMENT)
    rows = d.log_rows(entries, d.head(entries)).rows
    assert d.LOG_COLUMNS[-1] == "cloud_subject" and {row[-1] for row in rows[:before]} == {""}
    # The cell passes the guard every text cell passes, so no account's name can be a spreadsheet's formula.
    assert [row[-1] for row in rows[before:]] == ["acme-lab", run.CLOUD_SUBJECT_NO_ID, "'=1+1", "", "", "acme-lab"]
    # The test account that reads it is Knight's own setup and stands in no cell.
    assert "reader-seven" not in d.log_csv(rows).decode()


def test_verifier_verdict_entries_and_osint_entries_are_not_rows(home, tmp_path, capsys):  # noqa: F811
    test_findings.scan()
    f = test_findings.csp_at_root()
    rep = test_findings.replay(f, "10038-positive.jsonl")
    test_findings.verdict("finding_replayed", f, rep)
    audit.append(ENGAGEMENT, "osint_query", {"source": "crtsh", "subject_kind": "domain", "subject": "example.com", "status": "done",
                                             "reasons": [], "call_id": "c" * 32})
    kinds = [e["kind"] for e in audit.entries(ENGAGEMENT)]
    assert "finding_replayed" in kinds and "osint_query" in kinds
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    _, rows = table(out)
    assert [int(row[0]) for row in rows] == [e["seq"] for e in calls()] and len(rows) == 2
    assert {row[3] for row in rows} == {"zap", "replay"}
    assert "crtsh" not in out.read_text(encoding="utf-8") and f["id"] not in out.read_text(encoding="utf-8")
    # The text listing still names the replay verdict, which the log leaves out.
    assert cli.main(["audit", "attempts", ENGAGEMENT]) == 0
    assert f"verdict {findings.VERDICTS['finding_replayed']} {f['id']}" in capsys.readouterr().out


@needs_opa
@pytest.mark.parametrize("lead", ["=", "+", "-", "@"])
def test_a_cell_that_starts_with_a_formula_character_is_guarded_and_a_control_character_is_cleaned(lead, verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    planted = f'{lead}HYPERLINK("http://example.com/{MARK}")\x1b[31m‮'
    result = run.execute(dict(SCAN, target=planted), verified[0], verified[2])
    assert result.status == "refused"
    (entry,) = calls()
    assert entry["data"]["target"] == planted
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    raw = out.read_text(encoding="utf-8")
    assert "\x1b" not in raw and "‮" not in raw
    (row,) = table(out)[1]
    assert row[5] == "'" + f'{lead}HYPERLINK("http://example.com/{MARK}")\\x1b[31m\\u202e'
    # The guard is one apostrophe, and only before a cell that starts with a formula character or a tab or a carriage return.
    d = defender()
    for start in ("=", "+", "-", "@", "\t", "\r"):
        assert d.FORMULA_STARTS.count(start) == 1
    assert d.cell(f"{lead}1") == f"'{lead}1" and d.cell("1-2") == "1-2" and d.cell("'=x") == "'=x"
    # A tab or a carriage return is shown as its escape first, so the guard never sees one raw.
    assert d.cell("\t=1") == "\\x09=1" and d.cell("\r@x") == "\\x0d@x"
    # A cell is capped at the parser field cap.
    assert d.cell("a" * (parse.MAX_FIELD + 40)) == "a" * parse.MAX_FIELD
    assert d.cell(None) == "" and d.cell(7) == ""


@needs_opa
def test_an_id_that_is_no_technique_id_is_left_out_of_the_technique_ids_cell_and_counted(verified, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    # naabu's call runs with a stand-in profile list: an id cut short, a spreadsheet formula, and one real id twice.
    with monkeypatch.context() as patched:
        patched.setattr(profile.Profile, "attack", property(lambda self: ("T12", "=1+1", "T1046", "T1046")))
        committed(verified, NAABU)
    (entry,) = calls()
    assert entry["data"]["attack_ids"] == ["T12", "=1+1", "T1046", "T1046"]
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    (row,) = table(out)[1]
    # The cell holds the one id that is a technique id, once. No other text of the list reaches the file: this cell
    # passes neither the terminal escapes nor the formula guard, so the id pattern is all that keeps a formula out.
    assert row[COLUMNS.index("technique_ids")] == "T1046"
    assert b"=1+1" not in out.read_bytes()
    assert "1 rows, one per call entry; left out 2 ids that are not technique ids" in captured.out


@needs_opa
def test_a_verdict_entry_with_a_status_outside_the_three_words_gives_an_empty_verdict_cell(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    committed(verified, NAABU)
    one, two = joust.steps(audit.entries(ENGAGEMENT))[0]
    (good, other), _skipped = joust.write(ENGAGEMENT, [judged(one, "Warning"), judged(two, "Debug")], a_pull())
    # A verdict entry that verifies by hash but names a status Knight never writes, a spreadsheet formula, for nmap's
    # step: the newest of it. joust.write refuses such a status, so it is appended as the layer test appends its own.
    forged = f'=HYPERLINK("http://example.com/{MARK}")'
    audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "status": forged, "supersedes": good["seq"]})
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    verdict = COLUMNS.index("verdict")
    # nmap's row has no word, since its newest verdict names none of the three, and naabu's row keeps its own. The
    # verdict cell passes neither the terminal escapes nor the formula guard, so the forged text must not reach the file.
    assert [row[verdict] for row in table(out)[1]] == ["", "logged_silent"]
    raw = out.read_text(encoding="utf-8")
    assert MARK not in raw and "HYPERLINK" not in raw
    # At the head before the forged entry, nmap's row holds the word of the verdict Knight wrote.
    code, captured, older = export(tmp_path, capsys, "--at", str(other["seq"]), name="older.csv")
    assert code == 0, captured.err
    assert [row[verdict] for row in table(older)[1]] == ["alerted", "logged_silent"]


def forged_counts(verified):  # noqa: F811
    """nmap's step judged by Knight, then a newer verdict entry for it that verifies by hash and names, as the highest
    priority of its two counts, a spreadsheet formula and a word Falco never writes. joust.write refuses such counts, so it
    is appended as the forged status above is."""
    committed(verified)
    (one,) = joust.steps(audit.entries(ENGAGEMENT))[0]
    (good,), _skipped = joust.write(ENGAGEMENT, [judged(one, "Warning")], a_pull())
    formula = f'=HYPERLINK("http://example.com/{MARK}")'
    audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "unattributed": {"count": 1, "highest_priority": formula},
                                             "one_address": {"count": 2, "highest_priority": "Loud"}, "supersedes": good["seq"]})


@needs_opa
def test_a_count_whose_highest_priority_is_no_falco_priority_gives_empty_count_cells(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # The five count cells rested on one check, that each highest priority is a Falco priority
    # name, and no test held it; with it removed, a hand made verdict entry put its text in the file.
    forged_counts(verified)
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    (row,) = table(out)[1]
    cells = dict(zip(COLUMNS, row, strict=True))
    assert [cells[c] for c in ("verdict", *defender().HIDDEN_COLUMNS)] == ["alerted", "0", "", "", "", ""]
    raw = out.read_text(encoding="utf-8")
    assert MARK not in raw and "HYPERLINK" not in raw and "Loud" not in raw


@needs_opa
def test_the_count_cells_pass_the_cell_guard_the_other_columns_pass(verified, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    # The five count cells skipped `cell`, so the priority check was all that kept a formula
    # out. With that check taken away, the guard alone must still give the formula its apostrophe.
    forged_counts(verified)
    d = defender()
    monkeypatch.setattr(d, "FALCO_PRIORITIES", type("Any", (), {"__contains__": lambda self, _value: True})())
    entries = audit.entries(ENGAGEMENT)
    (row,) = d.log_rows(entries, d.head(entries)).rows
    cells = dict(zip(d.LOG_COLUMNS, row, strict=True))
    assert cells["unattributed_highest"] == "'" + f'=HYPERLINK("http://example.com/{MARK}")'
    assert cells["one_address_highest"] == "Loud" and cells["unattributed_alerts"] == "1"


@needs_opa
def test_half_of_a_surrogate_pair_in_a_call_entry_is_shown_as_an_escape_and_the_log_is_written(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    (real,) = calls()
    # The chain is ASCII JSON, whose escapes can carry half of a surrogate pair, and UTF-8 cannot encode one. A call
    # entry that verifies by hash and holds two in its target, its other values the refused call's own.
    planted = f"{MARK}\ud800.lab.test\udfff"
    with pytest.raises(UnicodeEncodeError):
        planted.encode("utf-8")
    forged = audit.append(ENGAGEMENT, "call", {**real["data"], "target": planted})
    assert [entry["data"]["target"] for entry in calls()] == ["keycloak.lab.test", planted]
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    # The file is written and decodes as UTF-8: both rows are there, and each half shows as its escape.
    _, rows = table(out)
    assert [(row[0], row[COLUMNS.index("target")]) for row in rows] == [(str(real["seq"]), "keycloak.lab.test"),
                                                                        (str(forged["seq"]), f"{MARK}\\ud800.lab.test\\udfff")]
    assert "2 rows, one per call entry" in captured.out
    d = defender()
    assert d.cell("\ud800") == "\\ud800" and d.cell("a\udfff\ud800b") == "a\\udfff\\ud800b"
    # The escape comes before the formula guard and the field cap, as a terminal escape does.
    assert d.cell("=\udc00") == "'=\\udc00"
    assert d.cell("\ud800" * parse.MAX_FIELD) == ("\\ud800" * parse.MAX_FIELD)[: parse.MAX_FIELD]
    # A character beyond the first 65536, which UTF-8 holds whole, is no half of a pair and stays as it is.
    assert d.cell("\U00010348") == "\U00010348"
    assert d.log_csv([[d.cell("a\ud800b")]]).endswith(b"\r\na\\ud800b\r\n")


def test_the_csv_parses_back_to_the_same_cells_with_the_csv_module():
    d = defender()
    rows = [["1", 'say "hi", twice', "a,b", "two\nlines", "", "end\r"], ["2", "plain", "'=1", " ", "x", "y"]]
    raw = d.log_csv(rows)
    assert not raw.startswith(b"\xef\xbb\xbf")
    text = raw.decode("utf-8")
    assert text.startswith(",".join(d.LOG_COLUMNS) + "\r\n") and text.endswith("\r\n")
    parsed = list(csv.reader(io.StringIO(text, newline="")))
    assert parsed == [list(d.LOG_COLUMNS), *rows]
    # Minimal quoting: a plain cell is never quoted.
    assert "\r\n2,plain,'=1, ,x,y\r\n" in text


def test_csv_without_out_is_refused_and_json_with_csv_is_refused_and_out_with_text_is_refused(home, tmp_path, capsys):  # noqa: F811
    audit.append(ENGAGEMENT, "engagement_note", {"note": "a chain to read"})
    out = tmp_path / "exports" / "log.csv"
    cases = [
        (["--format", "csv"], "--format csv writes a file, so it needs --out FILE"),
        (["--format", "csv", "--json", "--out", str(out)], "--json prints the entries; it is not taken with --format csv"),
        (["--out", str(out)], "--out names the file --format csv writes; the text listing prints to the terminal"),
        (["--format", "text", "--out", str(out)], "--out names the file --format csv writes; the text listing prints to the terminal"),
        (["--at", "0"], "--at pins the file --format csv writes; the text listing reads the whole chain"),
    ]
    before = audit.read_text(ENGAGEMENT)
    for more, why in cases:
        capsys.readouterr()
        assert cli.main(["audit", "attempts", ENGAGEMENT, *more]) == 2, more
        assert capsys.readouterr().err == f"refuse: {why}\n", more
        assert not out.exists()
    assert audit.read_text(ENGAGEMENT) == before


@needs_opa
def test_the_text_and_json_output_of_audit_attempts_are_unchanged(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    done, refused = calls()
    capsys.readouterr()
    assert cli.main(["audit", "attempts", ENGAGEMENT]) == 0
    text = capsys.readouterr().out
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--format", "text"]) == 0
    assert capsys.readouterr().out == text
    reasons = "".join(f"      - {reason}\n" for reason in refused["data"]["reasons"])
    assert text == (f"{done['seq']:>4}  {done['time']}  done     scout/nmap juice-shop.lab.test  run r1  off-plan\n"
                    f"{refused['seq']:>4}  {refused['time']}  refused  [{failure.of(refused['data'])}] scout/nmap keycloak.lab.test  run r1  off-plan\n"
                    + reasons)
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--json"]) == 0
    assert capsys.readouterr().out == json.dumps([done, refused], indent=2, sort_keys=True) + "\n"


@needs_opa
def test_at_pins_the_log_to_an_older_head_and_a_head_not_in_the_chain_is_refused(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    code, captured, first = export(tmp_path, capsys, name="a.csv")
    assert code == 0 and f"at audit chain entry {at} " in captured.out
    committed(verified, NAABU)
    (one, _) = joust.steps(audit.entries(ENGAGEMENT))[0]
    joust.write(ENGAGEMENT, [judged(one, "Warning")], a_pull())
    code, captured, pinned = export(tmp_path, capsys, "--at", str(at), name="b.csv")
    assert code == 0, captured.err
    # The older head gives the older bytes: one row, and no verdict, since the verdict came later.
    assert pinned.read_bytes() == first.read_bytes()
    assert [row[11] for row in table(pinned)[1]] == [""]
    current = export(tmp_path, capsys, name="c.csv")[2]
    assert [row[11] for row in table(current)[1]] == ["alerted", ""]
    assert export(tmp_path, capsys, name="d.csv")[2].read_bytes() == current.read_bytes()
    beyond = audit.entries(ENGAGEMENT)[-1]["seq"] + 1
    for bad in (str(beyond), "-1"):
        code, captured, out = export(tmp_path, capsys, "--at", bad, name="e.csv")
        assert code == 2 and "the audit chain has no entry at the --at given" in captured.err
        assert not out.exists()


@needs_opa
def test_the_log_appends_nothing_to_the_chain_and_is_owner_only_outside_the_home(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    before = audit.read_text(ENGAGEMENT)
    code, captured, out = export(tmp_path, capsys)
    assert code == 0, captured.err
    export(tmp_path, capsys, "--at", "0", name="older.csv")
    assert audit.read_text(ENGAGEMENT) == before
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600 and stat.S_IMODE(os.stat(out.parent).st_mode) == 0o700
    inside_home = home / "log.csv"
    capsys.readouterr()
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(inside_home)]) == 2
    err = capsys.readouterr().err
    assert f"the activity log file {inside_home} is inside the Knight home" in err
    assert "the activity log file leaves the home for a defender, so write it to a folder outside the home" in err
    assert not inside_home.exists()
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(shared / "log.csv")]) == 2
    assert f"the activity log file's folder {shared} is one other users can write (mode 777)" in capsys.readouterr().err
    assert not (shared / "log.csv").exists()
    assert audit.read_text(ENGAGEMENT) == before
