"""knight data status, the counter (data map, DM2): per engagement and per data class, how much Knight keeps on this
machine and where, read by stat alone.

Each test builds its files in the test's own Knight home (tests/conftest.py `_private_knight_home`): plain bytes at the
places the data map names, an audit chain written through audit.append, and a queue written through the queue's own
writer. Nothing here reaches Docker, a network or a key.
"""
from __future__ import annotations

import builtins
import errno
import io
import json
import os
import shutil
import sqlite3
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from knight import approval, audit, close, datamap, datastatus, keystore, queuestore, records, schedjournal
from knight.output import terminal as t

ENG = "dm-acme"
REPORT = "at3-full-0123456789ab.md"
DUE = "not set: no retention period (DM3)"
# Names with control characters and escape sequences, as a folder or a link on the disk may carry them.
EVIL_FOLDER = "evil\x1b]0;owned\x07.noindex"
EVIL_LINK = "red\x1b[31mtext\x9b2J‮"


def put(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def build(name: str = ENG) -> dict[str, Path]:
    """One engagement's files at the places the data map names, each with a size of its own."""
    store = records.engagement_dir(name)
    put(store / "evidence" / "0f" / "sealed-a", 100)
    put(store / "runs" / "r1" / "20261116-nmap-ok.json", 50)
    put(records.keys_dir(name) / "root.wrapped", 30)
    put(records.keys_dir(name) / "writer.json", 20)
    put(store / "toolkeys" / "registry.key", 10)
    audit.append(name, "note", {"n": 1})
    audit.append(name, "note", {"n": 2})
    report = put(records.report_dir(name) / REPORT, 40)
    put(records.report_dir(name) / (REPORT + ".sig.json"), 15)
    put(records.home() / "events" / "engagements" / name / "events.jsonl", 25)
    return {"store": store, "chain": audit.chain_path(name), "report": report}


def counted(view: dict, name: str = ENG) -> dict:
    [found] = [e for e in view["engagements"] if e["engagement"] == name]
    return found


def numbers(cls: dict) -> tuple[int, int]:
    return cls["files"], cls["bytes"]


def test_each_class_is_counted_exactly_from_the_places_the_data_map_names():
    """Failed before its change: there was no counter. Each file lands in the class of the data map row whose place
    matches it: the sealed store in A, the keys folder and the tool keys in E, the chain and the report signatures in
    B, the report in C and the event log in D. The chain's bytes are the chain file's size."""
    made = build()
    found = counted(datastatus.view())
    chain = os.lstat(made["chain"]).st_size
    classes = found["classes"]
    assert numbers(classes["A"]) == (2, 150)
    assert numbers(classes["B"]) == (2, chain + 15)
    assert numbers(classes["C"]) == (1, 40)
    assert numbers(classes["D"]) == (1, 25)
    assert numbers(classes["E"]) == (3, 60)
    assert classes["A"]["queue_rows"] is None
    assert found["places"]["store"] == {"files": 5, "bytes": 210}
    assert found["places"]["chain"] == {"files": 1, "bytes": chain}
    assert found["places"]["reports"] == {"files": 2, "bytes": 55}
    assert found["places"]["event_log"] == {"files": 1, "bytes": 25}
    assert found["state"] == "open" and found["close_due"] == DUE and found["after_close"] is None
    assert found["unclassed"] == [] and found["links"] == []
    stamp = datetime.fromtimestamp(os.lstat(made["report"]).st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert classes["C"]["oldest"] == classes["C"]["newest"] == stamp
    assert classes["A"]["oldest"] <= classes["A"]["newest"]


def test_an_empty_class_has_no_times():
    found = counted(datastatus.view(ENG))
    assert all(numbers(found["classes"][c]) == (0, 0) for c in "ABCDE")
    assert found["classes"]["C"]["oldest"] is None and found["classes"]["C"]["newest"] is None


def test_a_link_is_flagged_and_never_followed(tmp_path):
    """A link in the report folder to a large file elsewhere, and a link in the sealed store to a folder of files: each
    is listed as a link, neither target is counted, and the folder behind the second is never walked."""
    build()
    outside = put(tmp_path / "outside" / "big.bin", 5000)
    put(tmp_path / "outside" / "more" / "a", 7)
    os.symlink(outside, records.report_dir(ENG) / "big.bin")
    os.symlink(tmp_path / "outside" / "more", records.engagement_dir(ENG) / "evidence" / "more")
    found = counted(datastatus.view())
    assert numbers(found["classes"]["C"]) == (1, 40)
    assert numbers(found["classes"]["A"]) == (2, 150)
    assert found["links"] == [f"H/engagements/{ENG}.noindex/evidence/more", f"H/reports/{ENG}/big.bin"]


def test_a_closed_engagement_shows_no_client_content_and_what_close_left():
    made = build()
    shutil.rmtree(made["store"])
    put(audit.closed_path(ENG), 30)
    audit.append(ENG, audit.CLOSED, {"engagement": ENG})
    found = counted(datastatus.view())
    chain = os.lstat(made["chain"]).st_size
    assert found["state"] == "closed"
    assert numbers(found["classes"]["A"]) == (0, 0) and numbers(found["classes"]["E"]) == (0, 0)
    assert found["after_close"] == {"reports": 55, "chain": chain, "event_log": 25}
    text = datastatus.text(datastatus.view())
    assert f"after close: reports 55 bytes, chain {chain} bytes, event log 25 bytes" in text


def test_a_file_under_no_row_is_unclassed_and_never_dropped():
    build()
    put(records.report_dir(ENG) / "notes.txt", 9)
    found = counted(datastatus.view())
    assert found["unclassed"] == [{"path": f"H/reports/{ENG}/notes.txt", "bytes": 9}]
    assert numbers(found["classes"]["C"]) == (1, 40)
    assert f"unclassed: H/reports/{ENG}/notes.txt, 9 bytes" in datastatus.text(datastatus.view())


def test_a_name_that_can_be_no_engagement_is_unclassed():
    put(records.engagements_dir() / "stray.txt", 4)
    put(records.home() / "audit" / "Bad Name.jsonl", 6)
    view = datastatus.view()
    assert view["engagements"] == []
    assert view["unclassed"] == [{"path": "H/audit/Bad Name.jsonl", "bytes": 6},
                                 {"path": "H/engagements/stray.txt", "bytes": 4}]


def test_state_halted_on_hold_and_age():
    build()
    first = datetime.strptime(audit.entries(ENG)[0]["time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    found = counted(datastatus.view(now=first + timedelta(days=12, hours=3)))
    assert found["state"] == "open" and found["age_days"] == 12
    audit.append(ENG, "injection_suspected", {"run_id": "r1"})
    found = counted(datastatus.view())
    assert found["state"] == "on hold" and "entry 2" in found["state_note"]
    put(audit.halt_path(ENG), 5)
    assert counted(datastatus.view())["state"] == "halted"


# --- A5, reads 16 and 17: the closed marker and the halt file by audit.marker_look and audit.halt_look --------------
# Ruled (A) by the dispatcher on 2026-11-16: the page reads both by lstat alone through the audit helpers, so a file it
# may not look at reads as there, as it does for every other reader, and the page says the state came from an error
# and not from a file seen. Before, os.path.lexists read such a file as absent and the page said "open".


def may_not_look(monkeypatch, path: Path) -> None:
    """A stand-in os.lstat that may not look at `path` and answers for every other name."""
    real = os.lstat

    def lstat(name, *args, **kwargs):
        if os.fspath(name) == os.fspath(path):
            raise PermissionError(errno.EACCES, "stand-in: may not look", os.fspath(name))
        return real(name, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)


def test_a_closed_marker_that_cannot_be_looked_at_reads_closed_and_the_page_says_why(monkeypatch):
    build()
    assert not os.path.lexists(audit.closed_path(ENG))
    may_not_look(monkeypatch, audit.closed_path(ENG))
    found = counted(datastatus.view())
    why = "the closed marker could not be looked at: stand-in: may not look"
    assert (found["state"], found["state_note"]) == ("closed", why)
    assert f"engagement {ENG}: closed ({why})" in datastatus.text(datastatus.view())


def test_a_halt_file_that_cannot_be_looked_at_reads_halted_and_the_page_says_why(monkeypatch):
    build()
    assert not os.path.lexists(audit.halt_path(ENG))
    may_not_look(monkeypatch, audit.halt_path(ENG))
    found = counted(datastatus.view())
    why = "the halt file could not be looked at: stand-in: may not look"
    assert (found["state"], found["state_note"]) == ("halted", why)
    assert f"engagement {ENG}: halted ({why})" in datastatus.text(datastatus.view())


def test_a_closed_marker_or_a_halt_file_that_is_seen_gets_no_reason():
    # The reason is for a state that comes from an error. A file seen, a link to nowhere included, is the plain state.
    build()
    put(audit.halt_path(ENG), 5)
    found = counted(datastatus.view())
    assert (found["state"], found["state_note"]) == ("halted", None)
    audit.closed_path(ENG).parent.mkdir(parents=True, exist_ok=True)
    os.symlink(audit.closed_path(ENG).parent / "nowhere", audit.closed_path(ENG))
    found = counted(datastatus.view())
    assert (found["state"], found["state_note"]) == ("closed", None)


def test_the_reason_joins_the_note_of_an_engagement_with_no_audit_chain(monkeypatch):
    put(records.engagement_dir(ENG) / "evidence" / "0f" / "sealed-a", 100)
    may_not_look(monkeypatch, audit.halt_path(ENG))
    found = counted(datastatus.view())
    assert (found["state"], found["state_note"]) == (
        "halted", "no audit chain; the halt file could not be looked at: stand-in: may not look")


@pytest.mark.parametrize("error", [OSError(errno.EACCES, "stand-in: the halt folder cannot be listed"),
                                   audit.AuditError("stand-in: the id differs only by case")])
@pytest.mark.parametrize("look", ["marker_look", "halt_look"])
def test_a_marker_or_halt_file_that_cannot_be_looked_up_is_unknown_and_named_as_the_cause(monkeypatch, look, error):
    # An error from building either path is not the chain's: the chain was read, so the page names the true cause.
    build()

    def raises(engagement):
        raise error

    monkeypatch.setattr(audit, look, raises)
    found = counted(datastatus.view())
    assert found["state"] == "unknown"
    assert found["state_note"] == f"the closed marker or the halt file cannot be looked up: {error}"


def test_a_chain_that_does_not_verify_leaves_the_state_unknown_and_the_counts_whole():
    made = build()
    with made["chain"].open("ab") as fh:
        fh.write(b"not json\n")
    found = counted(datastatus.view())
    assert found["state"] == "unknown" and "line 3" in found["state_note"]
    assert numbers(found["classes"]["E"]) == (3, 60)


def test_queue_rows_are_counted_from_a_read_only_open(monkeypatch):
    from queue_contract import rows, submission

    monkeypatch.setattr(queuestore, "TMUTIL", None)
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    sub = submission(ENG)
    store.enqueue(sub, rows(sub, 3), cap=10)
    store.close()
    opened: list[bool] = []
    real = queuestore.SqliteQueue.__init__

    def init(self, path, writer=False):
        opened.append(writer)
        real(self, path, writer)

    monkeypatch.setattr(queuestore.SqliteQueue, "__init__", init)
    found = counted(datastatus.view())
    assert found["classes"]["A"]["queue_rows"] == 3 and opened == [False]
    assert datastatus.view()["machine"]["queue"] == {"present": True, "error": None}


def test_a_queue_that_cannot_be_read_is_said_and_counts_nothing():
    build()
    put(queuestore.queue_path(), 12)
    view = datastatus.view()
    assert counted(view)["classes"]["A"]["queue_rows"] is None
    assert view["machine"]["queue"]["present"] is True and "queue" in view["machine"]["queue"]["error"]


def test_machine_wide_lines():
    build()
    home = records.home()
    put(home / "run" / "knightd.log", 70)
    put(home / "events" / "knightd.jsonl", 11)
    put(schedjournal.folder() / "ab.block", 8)
    put(approval.default_ledger(), 33)
    machine = datastatus.view()["machine"]
    assert machine["knightd_log"]["bytes"] == 70
    assert numbers(machine["event_logs"]) == (2, 36)
    assert numbers(machine["sched_journal"]) == (1, 8)
    assert numbers(machine["approvals_db"]) == (1, 33)
    assert machine["kek_file"] is False
    put(keystore.FileCustody.path(), 32)
    assert datastatus.view()["machine"]["kek_file"] is True


def test_every_machine_wide_place_is_a_place_the_data_map_names():
    """The counter's own places come from the code's path getters; each is a place a data map row names, or a folder
    the places of a row lie in, so the two agree."""
    home = records.home()
    for path in datastatus.machine_places().values():
        rel = Path(path).relative_to(home).parts
        inside = any(len(p.parts) > len(rel) and all(m.fullmatch(s) for m, s in zip(p.parts, rel, strict=False))
                     for p in datastatus.PLACES)
        assert datastatus.classify(rel) is not None or inside, path


def test_each_place_comes_from_a_data_map_row():
    ids = {row.id for row in datamap.ROWS}
    assert datastatus.PLACES and {place.row for place in datastatus.PLACES} <= ids
    assert datastatus.classify(("engagements", "x.noindex", "keys", "writer.json")).cls == "E"
    assert datastatus.classify(("engagements", "x.noindex", "toolkeys", "s.key")).cls == "E"
    assert datastatus.classify(("engagements", "x.noindex", "anything")).cls == "A"
    assert datastatus.classify(("reports", "x", "notes.txt")) is None


def test_not_counted_is_what_close_cannot_reach_and_every_operator_path():
    view = datastatus.view()
    operator = [f"{row.id}: {row.where}" for row in datamap.ROWS if row.where.startswith("operator path")]
    assert view["not_counted"] == [*close.UNREACHED, *operator]
    assert len(operator) >= 5
    text = datastatus.text(view)
    assert all(t(line) in text for line in view["not_counted"])


def test_a_bad_engagement_name_is_refused():
    with pytest.raises(records.RecordError):
        datastatus.view("../x")


def test_a_name_with_no_files_counts_zero():
    found = counted(datastatus.view("dm-none"), "dm-none")
    assert found["state"] == "open" and found["state_note"] == "no audit chain" and found["age_days"] is None


# --- nothing under the sealed store or the keys folder is opened ---------------------------------


def guard(monkeypatch, places: list[Path]) -> None:
    # Each place and each target is read through its links, so a link that leads into a place counts as that
    # place.
    roots = [os.path.realpath(p) for p in places]

    def under(target: object) -> bool:
        if not isinstance(target, (str, bytes, os.PathLike)):
            return False
        name = os.fsdecode(target)
        if name.startswith("file:"):
            # SQLite's URI form, file:<path>?<options>, as the read only queue open passes it.
            name = urllib.parse.unquote(name.removeprefix("file:").split("?", 1)[0])
        path = os.path.realpath(name)
        return any(path == root or path.startswith(root + os.sep) for root in roots)

    def wrap(real):
        def call(target, *args, **kwargs):
            if under(target):
                raise AssertionError(f"opened {target!r}")
            return real(target, *args, **kwargs)
        return call

    monkeypatch.setattr(builtins, "open", wrap(builtins.open))
    monkeypatch.setattr(io, "open", wrap(io.open))
    monkeypatch.setattr(os, "open", wrap(os.open))
    for name in ("open", "read_bytes", "read_text"):
        monkeypatch.setattr(Path, name, wrap(getattr(Path, name)))
    monkeypatch.setattr(io, "FileIO", wrap(io.FileIO))
    monkeypatch.setattr(sqlite3, "connect", wrap(sqlite3.connect))


def test_nothing_under_the_sealed_store_or_the_keys_folder_is_opened(monkeypatch, tmp_path):
    """Every way a file is opened raises for a path under records.engagement_dir or
    records.keys_dir, and the counter still prints the same numbers."""
    build()
    put(records.report_dir(ENG) / "notes.txt", 9)
    os.symlink(tmp_path, records.engagement_dir(ENG) / "outside")
    first = datastatus.view(now=datetime(2026, 11, 16, tzinfo=UTC))
    before = datastatus.text(first)
    guard(monkeypatch, [records.engagement_dir(ENG), records.keys_dir(ENG)])
    with pytest.raises(AssertionError):
        (records.keys_dir(ENG) / "writer.json").read_bytes()
    with pytest.raises(AssertionError):
        os.open(records.engagement_dir(ENG) / "evidence" / "0f" / "sealed-a", os.O_RDONLY)
    again = datastatus.view(now=datetime(2026, 11, 16, tzinfo=UTC))
    assert {**again, "read_at": None} == {**first, "read_at": None}
    assert datastatus.text({**again, "read_at": first["read_at"]}) == before


# --- names from the disk print only in knight.output's cleaned form ------------------------------


def test_names_from_the_disk_print_only_cleaned(tmp_path):
    build()
    put(records.engagements_dir() / EVIL_FOLDER / "evidence" / "a", 3)
    os.symlink(tmp_path, records.report_dir(ENG) / EVIL_LINK)
    put(records.report_dir(ENG) / EVIL_LINK.replace("text", "file"), 2)
    view = datastatus.view()
    text = datastatus.text(view)
    shown = json.dumps(view, ensure_ascii=False)
    for raw in ("\x1b", "\x07", "\x9b", "‮"):
        assert raw not in text and raw not in shown
    assert f"H/engagements/{t(EVIL_FOLDER)}" in text
    assert f"H/reports/{ENG}/{t(EVIL_LINK)}" in text
    assert f"H/reports/{ENG}/{t(EVIL_LINK.replace('text', 'file'))}" in text


# --- a link to the keys folder is never read, and an odd time never stops the count ---


def test_an_audit_chain_that_is_a_link_into_the_keys_folder_is_not_read(monkeypatch):
    build()
    chain = audit.chain_path(ENG)
    chain.unlink()
    chain.symlink_to(records.keys_dir(ENG) / "writer.json")
    guard(monkeypatch, [records.engagement_dir(ENG), records.keys_dir(ENG)])
    found = counted(datastatus.view())
    assert found["state"] == "unknown" and found["state_note"] == "the audit chain is a symbolic link; not read", found
    assert found["age_days"] is None


def test_a_queue_db_that_is_a_link_into_the_keys_folder_is_not_opened(monkeypatch):
    build()
    queue = queuestore.queue_path()
    queue.parent.mkdir(parents=True, exist_ok=True)
    queue.symlink_to(records.keys_dir(ENG) / "root.wrapped")
    guard(monkeypatch, [records.engagement_dir(ENG), records.keys_dir(ENG)])
    view = datastatus.view()
    assert view["machine"]["queue"] == {"present": True, "error": "queue.db is a symbolic link; not read"}, view["machine"]
    assert "no queue.db" not in datastatus.text(view)


@pytest.mark.parametrize("when", [2 ** 40, -(2 ** 40), float("nan"), float("inf")])
def test_a_time_no_calendar_holds_gives_no_stamp_and_never_stops_the_count(when):
    assert datastatus._stamp(when) is None


def test_a_store_whose_name_differs_only_by_case_from_a_chain_is_reported_not_raised():
    """The symbolic link look raised AuditError for such a name, because
    audit.chain_path refuses it, and the whole count stopped. It is reported as unknown now."""
    build()
    # A disk that ignores case, as a Mac's, holds `DM-ACME.noindex` and `dm-acme.noindex` as one folder, so there is no
    # second store to report (the macOS triage of main 04694f2e, row 8).
    if (records.engagements_dir() / "DM-ACME.noindex").exists():
        pytest.skip("this disk ignores case, so `DM-ACME.noindex` is the folder of the engagement dm-acme itself")
    put(records.engagements_dir() / "DM-ACME.noindex" / "evidence" / "a", 3)
    view = datastatus.view()
    assert counted(view, "DM-ACME")["state"] == "unknown"
    assert counted(view)["state"] == "open"
