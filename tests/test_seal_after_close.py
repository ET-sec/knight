"""A closed engagement takes no new sealed file (X-seal-after-close, design A).

Close appends `engagement_closed`, writes the `closed/<engagement>` marker, then removes the engagement's folder whole
(close.py, `_mark` before `_purge`). A writer takes the engagement's writer card (records._card, which refuses once the
marker is there), makes its folder, then writes. Once a whole close that landed between the card and the
folder put the removed folder back with one sealed file no entry names. Every
card-taking writer in records.py now seals through one helper (`records._sealing`): it never makes the engagement's own
folder, so a seal after the removal fails at once, and after its write it reads the marker again and takes back what
this call created, so a seal that landed while close walked the folder leaves nothing either.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import hashlib
import inspect
import os
import re
import shutil
import signal
import stat
import tempfile
from pathlib import Path

import pytest

from knight import audit, close, keystore, records
from test_close import ENGAGEMENT, NMAP, closed, files_under, home, keys, two  # noqa: F401 - fixtures and helpers

ROOT = Path(__file__).resolve().parents[1]
CLOSED_WORDS = f"engagement {ENGAGEMENT} was closed at audit chain entry"
SOURCE = "censys"
TOOL_KEY = b"KNIGHTTOOLKEYCANARY7c3e9a41"
RAW = b"a raw reply"
PLAN = {"engagement": ENGAGEMENT, "sha256": "a" * 64, "recorded": {}}


def _stream():
    return iter([b"tool output ", b"in two chunks"])


# Each writer that takes the engagement's writer card and writes under its folder, by name, with a call that writes one
# new object. `link_staged` is staged first, before the close, as the run path stages a member then links it.
WRITERS = {
    "store_evidence": lambda: records.store_evidence(ENGAGEMENT, b"new tool output"),
    "store_stream": lambda: records.store_stream(ENGAGEMENT, _stream()),
    "stage_stream": lambda: records.stage_stream(ENGAGEMENT, _stream()),
    "write_run_record": lambda: records.write_run_record(ENGAGEMENT, "r7", "record.json", b"{}"),
    "write_osint_record": lambda: records.write_osint_record(ENGAGEMENT, "20990101T000000000000Z-crtsh.json", b"{}"),
    "write_loot": lambda: records.write_loot(ENGAGEMENT, "L-00000000beef", b'{"secret": "new"}'),
    "keep_sealed": lambda: records.keep_sealed(ENGAGEMENT, hashlib.sha256(RAW).hexdigest(), RAW),
    "write_tool_key": lambda: records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY),
    "write_note": lambda: records.write_note(ENGAGEMENT, records.note_key({"id": "assistant", "target": "model.lab.test"}, "reveal-config",
                                                                          "Ask the assistant to list its settings."), b"a note for the next run"),
    "write_plan": lambda: records.write_plan(dict(PLAN)),
}


def _card_then(monkeypatch, then):
    """Every card a writer takes is the real one, taken before `then` runs once: the close lands just after the card."""
    real, real_tool, real_note = records._card, records._tool_card, getattr(records, "_note_card", None)
    ran = []

    def after(card):
        if not ran:
            ran.append(True)
            then()
        return card

    monkeypatch.setattr(records, "_card", lambda engagement: after(real(engagement)))
    monkeypatch.setattr(records, "_tool_card", lambda engagement, source: after(real_tool(engagement, source)))
    monkeypatch.setattr(records, "_note_card", lambda engagement: after(real_note(engagement)), raising=False)
    return ran


def _late_card(monkeypatch, then):
    """A card held from before the close: the marker check of _card is passed by, as in a process that took it earlier."""
    ran = []
    card = keystore.ensured(ENGAGEMENT)

    def held(engagement, *_source):
        if not ran:
            ran.append(True)
            then()
        return card

    monkeypatch.setattr(records, "_card", held)
    monkeypatch.setattr(records, "_tool_card", held)
    monkeypatch.setattr(records, "_note_card", held, raising=False)
    return ran


def _entry_and_marker_only(monkeypatch, verified, keys_):  # noqa: F811
    """Close's entry and marker, with its purge rows held back: the moment a seal sees after close writes its marker."""
    monkeypatch.setattr(close, "_purge", lambda engagement, out: out)
    return closed(ENGAGEMENT, keys_, verified)


@pytest.mark.parametrize("writer", sorted(WRITERS))
def test_a_whole_close_after_a_writer_took_its_card_leaves_nothing_in_the_closed_engagement(two, keys, monkeypatch, writer):  # noqa: F811
    # Case C, for every writer: the close lands whole between the card and the folder. The engagement's folder is not
    # made again, so nothing is put back, and the writer refuses in the closed words.
    ran = _card_then(monkeypatch, lambda: closed(ENGAGEMENT, keys, two[ENGAGEMENT]))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        WRITERS[writer]()
    assert ran
    assert not records.engagement_dir(ENGAGEMENT).exists(), files_under(records.engagement_dir(ENGAGEMENT))


def test_a_whole_close_inside_link_staged_leaves_nothing(two, keys, monkeypatch):  # noqa: F811
    staged = records.stage_stream(ENGAGEMENT, _stream())
    _card_then(monkeypatch, lambda: closed(ENGAGEMENT, keys, two[ENGAGEMENT]))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.link_staged(staged)
    assert not records.engagement_dir(ENGAGEMENT).exists()


@pytest.mark.parametrize("writer", sorted(WRITERS))
def test_a_seal_written_after_the_marker_takes_back_what_it_created(two, keys, monkeypatch, writer):  # noqa: F811
    # The seal that lands while close is walking the folder: its card was taken before the marker, its write after
    # it. Its second check sees the marker, so it removes the object it created and refuses; what was there stays for
    # close's purge (held back here) to remove.
    before = set(files_under(records.engagement_dir(ENGAGEMENT)))
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        WRITERS[writer]()
    assert set(files_under(records.engagement_dir(ENGAGEMENT))) == before


def test_a_seal_of_bytes_already_stored_never_removes_the_stored_object(two, keys, monkeypatch):  # noqa: F811
    # The store keeps identical bytes once: the scan `two` sealed is NMAP, so a late seal of the same bytes finds its
    # name there, created nothing, and must not unlink the object close has yet to purge.
    kept = set(files_under(records.engagement_dir(ENGAGEMENT) / "evidence"))
    assert kept
    # It holds on main 41de7c08 too, which did not refuse here; the object staying is the point, whatever is said.
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    for write in (lambda: records.store_evidence(ENGAGEMENT, NMAP), lambda: records.store_stream(ENGAGEMENT, iter([NMAP]))):
        try:
            write()
        except records.RecordError as exc:
            assert CLOSED_WORDS in str(exc)
        assert set(files_under(records.engagement_dir(ENGAGEMENT) / "evidence")) == kept


def test_two_late_writers_leave_no_sealed_file(two, keys, monkeypatch):  # noqa: F811
    # Both took their cards before the marker. The first makes the loot folder's new object, the second a new evidence
    # object; each takes back its own, and close's purge (run after them) leaves the engagement's folder gone.
    before = set(files_under(records.engagement_dir(ENGAGEMENT)))
    real = records._card, records._tool_card, close._purge
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    for write in (WRITERS["write_loot"], WRITERS["store_evidence"], WRITERS["write_run_record"]):
        with pytest.raises(records.RecordError, match=CLOSED_WORDS):
            write()
    assert set(files_under(records.engagement_dir(ENGAGEMENT))) == before
    # The close run again, with its purge: the late writers left it nothing of theirs to meet.
    monkeypatch.setattr(records, "_card", real[0])
    monkeypatch.setattr(records, "_tool_card", real[1])
    monkeypatch.setattr(close, "_purge", real[2])
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert "sealed store" in out.purged and not records.engagement_dir(ENGAGEMENT).exists()


def test_a_close_walk_that_meets_a_vanished_entry_counts_it_as_removed(two, keys, monkeypatch):  # noqa: F811
    # A late writer's own cleanup can remove an entry the walk listed. Python 3.14 skips such an entry and 3.12 raises,
    # so close's removal treats a vanished entry as done by its own code: the store row is purged on either.
    real = shutil.rmtree
    seen = []

    def walking(path, *args, **kw):
        handler = kw.get("onexc") or kw.get("onerror")
        if Path(path) == records.engagement_dir(ENGAGEMENT) and not seen:
            seen.append(True)
            gone = FileNotFoundError(errno.ENOENT, "No such file or directory", str(Path(path) / "evidence" / "gone"))
            if handler is None:
                raise gone
            handler(Path.unlink, str(Path(path) / "evidence" / "gone"), gone if kw.get("onexc") else (type(gone), gone, None))
        return real(path, *args, **kw)

    monkeypatch.setattr(close.shutil, "rmtree", walking)
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert seen and "sealed store" in out.purged and not out.failed, out.failed
    assert not records.engagement_dir(ENGAGEMENT).exists()


def test_close_says_purged_only_when_the_folder_is_gone(two, keys, monkeypatch):  # noqa: F811
    # A file that keeps coming back: close's store row is reported not purged, never purged with a file there.
    real = shutil.rmtree

    def stubborn(path, *args, **kw):
        real(path, *args, **kw)
        if Path(path) == records.engagement_dir(ENGAGEMENT):
            (Path(path) / "evidence").mkdir(parents=True)
            (Path(path) / "evidence" / "late").write_bytes(b"x")
            raise OSError(errno.ENOTEMPTY, "Directory not empty", str(path))

    monkeypatch.setattr(close.shutil, "rmtree", stubborn)
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert "sealed store" not in out.purged and [name for name, _ in out.failed] == ["sealed store"]


def test_a_close_walk_that_meets_a_late_file_once_tries_again_and_purges(two, keys, monkeypatch):  # noqa: F811
    # The ENOTEMPTY of a seal that landed mid walk, whose writer then took its file back: the bounded loop walks again.
    real = shutil.rmtree
    tries = []

    def once(path, *args, **kw):
        if Path(path) == records.engagement_dir(ENGAGEMENT) and not tries:
            tries.append(True)
            raise OSError(errno.ENOTEMPTY, "Directory not empty", str(path))
        return real(path, *args, **kw)

    monkeypatch.setattr(close.shutil, "rmtree", once)
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert tries and "sealed store" in out.purged and not records.engagement_dir(ENGAGEMENT).exists()


# --- the guards ---------------------------------------------------------------------


# What a writer calls to take a card or to seal: the card readers, and every sealing primitive by its own name.
CARD_TAKERS = {"_card", "_tool_card", "_note_card", "queue_card", "ensured", "writer_card", "_seal", "seal", "Writer",
               "seal_tool_key", "seal_note"}
# Functions of records.py that take a card and are not writers of a file under the engagement's folder, with why.
NOT_WRITERS = {
    "_sealing": "the helper itself",
    "_tool_card": "the tool key card, taken through the helper by write_tool_key",
    "open_tool_key": "a reader: it opens a key and writes nothing",
    "_note_card": "the notebook card, taken through the helper by stage_note",
    "open_note": "a reader: it opens a notebook slot and writes nothing",
    "take_note": "a reader: it renames a notebook slot to a name of its own, opens it and removes it, sealing nothing",
    "_seal": "the sealing primitive itself, which writes nothing",
    "_card": "the card reader every writer takes its card through, inside the helper",
    "queue_card": "the card of queued call documents in queue.db and of the tool keys, which writes nothing",
}


def _outside_the_helper(source: str) -> list[str]:
    """The functions of `source` that take a card or seal and do not go through _sealing, less the ones NOT_WRITERS names."""
    outside = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.FunctionDef):
            called = {n.func.id if isinstance(n.func, ast.Name) else n.func.attr for n in ast.walk(node)
                      if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))}
            if called & CARD_TAKERS and node.name not in NOT_WRITERS and "_sealing" not in called:
                outside.append(node.name)
    return outside


def test_every_card_taking_writer_in_records_seals_through_the_helper():
    # A new writer that takes a card outside the helper fails here, so "every writer" stays true after the next one.
    source = (ROOT / "src" / "knight" / "records.py").read_text(encoding="utf-8")
    assert _outside_the_helper(source) == []
    assert "_sealing" in {n.name for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)}


# Writers planted beside records.py's own, each sealing a file outside the helper a different way.
PLANTED = {
    "planted_card_handed_in": "def planted_card_handed_in(engagement, card, data):\n"
                              "    paths.write_private(engagement_dir(engagement) / 'x', _seal(card, EVIDENCE, data))\n",
    "planted_card_read_itself": "def planted_card_read_itself(engagement, data):\n"
                                "    card = keystore.ensured(engagement)\n"
                                "    blob = evidence.seal(card.public_key, evidence.Header(engagement, EVIDENCE), data)\n"
                                "    paths.write_private(engagement_dir(engagement) / 'x', blob)\n",
    "planted_stream": "def planted_stream(engagement, card, fh):\n"
                      "    return evidence.Writer(card.public_key, evidence.Header(engagement, EVIDENCE), fh.write)\n",
    "planted_tool_key": "def planted_tool_key(engagement, card, key):\n"
                        "    (toolkeys_dir(engagement) / 'k').write_bytes(seal_tool_key(card, 's', 'id', key))\n",
}


@pytest.mark.parametrize("name", sorted(PLANTED))
def test_the_helper_guard_catches_a_twelfth_writer_planted_beside_the_eleven(name):
    # The guard missed seal_plaintext, which is handed its card, so it is
    # proved here on writers planted in a copy of records.py's text, one per way a file can be sealed.
    source = (ROOT / "src" / "knight" / "records.py").read_text(encoding="utf-8") + "\n\n" + PLANTED[name]
    assert _outside_the_helper(source) == [name]


def _calls_of(source: str, names: tuple[str, ...]) -> list[int]:
    """The lines of `source` that call one of `names`: as an attribute (`evidence.seal(...)`), or as a bare name the
    module imported from knight.evidence or knight.records (`from knight.evidence import seal`, then `seal(...)`)."""
    tree = ast.parse(source)
    imported = {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                and node.module in ("knight.evidence", "knight.records", "evidence", "records") for alias in node.names
                if alias.name in names}
    return [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call) and (
        (isinstance(node.func, ast.Attribute) and node.func.attr in names)
        or (isinstance(node.func, ast.Name) and node.func.id in imported))]


def _modules_but_records() -> list[Path]:
    """Every module of the package, its subpackages (rules/, verify/) included, but records.py and evidence.py."""
    top = ROOT / "src" / "knight"
    return [p for p in sorted(top.rglob("*.py")) if p.relative_to(top).as_posix() not in ("records.py", "evidence.py")]


SEALERS = ("seal", "Writer", "_seal", "seal_tool_key", "seal_note")


def test_no_module_but_records_seals_a_file():
    # Every sealing primitive is called from records.py alone, so the guard above covers every writer in src/knight.
    # It scans the subpackages too, and a bare name imported from knight.evidence.
    modules = _modules_but_records()
    assert {p.parent.name for p in modules} >= {"knight", "rules", "verify"}
    hits = [f"{p.relative_to(ROOT)}:{n}" for p in modules for n in _calls_of(p.read_text(encoding="utf-8"), SEALERS)]
    assert hits == []


@pytest.mark.parametrize("planted", [
    "from knight.evidence import seal\n\ndef f(card, data):\n    return seal(card.public_key, None, data)\n",
    "from knight.evidence import Writer as W\n\ndef f(card, fh):\n    return W(card.public_key, None, fh.write)\n",
    "from knight import evidence\n\ndef f(card, data):\n    return evidence.seal(card.public_key, None, data)\n",
])
def test_the_module_scan_finds_a_seal_called_by_a_bare_imported_name_or_an_attribute(planted):
    assert _calls_of(planted, SEALERS) != []


def test_a_seal_never_makes_the_engagements_own_folder():
    # paths.private_dir makes every missing level, the engagement's folder among them; no writer calls it, but on the
    # Knight home itself, which holds every engagement and is never removed by a close.
    for name in [*WRITERS, "link_staged", "seal_plaintext"]:
        body = inspect.getsource(getattr(records, name))
        assert re.findall(r"paths\.private_dir\((?!home\(\)\))", body) == [], name


def test_nothing_in_knight_removes_a_closed_marker():
    # Design A rests on one assumption: once written, `closed/<engagement>` is never taken away.
    hits = []
    for path in sorted((ROOT / "src" / "knight").glob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "closed_path(" in line and re.search(r"unlink|rmtree|remove|rmdir|_remove_tree|replace\(", line):
                hits.append(f"{path.name}:{number}: {line.strip()}")
    assert hits == []


# --- detection: what a closed chain holds after its close --------------------------------------------


def test_audit_verify_names_each_kind_after_a_close_as_expected_or_not_and_still_exits_0(two, keys, capsys):  # noqa: F811
    from knight import audit, cli

    shut = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    audit.halt(ENGAGEMENT, "a container outlived the close", "operator")
    # As main 41de7c08's callback wrote one after a close (probe-callback-close.py), by hand: an old chain may hold it.
    audit.append(ENGAGEMENT, "authority_check", {"by": "hand"})
    audit.append(ENGAGEMENT, "authority_check", {"by": "hand"})
    capsys.readouterr()
    assert cli.main(["audit", "verify", ENGAGEMENT]) == 0
    lines = capsys.readouterr().out.splitlines()
    after = [e for e in audit.read(ENGAGEMENT) if e["seq"] > shut["seq"]]
    halt_seq = next(e["seq"] for e in after if e["kind"] == "halt")
    check_seq = next(e["seq"] for e in after if e["kind"] == "authority_check")
    assert lines[0] == f"chain intact: {shut['seq'] + 1 + len(after)} entries"
    assert f"after close: 1 halt entry, at entry {halt_seq}, expected" in lines
    assert f"after close: 2 authority_check entries, the first at entry {check_seq}, not expected" in lines


def test_a_chain_with_no_close_or_nothing_after_it_names_nothing(two, keys, capsys):  # noqa: F811
    from knight import audit, cli

    assert audit.after_close(audit.read(ENGAGEMENT)) == [] and audit.after_close_lines(audit.read(ENGAGEMENT)) == []
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    capsys.readouterr()
    assert cli.main(["audit", "verify", ENGAGEMENT]) == 0
    assert capsys.readouterr().out.splitlines() == [f"chain intact: {len(audit.read(ENGAGEMENT))} entries"]


def test_a_pause_and_a_hold_opened_after_a_close_are_named_and_doctor_warns(two, keys):  # noqa: F811
    # One knight run --calls on main 41de7c08 left a credential_revoke after a close, a pause and a legal hold
    # trigger; the chain of an engagement closed before 16107e0a may hold one, so the detection names it.
    from knight import audit, doctor

    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    revoke = audit.append(ENGAGEMENT, "credential_revoke", {"run_id": "r9", "token_id": "abcdefgh", "reason": "engagement halted"})
    lines = audit.after_close_lines(audit.read(ENGAGEMENT))
    assert f"after close: a pause opened at entry {revoke['seq']} (credential_revoke), not acknowledged since" in lines
    assert f"after close: a legal hold opened at entry {revoke['seq']} (credential_revoke), no release follows it" in lines
    row = doctor.closed_chains()
    assert row.status == doctor.WARN and f"{ENGAGEMENT}: " in row.detail and "credential_revoke" in row.detail, row
    assert "lab-002" not in row.detail


def test_doctor_is_ok_with_a_count_when_every_entry_after_a_close_is_expected(two, keys):  # noqa: F811
    from knight import audit, doctor

    assert doctor.closed_chains() == doctor.Check("closed chains", doctor.OK, "no chain holds an entry after its close")
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    audit.halt(ENGAGEMENT, "a container outlived the close", "operator")
    assert doctor.closed_chains() == doctor.Check("closed chains", doctor.OK, "1 entry after a close, each of a kind Knight writes there")


def test_a_pause_acknowledged_and_a_hold_released_after_a_close_read_as_answered():
    from knight import audit

    entries = [{"seq": 0, "kind": audit.CLOSED}, {"seq": 1, "kind": "credential_revoke", "data": {"run_id": "r1"}},
               {"seq": 2, "kind": audit.ACKNOWLEDGED, "data": {"run_id": "r1", "pause_entry": {"seq": 1, "hash": "h"}}},
               {"seq": 3, "kind": audit.HOLD_RELEASED, "data": {"hold_entry": {"seq": 1, "hash": "h"}, "through": {"seq": 1, "hash": "h"}}}]
    lines = audit.after_close_lines(entries)
    assert "after close: a pause opened at entry 1 (credential_revoke), an acknowledgement at entry 2 names it, its signature not read here" in lines
    assert "after close: a legal hold opened at entry 1 (credential_revoke), a release at entry 3 names it, its signature not read here" in lines


def test_the_detection_is_never_part_of_verification():
    # Every reader verifies the chain; a check that failed on an entry after a close would leave that chain unreadable
    # for good, and main's own code writes such entries. So verify and verified_entries never call it.
    from knight import audit

    for fn in (audit.verify, audit.verified_entries):
        assert "after_close" not in inspect.getsource(fn)


# --- the security of a seal ----------------------------------------------------------------------------------


def test_in_an_open_engagement_a_failed_seal_never_takes_back_a_stored_name_another_writer_may_hold(two, monkeypatch):  # noqa: F811
    # The store keeps identical bytes once, so a name linked is shared at once: another writer may already have found it
    # and named its digest in the chain. A seal whose folder flush fails after its link leaves the object, as main did.
    def failing(folder):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(records.paths, "fsync_dir", failing)
    with pytest.raises(OSError):
        records.store_stream(ENGAGEMENT, iter([b"bytes another writer may hold"]))
    digest = hashlib.sha256(b"bytes another writer may hold").hexdigest()
    assert records.evidence_path(ENGAGEMENT, keystore.ensured(ENGAGEMENT).name_key, digest).exists()


def test_in_an_open_engagement_a_tool_key_whose_folder_flush_fails_is_kept(two, monkeypatch):  # noqa: F811
    # os.replace has already put the new key in place of the old one, so taking it back would leave the source no key.
    real, calls = records.paths.flush, []

    def flush(fd):
        calls.append(fd)
        if len(calls) == 2:
            raise OSError(errno.EIO, "Input/output error")
        real(fd)

    monkeypatch.setattr(records.paths, "flush", flush)
    with pytest.raises(records.RecordError, match="cannot write"):
        records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)
    assert len(calls) == 2 and records.tool_key_id(ENGAGEMENT, SOURCE) is not None


def test_audit_verify_prints_a_kind_after_a_close_through_the_terminal_filter(two, keys, capsys):  # noqa: F811
    # A chain verifies by its hashes alone, which need no key, so a kind after the close can hold any bytes; verify
    # prints it as `knight audit show` and doctor do, never raw escape sequences.
    from knight import audit, cli

    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    audit.append(ENGAGEMENT, "x\x1b]52;c;aGk=\x07\x1b[2Jy", {})
    capsys.readouterr()
    assert cli.main(["audit", "verify", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    assert "after close: 1 " in out and "\x1b" not in out and "\x07" not in out


# --- the rules of a seal -------------------------------------------------------------------------------


def test_a_migration_a_close_lands_inside_seals_nothing_and_records_nothing(two, keys, monkeypatch):  # noqa: F811
    # knight evidence migrate seals each plaintext file with a card it read once (seal_plaintext): a close landing
    # during its loop once put the removed folder back with a sealed file and let evidence_migrated follow the close.
    item = records.Plaintext(kind=records.EVIDENCE, name=hashlib.sha256(b"plain output").hexdigest(),
                             path=records.engagement_dir(ENGAGEMENT).parent / "plain-output", sha256=None, run_id=None)
    item.path.write_bytes(b"plain output")
    card = keystore.ensured(ENGAGEMENT)
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.seal_plaintext(ENGAGEMENT, card, item)
    assert not records.engagement_dir(ENGAGEMENT).exists()


def test_a_migration_entry_after_a_close_is_refused(two, keys):  # noqa: F811
    from knight import audit, migrate

    shut = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    out = migrate.Outcome(ENGAGEMENT, "file")
    with pytest.raises(migrate.MigrateError, match=f"^engagement {ENGAGEMENT} was closed at audit chain entry {shut['seq']}"):
        migrate._record(ENGAGEMENT, out, audit.read(ENGAGEMENT))
    assert audit.read(ENGAGEMENT)[-1]["seq"] == shut["seq"]


def test_two_late_writers_interleaved_leave_no_sealed_file_and_no_folder(two, keys, monkeypatch):  # noqa: F811
    # The second writer's whole seal runs inside the first's, between its write and its second check: when the second
    # takes back its file, the first's is still in the folder they share; the first then removes it and the empty leaf.
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    before = set(files_under(records.engagement_dir(ENGAGEMENT)))
    real, inner = records._Seal.own, []

    def own(self, path, private=False):
        real(self, path, private)
        if not inner:
            inner.append(True)
            with pytest.raises(records.RecordError, match=CLOSED_WORDS):
                records.write_run_record(ENGAGEMENT, "r8", "second.json", b"{}")

    monkeypatch.setattr(records._Seal, "own", own)
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.write_run_record(ENGAGEMENT, "r8", "first.json", b"{}")
    assert inner and set(files_under(records.engagement_dir(ENGAGEMENT))) == before
    assert not records.run_dir(ENGAGEMENT, "r8").exists()


def test_a_pause_is_named_acknowledged_only_once_every_run_it_paused_is():
    from knight import audit

    entries = [{"seq": 0, "kind": audit.CLOSED}, {"seq": 1, "kind": "credential_revoke", "data": {"run_id": "a,b"}},
               {"seq": 2, "kind": audit.ACKNOWLEDGED, "data": {"run_id": "a", "pause_entry": {"seq": 1, "hash": "h"}}}]
    assert "after close: a pause opened at entry 1 (credential_revoke), not acknowledged since for run b" in audit.after_close_lines(entries)
    entries.append({"seq": 3, "kind": audit.ACKNOWLEDGED, "data": {"run_id": "b", "pause_entry": {"seq": 1, "hash": "h"}}})
    assert "after close: a pause opened at entry 1 (credential_revoke), an acknowledgement at entry 3 names it, its signature not read here" in audit.after_close_lines(entries)



# --- Four Lows -----------------------------------------------------------------------


def test_a_close_that_removes_the_folder_just_after_the_seal_checked_it_is_refused_and_nothing_is_made_again(two, keys, monkeypatch):  # noqa: F811
    # The property the pull request exists for: the folder goes after _leaf found it and before its mkdir. A leaf
    # maker that made every missing level (mkdir(parents=True)) would put it back here and nowhere else.
    top, real, done = records.engagement_dir(ENGAGEMENT), Path.is_dir, []

    def is_dir(self):
        there = real(self)
        if self == top and not done:
            done.append(True)
            closed(ENGAGEMENT, keys, two[ENGAGEMENT])
        return there

    monkeypatch.setattr(Path, "is_dir", is_dir)
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.write_run_record(ENGAGEMENT, "r9", "record.json", b"{}")
    assert done and not real(top) and not top.exists()


@pytest.mark.parametrize("stage", [True, False])
def test_in_an_open_engagement_a_stream_that_fails_half_way_leaves_no_temporary_file(two, stage):  # noqa: F811
    # The temporary file is private to the call, so a stream cut short takes it back in an open engagement too,
    # as main did.
    def source():
        yield b"half"
        raise OSError(errno.EIO, "the source went away")

    with pytest.raises(OSError, match="the source went away"):
        (records.stage_stream if stage else records.store_stream)(ENGAGEMENT, source())
    assert list((records.engagement_dir(ENGAGEMENT) / "evidence").glob(".stream.*")) == []


def test_in_an_open_engagement_a_failed_seal_keeps_the_folder_it_made_for_the_next_writer(two, monkeypatch):  # noqa: F811
    # Two writers may share a folder, so one that failed must not remove a folder the other is about to write in.
    def failing(path, data):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(records.paths, "write_private", failing)
    with pytest.raises(OSError, match="No space left"):
        records.write_run_record(ENGAGEMENT, "r10", "record.json", b"{}")
    assert records.run_dir(ENGAGEMENT, "r10").is_dir()


def test_doctor_warns_on_a_pause_left_open_whatever_its_kind_is_expected(two, keys, monkeypatch):  # noqa: F811
    # Doctor reads the detection's fields, not the ending of a sentence. A pause half acknowledged after a close
    # stays a warning on the day part 2 makes credential_revoke an expected kind.
    from knight import audit, doctor

    monkeypatch.setattr(audit, "AFTER_CLOSE_EXPECTED", (*audit.AFTER_CLOSE_EXPECTED, "credential_revoke", audit.ACKNOWLEDGED))
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    revoke = audit.append(ENGAGEMENT, "credential_revoke", {"run_id": "r1,r2", "token_id": "abcdefgh", "reason": "engagement halted"})
    audit.append(ENGAGEMENT, audit.ACKNOWLEDGED, {"run_id": "r1", "pause_entry": {"seq": revoke["seq"], "hash": revoke["hash"]}})
    found = audit.after_close_findings(audit.read(ENGAGEMENT))
    assert [f for f in found if f.what == "pause"] == [audit.AfterClose("pause", "credential_revoke", revoke["seq"], 1, True, True, ("r2",))]
    row = doctor.closed_chains()
    assert row.status == doctor.WARN and "for run r2" in row.detail, row


def test_no_module_but_records_takes_a_writer_card_through_its_private_readers_or_seals():
    # The guard: records.py's own card readers and every sealing primitive are called from records.py alone, so
    # the helper guard covers every writer in src/knight. queue_card is read by admission and the pump to open queued
    # call documents in memory; they write no file.
    names = ("_card", "_tool_card", "_seal", "seal", "Writer", "seal_tool_key", "_sealing")
    hits = [f"{p.relative_to(ROOT)}:{n}" for p in _modules_but_records() for n in _calls_of(p.read_text(encoding="utf-8"), names)]
    assert hits == []


# --- doctor's `flagged`, one source each ----------------------------------------------------------


def test_doctor_warns_on_a_hold_of_an_expected_kind_that_no_release_follows(two, keys, monkeypatch):  # noqa: F811
    # A hold left open is flagged whatever its kind: lane_stopped opens a hold and no pause, so only the hold flags it.
    from knight import audit, doctor

    monkeypatch.setattr(audit, "AFTER_CLOSE_EXPECTED", (*audit.AFTER_CLOSE_EXPECTED, "lane_stopped"))
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    stop = audit.append(ENGAGEMENT, "lane_stopped", {"lane": "scout"})
    found = audit.after_close_findings(audit.read(ENGAGEMENT))
    assert [f.what for f in found] == ["kind", "hold"] and not found[0].flagged and found[1].flagged, found
    row = doctor.closed_chains()
    assert row.status == doctor.WARN and f"a legal hold opened at entry {stop['seq']} (lane_stopped), no release follows it" in row.detail, row


def test_doctor_warns_on_a_kind_not_expected_that_opens_no_pause_and_no_hold(two, keys):  # noqa: F811
    from knight import audit, doctor

    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    entry = audit.append(ENGAGEMENT, "authority_check", {"by": "hand"})
    found = audit.after_close_findings(audit.read(ENGAGEMENT))
    assert [(f.what, f.flagged) for f in found] == [("kind", True)], found
    row = doctor.closed_chains()
    assert row.status == doctor.WARN and f"1 authority_check entry, at entry {entry['seq']}, not expected" in row.detail, row



# --- the boundary mutation of 1b9b39ef (records.py): what each surviving mutant showed no test held ----------------


@contextlib.contextmanager
def _within(seconds):
    """Fail the block once `seconds` pass, so a walk that never ends fails the test rather than hanging it."""
    def late(_signum, _frame):
        raise TimeoutError(f"still running after {seconds} s")

    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


def _open_fds():
    return len(os.listdir("/proc/self/fd"))


def test_a_seal_notes_a_link_it_created_by_the_link_itself_never_by_what_it_points_to(two, tmp_path):  # noqa: F811
    target, link = tmp_path / "target", tmp_path / "link"
    target.write_bytes(b"x")
    link.symlink_to(target)
    seal = records._Seal(keystore.ensured(ENGAGEMENT), None)
    seal.own(link)
    there = os.lstat(link)
    assert seal.created == [(link, (there.st_dev, there.st_ino), False)]


def test_a_leaf_under_a_missing_engagement_folder_is_refused_as_missing_and_makes_nothing(two):  # noqa: F811
    other = "lab-077"
    top, made = records.engagement_dir(other), []
    with pytest.raises(records.RecordError, match=re.escape(f"its folder {top} is missing")):
        records._leaf(other, top / "evidence", made)
    assert made == [] and not top.exists()


def test_a_leaf_adds_only_the_levels_it_made_and_never_one_that_was_there(two):  # noqa: F811
    top, made = records.engagement_dir(ENGAGEMENT), []
    assert (top / "runs").is_dir()
    records._leaf(ENGAGEMENT, top / "runs" / "r77" / "deeper", made)
    assert made == [top / "runs" / "r77", top / "runs" / "r77" / "deeper"]


def test_a_leaf_whose_level_vanishes_under_its_mkdir_is_refused_and_notes_nothing(two, monkeypatch):  # noqa: F811
    top, made = records.engagement_dir(ENGAGEMENT), []

    def mkdir(self, *args, **kwargs):
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(self))

    monkeypatch.setattr(Path, "mkdir", mkdir)
    with pytest.raises(records.RecordError, match=re.escape(f"its folder {top} was removed")):
        records._leaf(ENGAGEMENT, top / "fresh", made)
    assert made == []


def test_taking_back_a_private_link_removes_the_link_itself_and_leaves_what_it_points_to(two, tmp_path):  # noqa: F811
    target, link = tmp_path / "target", tmp_path / "link"
    target.write_bytes(b"x")
    link.symlink_to(target)
    seal = records._Seal(keystore.ensured(ENGAGEMENT), None)
    seal.own(link, private=True)
    records._take_back(ENGAGEMENT, seal)
    assert not link.is_symlink() and target.read_bytes() == b"x"


def test_taking_back_raises_a_stat_error_that_is_not_a_name_gone(two, tmp_path, monkeypatch):  # noqa: F811
    path = tmp_path / "mine"
    path.write_bytes(b"x")
    seal = records._Seal(keystore.ensured(ENGAGEMENT), None)
    seal.own(path, private=True)
    real = os.stat

    def stat_(where, *args, **kwargs):
        if Path(where) == path:
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return real(where, *args, **kwargs)

    monkeypatch.setattr(records.os, "stat", stat_)
    with pytest.raises(PermissionError):
        records._take_back(ENGAGEMENT, seal)


def test_once_closed_taking_back_removes_every_empty_level_of_the_seal_folder_whoever_made_it(two, keys, monkeypatch):  # noqa: F811
    # Two late seals may each have made one level, so the walk from the seal's folder up to the engagement's own folder
    # removes each empty level, deepest first, and stops there.
    card = keystore.ensured(ENGAGEMENT)
    _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys)
    top = records.engagement_dir(ENGAGEMENT)
    leaf = top / "walk" / "a" / "b"
    leaf.mkdir(parents=True)
    seal = records._Seal(card, leaf)
    with _within(30):
        records._take_back(ENGAGEMENT, seal)
    assert not (top / "walk").exists() and top.is_dir()


def test_once_closed_taking_back_never_walks_a_folder_outside_the_engagement(two, keys, monkeypatch, tmp_path):  # noqa: F811
    card = keystore.ensured(ENGAGEMENT)
    _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys)
    outside = tmp_path / "outside" / "x"
    outside.mkdir(parents=True)
    seal = records._Seal(card, outside)
    with _within(30):
        records._take_back(ENGAGEMENT, seal)
    assert outside.is_dir()


def test_once_closed_taking_back_raises_a_folder_error_that_is_not_gone_or_full(two, keys, monkeypatch):  # noqa: F811
    card = keystore.ensured(ENGAGEMENT)
    _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys)
    level = records.engagement_dir(ENGAGEMENT) / "stuck"
    level.mkdir()
    seal = records._Seal(card, None, made=[level])
    real = Path.rmdir

    def rmdir(self):
        if self == level:
            raise PermissionError(errno.EACCES, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "rmdir", rmdir)
    with pytest.raises(PermissionError):
        records._take_back(ENGAGEMENT, seal)


def test_a_write_that_fails_once_the_marker_is_there_is_refused_in_the_closed_words(two, keys, monkeypatch):  # noqa: F811
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))

    def failing(path, data):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(records.paths, "write_private", failing)
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.write_run_record(ENGAGEMENT, "r11", "record.json", b"{}")


def test_a_stream_links_the_temporary_name_it_holds_and_never_what_a_link_there_points_to(two, monkeypatch):  # noqa: F811
    # A link put at the temporary name is linked as itself: the keyed name never becomes another name for its target.
    real = tempfile.mkstemp

    def mkstemp(**kwargs):
        fd, name = real(**kwargs)
        link = Path(name).with_name(Path(name).name + "-link")
        link.symlink_to(name)
        return fd, str(link)

    monkeypatch.setattr(records.tempfile, "mkstemp", mkstemp)
    digest = records.store_stream(ENGAGEMENT, iter([b"bytes linked as the name held"]))
    assert records.evidence_path(ENGAGEMENT, keystore.ensured(ENGAGEMENT).name_key, digest).is_symlink()


def test_a_stream_whose_temporary_name_is_gone_by_the_end_still_returns_its_digest(two, monkeypatch):  # noqa: F811
    real = os.link

    def link(src, dst, *args, **kwargs):
        real(src, dst, *args, **kwargs)
        os.unlink(src)

    monkeypatch.setattr(records.os, "link", link)
    data = b"bytes whose temporary name went first"
    assert records.store_stream(ENGAGEMENT, iter([data])) == hashlib.sha256(data).hexdigest()


def test_a_member_linked_once_the_marker_is_there_is_taken_back(two, keys, monkeypatch):  # noqa: F811
    staged = records.stage_stream(ENGAGEMENT, _stream())
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.link_staged(staged)
    assert not staged.path.exists() and not staged.temp.exists()


@pytest.mark.parametrize("raised", [OSError(errno.EACCES, "Permission denied"), records.RecordError("a planted refusal")])
def test_a_tool_key_whose_folder_cannot_be_opened_is_refused_as_a_record_error(two, monkeypatch, raised):  # noqa: F811
    def folder(engagement, make):
        raise raised

    monkeypatch.setattr(records, "_tool_key_folder", folder)
    with pytest.raises(records.RecordError, match="cannot write"):
        records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)


def test_a_tool_key_written_once_the_marker_is_there_takes_back_the_folder_it_made(two, keys, monkeypatch):  # noqa: F811
    assert not records.toolkeys_dir(ENGAGEMENT).exists()
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)
    assert not records.toolkeys_dir(ENGAGEMENT).exists()


def _flushes(monkeypatch):
    """Spy on paths.flush: for each descriptor it is given, whether it is a regular file, its size and its inode."""
    real, seen = records.paths.flush, []

    def flush(fd):
        there = os.fstat(fd)
        seen.append((stat.S_ISREG(there.st_mode), there.st_size, there.st_ino))
        real(fd)

    monkeypatch.setattr(records.paths, "flush", flush)
    return seen


def test_a_tool_key_is_flushed_whole_before_it_takes_its_name(two, monkeypatch):  # noqa: F811
    seen = _flushes(monkeypatch)
    records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)
    size = (records.toolkeys_dir(ENGAGEMENT) / f"{SOURCE}.key").stat().st_size
    assert [s for regular, s, _ in seen if regular] == [size] and size > 0


def test_a_tool_key_whose_replace_fails_is_refused_and_leaves_no_temporary_file(two, monkeypatch):  # noqa: F811
    def replace(*args, **kwargs):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(records.os, "replace", replace)
    with pytest.raises(records.RecordError, match="cannot write"):
        records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)
    assert [p.name for p in records.toolkeys_dir(ENGAGEMENT).iterdir()] == []


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="counts descriptors through /proc")
def test_a_tool_key_and_a_plan_close_every_folder_they_open(two):  # noqa: F811
    before = _open_fds()
    records.write_tool_key(ENGAGEMENT, SOURCE, TOOL_KEY)
    records.write_plan(dict(PLAN))
    assert _open_fds() == before


def test_a_folder_removed_while_it_is_opened_is_refused_as_a_record_error(two, tmp_path, monkeypatch):  # noqa: F811
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    real = os.open

    def open_(name, flags, *args, dir_fd=None, **kwargs):
        if dir_fd == parent and name == "gone":
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", name)
        return real(name, flags, *args, dir_fd=dir_fd, **kwargs)

    monkeypatch.setattr(records.os, "open", open_)
    try:
        with pytest.raises(records.RecordError, match="it was removed while it was opened"):
            records._open_folder(parent, "gone", tmp_path / "gone")
    finally:
        os.close(parent)


def test_a_plan_that_cannot_be_sealed_is_refused_as_a_record_error(two, monkeypatch):  # noqa: F811
    def failing(card, kind, data):
        raise records.evidence.EvidenceError("a planted seal failure")

    monkeypatch.setattr(records, "_seal", failing)
    with pytest.raises(records.RecordError, match="cannot seal .*a planted seal failure"):
        records.write_plan(dict(PLAN))


def test_a_plan_written_once_the_marker_is_there_takes_back_the_folder_it_made(two, keys, monkeypatch):  # noqa: F811
    assert not records.plans_dir(ENGAGEMENT).exists()
    _late_card(monkeypatch, lambda: _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys))
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.write_plan(dict(PLAN))
    assert not records.plans_dir(ENGAGEMENT).exists()


def test_a_plan_already_at_its_name_is_judged_and_never_linked_again(two, monkeypatch):  # noqa: F811
    records.write_plan(dict(PLAN))

    def link(*args, **kwargs):
        raise AssertionError("a plan already at its name was linked again")

    monkeypatch.setattr(records.os, "link", link)
    with pytest.raises(records.RecordError, match="no plan entry"):
        records.write_plan(dict(PLAN))


def test_a_plan_is_sealed_whole_and_returns_the_file_it_linked(two):  # noqa: F811
    path, made = records.write_plan(dict(PLAN))
    there = os.lstat(path)
    sealed = records._seal(keystore.ensured(ENGAGEMENT), records.PLAN, records.plan_bytes(dict(PLAN)))
    assert made == (there.st_dev, there.st_ino) and stat.S_ISREG(there.st_mode) and there.st_size == len(sealed)


def test_a_link_at_the_plans_name_that_loops_is_refused_as_a_link_and_left_as_it_is(two):  # noqa: F811
    # The name is read with follow_symlinks=False,
    # so a link there is a name taken whatever it points to, and refused as a link. Followed, a link to itself raises
    # ELOOP from the stat instead, and the refusal never names the link.
    path, _made = records.write_plan(dict(PLAN))
    folder = path.parent
    path.unlink()
    path.symlink_to(path.name)
    before = sorted(os.listdir(folder))
    with pytest.raises(records.RecordError, match=re.escape(f"{path} is a symbolic link; refused")):
        records.write_plan(dict(PLAN))
    assert path.is_symlink() and os.readlink(path) == path.name
    assert sorted(os.listdir(folder)) == before


def test_a_plan_is_flushed_whole_and_its_folder_flushed_after_the_link(two, monkeypatch):  # noqa: F811
    seen = _flushes(monkeypatch)
    path, _made = records.write_plan(dict(PLAN))
    assert [(regular, size) for regular, size, _ in seen if regular] == [(True, path.stat().st_size)]
    assert [ino for regular, _, ino in seen if not regular][-1] == records.plans_dir(ENGAGEMENT).stat().st_ino


def test_a_plan_links_the_temporary_name_it_holds_and_never_what_a_link_there_points_to(two, monkeypatch, tmp_path):  # noqa: F811
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"not the plan")
    real = records.paths.flush

    def flush(fd):
        real(fd)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            (temp,) = records.plans_dir(ENGAGEMENT).glob(".*.part")
            temp.unlink()
            temp.symlink_to(elsewhere)

    monkeypatch.setattr(records.paths, "flush", flush)
    path, _made = records.write_plan(dict(PLAN))
    assert path.is_symlink() and elsewhere.read_bytes() == b"not the plan"


def test_a_plan_whose_folder_flush_fails_takes_back_its_own_link_and_is_refused(two, monkeypatch):  # noqa: F811
    real = records.paths.flush

    def flush(fd):
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        real(fd)

    monkeypatch.setattr(records.paths, "flush", flush)
    with pytest.raises(records.RecordError, match="cannot write"):
        records.write_plan(dict(PLAN))
    assert [p.name for p in records.plans_dir(ENGAGEMENT).iterdir()] == []


def test_a_plan_another_run_linked_first_is_judged_by_the_chain_and_never_returned_as_this_calls(two, monkeypatch):  # noqa: F811
    # The race the second check covers: the name is taken between the stat and this call's link. Here the name holds a
    # plan no chain entry names, so it is refused, never returned as the file this call linked.
    real = os.link

    def link(src, dst, *args, **kwargs):
        real(src, dst, *args, **kwargs)
        raise FileExistsError(errno.EEXIST, "File exists", dst)

    monkeypatch.setattr(records.os, "link", link)
    with pytest.raises(records.RecordError, match="no plan entry"):
        records.write_plan(dict(PLAN))


def test_a_migration_seal_written_once_the_marker_is_there_is_taken_back(two, keys, monkeypatch):  # noqa: F811
    item = records.Plaintext(kind=records.EVIDENCE, name=hashlib.sha256(b"plain late").hexdigest(),
                             path=records.engagement_dir(ENGAGEMENT).parent / "plain-late", sha256=None, run_id=None)
    item.path.write_bytes(b"plain late")
    card = keystore.ensured(ENGAGEMENT)
    _entry_and_marker_only(monkeypatch, two[ENGAGEMENT], keys)
    target = records.sealed_twin(ENGAGEMENT, card.name_key, item)
    with pytest.raises(records.RecordError, match=CLOSED_WORDS):
        records.seal_plaintext(ENGAGEMENT, card, item)
    assert not target.exists()


# Reads 18 to 21 (A5, ruled (A) on 2026-11-19): records.py looks at the closed marker by audit.marker_there, by lstat,
# never by Path.exists(), which follows a link. A marker that is a link to nowhere or a link loop is a marker there; one
# that cannot be looked at counts as there too. With the marker alone (no engagement_closed entry in the chain) the
# refusal is in the marker's own words.
MARKER_WORDS = "reopening it needs a new engagement id"
LINK_MARKERS = ["link_to_nowhere", "link_loop"]


def _link_marker(shape):
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(marker.parent / "nowhere" if shape == "link_to_nowhere" else marker, marker)
    assert not marker.exists() and os.path.islink(marker)


@pytest.mark.parametrize("shape", LINK_MARKERS)
def test_a_seal_written_after_a_closed_marker_that_is_a_link_is_refused_in_the_markers_words(two, monkeypatch, shape):  # noqa: F811
    # Reads 20 (_sealing's look once the writer is done) and 18 (_closed_refusal's words). With 20 back to .exists()
    # the seal is kept; with 18, it is refused only as "it is closed".
    _late_card(monkeypatch, lambda: _link_marker(shape))
    with pytest.raises(records.RecordError, match=MARKER_WORDS):
        WRITERS["store_evidence"]()


@pytest.mark.parametrize("shape", LINK_MARKERS)
def test_a_seal_written_after_a_closed_marker_that_is_a_link_takes_back_the_shared_name_it_created(two, monkeypatch, shape):  # noqa: F811
    # _take_back: once the marker is there every file the seal created goes, its shared store name too. With
    # .exists() the engagement reads open, and an open engagement keeps a shared name (_Seal.own).
    before = set(files_under(records.engagement_dir(ENGAGEMENT)))
    _late_card(monkeypatch, lambda: _link_marker(shape))
    with pytest.raises(records.RecordError):
        WRITERS["store_evidence"]()
    assert set(files_under(records.engagement_dir(ENGAGEMENT))) == before


@pytest.mark.parametrize("shape", LINK_MARKERS)
def test_a_seal_whose_write_fails_once_a_closed_marker_that_is_a_link_is_there_is_refused_in_the_markers_words(two, monkeypatch, shape):  # noqa: F811
    # _sealing's look after an OSError: the failed write is refused as closed, not raised as a disk error.
    def write_private(path, data, *args, **kwargs):
        _link_marker(shape)
        raise OSError(errno.ENOSPC, "No space left on device", str(path))

    monkeypatch.setattr(records.paths, "write_private", write_private)
    with pytest.raises(records.RecordError, match=MARKER_WORDS) as refused:
        WRITERS["store_evidence"]()
    assert isinstance(refused.value.__cause__, OSError)


def test_a_seal_written_while_the_closed_marker_cannot_be_looked_at_is_refused_and_takes_back_only_its_own_files(two, monkeypatch):  # noqa: F811
    # The pinned case: lstat of the marker raises, so the marker counts as there (fail closed). The seal is refused and
    # takes back the files it created, each matched by device and inode; every file that was there before stays.
    before = set(files_under(records.engagement_dir(ENGAGEMENT)))
    assert before
    marker = os.fspath(audit.closed_path(ENGAGEMENT))
    real = os.lstat

    def lstat(name, *args, **kwargs):
        if os.fspath(name) == marker:
            raise PermissionError(errno.EACCES, "Permission denied", marker)
        return real(name, *args, **kwargs)

    _late_card(monkeypatch, lambda: monkeypatch.setattr(audit.os, "lstat", lstat))
    for writer in ("store_evidence", "write_loot", "write_run_record"):
        with pytest.raises(records.RecordError, match=MARKER_WORDS):
            WRITERS[writer]()
    assert set(files_under(records.engagement_dir(ENGAGEMENT))) == before


def _everything_under(folder: Path) -> list[str]:
    """Every name under `folder`, folders and links included, so a folder level made and left empty is seen too."""
    return sorted(os.fspath(p.relative_to(folder)) for p in folder.rglob("*")) if folder.exists() else []


@pytest.mark.parametrize("shape", LINK_MARKERS)
@pytest.mark.parametrize("writer", ["store_evidence", "store_stream", "stage_stream", "write_run_record", "write_osint_record",
                                    "write_loot", "keep_sealed"])
def test_a_writer_of_an_engagement_whose_closed_marker_is_a_link_makes_nothing_and_never_asks_the_keystore(two, monkeypatch, writer, shape):  # noqa: F811
    # With the marker a link before the writer starts,
    # the writer is refused at its card, in the marker's words, before it asks the keystore for one and before it makes
    # a folder level or a file. Without that look the later one in _sealing refuses the same seal, so only these
    # three points tell the two apart.
    _link_marker(shape)
    asked: list[str] = []
    monkeypatch.setattr(records.keystore, "ensured", lambda engagement, *a, **k: asked.append(engagement) or pytest.fail(
        "the keystore was asked for the card of an engagement whose closed marker is there"))
    before = _everything_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(records.RecordError, match=MARKER_WORDS):
        WRITERS[writer]()
    assert asked == []
    assert _everything_under(records.engagement_dir(ENGAGEMENT)) == before
