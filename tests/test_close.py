"""knight engagement close: a halted engagement's evidence shredded for good, its audit chain kept.

Each test halts an engagement with sealed records, as an operator would, and closes it with the operator's key. The
engagement keeps file custody (tests/conftest.py), so its wrapped root is a file close deletes. A second engagement
beside it shows that closing one leaves the other whole.
"""

import base64
import contextlib
import dataclasses
import errno
import json
import os
import secrets
import shutil
import stat
import threading
import time
import urllib.parse
import warnings
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sealed
import yaml

import knightd_fixtures as kf
import queue_rows
from knight import (accounts, approval, audit, cli, close, commit, commitsvc, credential, decision, dispatch, eventlog, graph, keystore,
                    knightd, parse, paths, queuestore, records, run, scope, signer, vmstamp)
from knightd_fixtures import short_home  # noqa: F401 - a fixture
from test_scope import ADMIN, CLOUD_READER, CUSTOMER, accounts_doc

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT, OTHER = "lab-001", "lab-002"
TARGET = "juice-shop.lab.test"
NMAP = (b'<?xml version="1.0"?><nmaprun start="1"><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        b'<ports><port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/></port></ports></host></nmaprun>')
SCAN = {"lane": "scout", "tool": "nmap", "profile": "service-scan", "target": TARGET, "args_sha256": "0" * 64}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    from knight import guard

    monkeypatch.setattr(guard, "drop_all", lambda engagement, **_: [])
    return tmp_path / "home"


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


def signed(tmp_path, keys, engagement=ENGAGEMENT):
    """The lab scope for `engagement`, signed by the operator: its path and its verified contents."""
    doc = yaml.safe_load((ROOT / "examples" / "scope" / "lab.yaml").read_text())
    doc["scope"]["engagement"] = engagement
    path = tmp_path / f"{engagement}.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path, scope.verify(path, keys[1])


def scanned(engagement, verified, run_id="r1"):
    """A finished scan of TARGET, sealed under the engagement's key, with its `call` entry; and one sealed loot."""
    sealed.key(engagement, verified)
    result = run.Result("done", {"engagement": engagement, "run_id": run_id, **SCAN, "resolved_address": "192.0.2.10"})
    result.evidence_sha256 = run.store_evidence(engagement, NMAP)
    result.assets = [{"target": TARGET, **a} for a in parse.parse("nmap_xml_v1", NMAP)]
    records.write_loot(engagement, "L-0123456789ab", b'{"secret": "hunter2"}')
    return run.write_record(result, {})


def halted(engagement):
    audit.halt(engagement, "the test is over", "operator")
    assert audit.halted(engagement)


def closed(engagement, keys, verified):
    return close.close(engagement, verified["operator"], keys[0], keys[1], verified_scope=verified)


def files_under(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file()) if folder.exists() else []


def kinds(engagement):
    return [entry["kind"] for entry in audit.read(engagement)]


@pytest.fixture
def two(home, tmp_path, keys, idle_daemons):
    """lab-001 and lab-002, each with a sealed scan; lab-001 halted. Their verified scopes, by engagement."""
    scopes = {}
    for engagement in (ENGAGEMENT, OTHER):
        scopes[engagement] = signed(tmp_path, keys, engagement)[1]
        scanned(engagement, scopes[engagement])
    halted(ENGAGEMENT)
    records.forget()
    return scopes


# Each test below failed before its fix: Knight had no close.


def test_after_close_reads_fail_closed_and_other_engagements_verify(two, keys):
    assert graph.build(ENGAGEMENT)["nodes"]
    records.forget()
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    records.forget()
    with pytest.raises(Exception, match=f"engagement {ENGAGEMENT} was closed at audit chain entry"):
        graph.build(ENGAGEMENT)
    with pytest.raises(records.RecordError, match="closed"):
        list(records.open(ENGAGEMENT).vouched_records()[1])
    # Both chains still verify, and the other engagement reads as before.
    assert audit.verify(audit.chain_path(ENGAGEMENT)) == len(kinds(ENGAGEMENT))
    assert audit.verify(audit.chain_path(OTHER)) == len(kinds(OTHER))
    assert [n["id"] for n in graph.build(OTHER)["nodes"] if n["kind"] == "service"] == [f"service:{TARGET}@192.0.2.10:80/tcp"]


def test_after_close_a_claim_and_a_standing_approved_call_are_refused(two, keys):
    #  An approval signed before the close is still in its time. It binds exec_sha256,
    # as every approval does since approval/2 (decision 0021).
    call = {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN, "exec_sha256": "e" * 64}
    signed_call = approval.sign(dict(call), two[ENGAGEMENT]["operator"], keys[0])
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    assert audit.halted(ENGAGEMENT) and audit.apply_halt(two[ENGAGEMENT])["halted"] is True
    result = run.execute(dict(call), two[ENGAGEMENT], keys[1], approval_doc=signed_call)
    assert result.status == "refused" and "closed" in result.reasons[0] and result.failure_class == "infra_fatal"
    # The commit refuses on the chain's entry alone, whatever the caller says of the halt file.
    entries = audit.entries(ENGAGEMENT)
    ref = {"sha256": "a" * 64, "rank": 1}
    for given in ({"nonce": signed_call["nonce"], "ref": None}, {"nonce": None, "ref": ref}):
        verdict = commit.check(entries, dict(call, approval=signed_call), verified_scope=two[ENGAGEMENT], expect_entry=None,
                               halted=False, **given)
        assert verdict.reason == audit.closed_refusal(ENGAGEMENT, entry)
    with pytest.raises(decision.DecisionError, match="closed"):
        decision.claim(dict(call), ref, two[ENGAGEMENT])
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED


def test_no_new_wrapped_key_appears_after_close(two, keys, home):
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    records.forget()
    wrapped = records.keys_dir(ENGAGEMENT) / keystore.WRAPPED
    assert not wrapped.exists()
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=two[ENGAGEMENT])
    with pytest.raises(records.RecordError, match="closed"):
        records.store_evidence(ENGAGEMENT, b"new output")
    assert not wrapped.exists() and files_under(records.engagement_dir(ENGAGEMENT)) == []
    assert kinds(ENGAGEMENT).count(keystore.KEY) == 1


def test_close_refuses_under_legal_hold(home, tmp_path, keys, idle_daemons):
    # 07's name. An injection pause sets the hold; close names its entry and changes nothing.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    hold = audit.append(ENGAGEMENT, "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError, match=f"a legal hold stands on engagement {ENGAGEMENT}, set at audit chain entry {hold['seq']} \\(injection_suspected\\)"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before


def test_after_shred_the_chain_still_names_every_target(two, keys):
    # 07's name (KN-DATA-05): the chain outlives the shred, so what was tested stays named.
    def targets():
        return {entry["data"].get("target") for entry in audit.entries(ENGAGEMENT) if entry["kind"] == "call"}

    assert targets() == {TARGET}
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert targets() == {TARGET}
    assert audit.verify(audit.chain_path(ENGAGEMENT)) == len(kinds(ENGAGEMENT))


def test_close_purges_the_evidence_copy(two, keys, tmp_path, capsys):
    # 07's KN-DATA-02 name, through the command line.
    store = records.engagement_dir(ENGAGEMENT)
    assert files_under(store)
    path = tmp_path / f"{ENGAGEMENT}.yaml"
    code = cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])])
    out = capsys.readouterr().out
    assert code == 0, out
    assert not store.exists() and files_under(store) == []
    assert files_under(records.engagement_dir(OTHER))
    entry = audit.read(ENGAGEMENT)[-1]
    assert entry["kind"] == audit.CLOSED and entry["data"]["shred"] == {"status": "complete"}
    assert entry["data"]["purges"] == [name for name, _purge in close.PURGES]
    # The output names what close cannot reach, agent client transcripts included (GA-245), and the manual step.
    for unreached in close.UNREACHED:
        assert unreached in out
    assert "agent client transcripts" in out and "knight-re" in out


BY_HAND = (f"if {ENGAGEMENT} ran work on knight-re, recreate the knight-re VM by hand: close does not recreate it, and what the "
           "work left there survives until it is")
SERVED = (f"knight-re served {ENGAGEMENT} and takes no further call; recreate it with sandbox/vm/knight-re.sh delete, create, build and start: "
          "close does not recreate it, and what the work left there survives until it is")


@pytest.fixture
def generation(tmp_path, monkeypatch):
    """A knight-re instance's generation, in the test's own VM folder (tests/conftest.py `_private_vm_state`)."""
    (tmp_path / "vms").mkdir()
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    path = vmstamp.generation_path()
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_text("a1" * 32 + "\n")
    path.chmod(0o600)
    return "a1" * 32


def test_close_spends_the_generation_its_engagement_was_served_by_and_prints_the_recreate_step(two, keys, generation):
    # Failed before: close wrote no mark, so the VM still read as
    # the closed engagement's own, and the step said "if".
    assert vmstamp.bind(generation, "re-1", ENGAGEMENT) is None
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert "knight-re" in out.purged and SERVED in out.manual and BY_HAND not in out.manual
    assert vmstamp.read_stamp(generation) == {"generation": generation, "daemon_id": "re-1", "engagement": ENGAGEMENT,
                                              "spent": f"engagement {ENGAGEMENT}, which it served, is closed"}
    assert f"engagement {ENGAGEMENT}, which it served, is closed" in str(vmstamp.refusal(generation, "re-1", OTHER))


@pytest.mark.parametrize("case", ["no generation", "no stamp", "another engagement's", "a stamp that cannot be read"])
def test_close_marks_no_generation_its_engagement_did_not_use(two, keys, request, case):
    if case != "no generation":
        generation = request.getfixturevalue("generation")
    if case == "another engagement's":
        assert vmstamp.bind(generation, "re-1", OTHER) is None
    if case == "a stamp that cannot be read":
        vmstamp.stamp_path(generation).write_text("{")
        vmstamp.stamp_path(generation).chmod(0o600)
    before = {p.name: p.read_bytes() for p in paths.vm_state().iterdir()} if case != "no generation" else None
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert "knight-re" in out.purged and BY_HAND in out.manual and SERVED not in out.manual
    assert before == ({p.name: p.read_bytes() for p in paths.vm_state().iterdir()} if before is not None else None)


def test_a_close_that_cannot_write_the_mark_says_so_beside_the_step(two, keys, generation, monkeypatch):
    # Nothing runs there all the same: the stamp still names the closed engagement, so every other one is refused.
    assert vmstamp.bind(generation, "re-1", ENGAGEMENT) is None
    monkeypatch.setattr(vmstamp, "mark_spent", lambda *a: "knight-re could not be marked for recreate: no space")
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    at = out.manual.index(SERVED)
    assert out.manual[at + 1] == "knight-re could not be marked for recreate: no space" and "knight-re" in out.purged
    assert f"served engagement {ENGAGEMENT}" in str(vmstamp.refusal(generation, "re-1", OTHER))


@pytest.mark.parametrize("purged", [True, False], ids=["purged", "the store's purge failed"])
def test_close_ends_with_every_cloud_key_the_chain_names_whatever_the_closing_scope_lists(home, tmp_path, keys, idle_daemons, monkeypatch, capsys, purged):
    """Failed before: the keys were looked for by the closing scope's accounts, so one of an account a later scope dropped, or gave
    another handle, was never named; and the line said that Knight's copy was deleted when it was not."""
    path = tmp_path / f"{ENGAGEMENT}.yaml"

    def signs(*entries):
        path.write_text(yaml.safe_dump(accounts_doc(*entries)))
        scope.sign(path, keys[0])
        return scope.verify(path, keys[1])

    def given(verified):
        accounts.add(ENGAGEMENT, "gh-reader", bytearray(b"ghp" + b"_" + secrets.token_hex(18).encode()), verified, kind="cloud_token")

    listed = signs(CLOUD_READER)
    scanned(ENGAGEMENT, listed)
    given(listed)
    given(listed)
    given(signs(dict(CLOUD_READER, credential_ref="gh-second-key")))
    signs(CUSTOMER)
    halted(ENGAGEMENT)
    records.forget()
    if not purged:
        def cut(engagement):
            raise OSError("the disk went away")

        monkeypatch.setattr(close, "PURGES", tuple((name, cut if name == "sealed store" else purge) for name, purge in close.PURGES))
    assert cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]) == (0 if purged else 1)
    lines = capsys.readouterr().out.splitlines()
    copy = "close deleted the copy in Knight's own store, and a backup may still hold one" if purged else "Knight's copy may still be on this machine, see NOT purged above"
    assert lines[-2:] == [f"by hand: rotate or delete {these} at github; {copy}, and a key lives on at its provider until it is ended there"
                          for these in ("all 2 keys kept under the handle gh-reader-key", "the key kept under the handle gh-second-key")]
    assert "close cannot reach:" in lines[:-2]


def test_the_close_record_names_the_engagement_event_log_among_what_close_cannot_reach(two, keys, home):
    # The event log is plaintext outside the sealed store, keeps the engagement's id and
    # error codes, and close purges none of it, so the signed close record says it is left.
    assert eventlog.emit("run_started", engagement=ENGAGEMENT, calls=1)
    folder = home / eventlog.FOLDER / eventlog.ENGAGEMENTS / ENGAGEMENT
    log = folder / eventlog.ENGAGEMENT_FILE
    before = log.read_bytes()
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    entry = audit.read(ENGAGEMENT)[-1]
    assert entry["kind"] == audit.CLOSED and entry["data"]["unreached"] == list(close.UNREACHED)
    named = f"{eventlog.FOLDER}/{eventlog.ENGAGEMENTS}/<engagement>/"
    rows = [row for row in entry["data"]["unreached"] if named in row]
    assert len(rows) == 1, entry["data"]["unreached"]
    assert "Time Machine" in rows[0]
    # The log survives close, as the record says.
    assert log.read_bytes() == before


@pytest.mark.parametrize("kind", ["start", "claim"])
def test_close_refuses_with_an_open_start_or_claim(home, tmp_path, keys, idle_daemons, kind):
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    # Written after the halt, so no halt reached it.
    if kind == "start":
        work = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": "a" * 32, "run_id": "r2", "lane": "scout", "tool": "nmap"})
        said = f"the call started at audit chain entry {work['seq']} is still open"
    else:
        work = audit.append(ENGAGEMENT, decision.CLAIM, {"plan_sha256": "a" * 64, "plan_entry": 0, "rank": 1, "key": "scout/nmap",
                                                        "target": TARGET, "run_id": "r2"})
        said = f"the claim at audit chain entry {work['seq']} is still open"
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(audit.AuditError, match=said):
        closed(ENGAGEMENT, keys, verified)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.engagement_dir(ENGAGEMENT))


def test_a_close_is_refused_and_no_marker_written_when_another_pairs_signer_pair_entry_lands_before_the_lock(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Another pair's signer_pair entry landing between the close's read and the chain's lock. Close's
    # own check under the lock refuses a head that moved since its statement was signed, so this held before too:
    # nothing is written, no closed marker is made and nothing is purged.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    rotated = (tmp_path / "rotated.key", tmp_path / "rotated.pub")
    scope.generate_key(*rotated)
    real = audit.pair_entry

    def then_another_pair(engagement, *args, **kwargs):
        signed_data = real(engagement, *args, **kwargs)
        audit.append(engagement, audit.SIGNER_PAIR, real(engagement, "operator-2", *rotated, follows=audit.pair_follows(audit.entries(engagement))))
        return signed_data

    monkeypatch.setattr(audit, "pair_entry", then_another_pair)
    with pytest.raises(audit.AuditError):
        closed(ENGAGEMENT, keys, verified)
    assert kinds(ENGAGEMENT)[-1] == audit.SIGNER_PAIR and audit.CLOSED not in kinds(ENGAGEMENT)
    assert not audit.closed_path(ENGAGEMENT).exists() and files_under(records.engagement_dir(ENGAGEMENT))


def test_close_refuses_on_an_engagement_not_halted(home, tmp_path, keys):
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(audit.AuditError, match=f"engagement {ENGAGEMENT} is not halted; run: knight halt {ENGAGEMENT}"):
        closed(ENGAGEMENT, keys, verified)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.engagement_dir(ENGAGEMENT))


def not_a_halt(shape, tmp_path):
    """Put at the halt file's name, or at the closed marker's, something knight halt never writes, with no halt run.
    Returns the path and the refusal close gives for it."""
    halt = audit.halt_path(ENGAGEMENT)
    path = audit.closed_path(ENGAGEMENT) if shape == "marker_link_to_nowhere" else halt
    paths.private_dir(path.parent)
    linked = (f"the halt file of engagement {ENGAGEMENT} ({halt}) is a link or another file knight halt never writes, so "
              f"close does not count it as a halt; run: knight halt {ENGAGEMENT}, which writes the file again by rename, "
              "then close it once nothing runs")
    if shape == "folder":
        path.mkdir()
        return path, (f"the halt file of engagement {ENGAGEMENT} ({halt}) is a folder, so close does not count it as a halt; "
                      f"remove the folder and what it holds by hand, run: knight halt {ENGAGEMENT}, then close it once "
                      "nothing runs")
    if shape == "link_to_a_file":
        target = tmp_path / "held.json"
        target.write_text(json.dumps({"engagement": ENGAGEMENT, "halted": True}))
        os.symlink(target, path)
        return path, linked
    os.symlink(path.parent / "nowhere", path)
    if shape == "marker_link_to_nowhere":
        return path, f"engagement {ENGAGEMENT} is not halted; run: knight halt {ENGAGEMENT}, then close it once nothing runs"
    return path, linked


@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_to_a_file", "folder", "marker_link_to_nowhere"])
def test_close_refuses_a_halt_it_cannot_count_as_a_halt(home, tmp_path, keys, idle_daemons, shape):
    # Close is the one reader that goes on when the engagement reads as halted, and audit.halted
    # counts a link to nowhere, a folder and a closed marker alone as halted so that every other reader refuses. Failed
    # first: close took that answer, so with no halt run (no sweep, no guards dropped) it purged the engagement.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    path, said = not_a_halt(shape, tmp_path)
    assert audit.halted(ENGAGEMENT)
    before, stored_files = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.home())
    with pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, verified)
    assert str(refused.value) == said
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.home()) == stored_files
    assert stored_files and os.path.lexists(path)
    assert os.path.lexists(audit.closed_path(ENGAGEMENT)) is (shape == "marker_link_to_nowhere")


def test_close_refuses_a_halt_file_it_cannot_look_at(home, tmp_path, keys, idle_daemons, monkeypatch):
    # A halt file that cannot be looked at reads as halted (audit._there), so every other reader
    # refuses; close counts only an ordinary file, and refuses this one in words of its own. No other test reaches
    # that arm of _not_halted: with it turned into "counts as halted", close wrote the marker and purged the records.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halt = audit.halt_path(ENGAGEMENT)
    real = os.lstat
    refused_for: list[str] = []

    def lstat(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(halt):
            refused_for.append(os.fspath(path))
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fspath(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(close.os, "lstat", lstat)
    assert audit.halted(ENGAGEMENT) and refused_for
    before, stored_files = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.home())
    with pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, verified)
    assert str(refused.value) == (f"the halt file of engagement {ENGAGEMENT} ({halt}) cannot be looked at "
                                  f"({os.strerror(errno.EACCES)}), so close does not count it as a halt; put its folder "
                                  f"right by hand, run: knight halt {ENGAGEMENT}, then close it once nothing runs")
    monkeypatch.setattr(close.os, "lstat", real)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.home()) == stored_files
    assert stored_files and not os.path.lexists(halt) and not os.path.lexists(audit.closed_path(ENGAGEMENT))


def _unreadable(halt: Path, how: str, monkeypatch) -> None:
    """Make the ordinary halt file one close may not read: by its mode, or by a stand-in open that is refused."""
    if how == "mode_000":
        if os.geteuid() == 0:
            pytest.skip("root reads a file of mode 000")
        os.chmod(halt, 0)
        return
    real = os.open

    def opening(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(halt):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fspath(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(close.os, "open", opening)


@pytest.mark.parametrize("how", ["mode_000", "open_refused"])
def test_close_refuses_a_halt_file_it_may_not_read(home, tmp_path, keys, idle_daemons, monkeypatch, how):
    # close counts a halt only once it can read the halt file,
    # as resume must to lift it. Failed first: close judged by lstat alone, accepted a halt file of mode 000 and closed.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    halt = audit.halt_path(ENGAGEMENT)
    _unreadable(halt, how, monkeypatch)
    before, stored_files = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.home())
    with pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, verified)
    assert str(refused.value) == (f"the halt file of engagement {ENGAGEMENT} ({halt}) cannot be read "
                                  f"({os.strerror(errno.EACCES)}), so close does not count it as a halt; run: knight "
                                  f"halt {ENGAGEMENT}, which writes the file again by rename, then close it once nothing "
                                  "runs")
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.home()) == stored_files
    assert stored_files and not os.path.lexists(audit.closed_path(ENGAGEMENT))


def _bad_halt(halt: Path, kind: str, tmp_path) -> None:
    """Put `kind` at the halt file's name, where knight halt wrote an ordinary file."""
    halt.unlink()
    if kind == "link_to_nowhere":
        os.symlink(halt.parent / "nowhere", halt)
    elif kind == "link_loop":
        os.symlink(halt, halt)
    elif kind == "link_to_a_file":
        target = tmp_path / "held.json"
        target.write_text(json.dumps({"engagement": ENGAGEMENT, "halted": True}))
        os.symlink(target, halt)
    elif kind == "fifo":
        os.mkfifo(halt, 0o600)
    elif kind in ("folder", "folder_that_holds_files"):
        halt.mkdir()
        if kind == "folder_that_holds_files":
            (halt / "one.txt").write_text("x")
            (halt / "inner").mkdir()
            (halt / "inner" / "two.txt").write_text("y")
    else:
        halt.write_text("{}")
        os.chmod(halt, 0)


BAD_HALTS = ["link_to_nowhere", "link_loop", "link_to_a_file", "fifo", "folder", "folder_that_holds_files", "mode_000"]


@pytest.mark.parametrize("way", ["resume", "close"])
@pytest.mark.parametrize("kind", BAD_HALTS)
def test_from_every_bad_halt_file_the_steps_its_refusal_names_end_resumed_or_closed(home, tmp_path, keys, idle_daemons,
                                                                                   kind, way):
    # A halt file knight halt never writes reads halted, and close and resume
    # refuse it. No dead end: each refusal names its next steps, and doing exactly those ends the engagement resumed,
    # or closed. A folder is removed by hand with what it holds, as its words say; knight halt writes every other kind
    # again by rename.
    if kind == "mode_000" and os.geteuid() == 0:
        pytest.skip("root reads a file of mode 000")
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    halt = audit.halt_path(ENGAGEMENT)
    _bad_halt(halt, kind, tmp_path)
    assert audit.halted(ENGAGEMENT)

    def lift():
        return audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)

    act = lift if way == "resume" else (lambda: closed(ENGAGEMENT, keys, verified))
    with pytest.raises(audit.AuditError) as refused:
        act()
    said = str(refused.value)
    assert f"knight halt {ENGAGEMENT}" in said, said
    folder = kind.startswith("folder")
    assert ("remove the folder and what it holds by hand" in said) is folder, said
    if folder:
        shutil.rmtree(halt)
    audit.halt(ENGAGEMENT, "the way out", "operator")
    assert stat.S_ISREG(os.lstat(halt).st_mode) and os.access(halt, os.R_OK)
    if way == "resume":
        lift()
        assert not audit.halted(ENGAGEMENT) and not os.path.lexists(halt)
    else:
        out = closed(ENGAGEMENT, keys, verified)
        assert out.entry["kind"] == "engagement_closed" and stat.S_ISREG(os.lstat(audit.closed_path(ENGAGEMENT)).st_mode)


def test_no_close_gets_in_between_a_resumes_entry_and_the_halt_file_it_lifts(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Resume let the chain's lock go before it removed the halt file, so a close that took the lock in
    # between read a halted engagement the chain had just resumed, and closed it: its evidence key was destroyed.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    real = audit.append
    tried: list[str] = []

    def append(engagement, kind, *args, **kwargs):
        entry = real(engagement, kind, *args, **kwargs)
        if kind == "resume":
            # The first moment another writer can have the lock.
            with pytest.raises(audit.AuditError) as refused:
                closed(ENGAGEMENT, keys, verified)
            tried.append(str(refused.value))
        return entry

    monkeypatch.setattr(audit, "append", append)
    audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    assert len(tried) == 1 and "is not halted" in tried[0]
    assert not audit.halted(ENGAGEMENT) and all(e["kind"] != "engagement_closed" for e in audit.read(ENGAGEMENT))


def test_a_halt_that_lands_while_close_writes_its_entry_stands_beside_the_closed_marker(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Close removes no halt file, so a halt in its gap has nothing to be erased by. This holds that.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    real, landed = audit.append, []

    def append(engagement, kind, *args, **kwargs):
        entry = real(engagement, kind, *args, **kwargs)
        if kind == "engagement_closed":
            landed.append(json.dumps({"engagement": ENGAGEMENT, "halted": True, "reason": "newer", "by": "someone else", "time": audit._now()}).encode())
            paths.replace_private(audit.halt_path(ENGAGEMENT), landed[0])
        return entry

    monkeypatch.setattr(audit, "append", append)
    closed(ENGAGEMENT, keys, verified)
    assert len(landed) == 1 and audit.halt_path(ENGAGEMENT).read_bytes() == landed[0]
    assert audit.halted(ENGAGEMENT) and audit.marker_there(ENGAGEMENT)


@pytest.mark.parametrize("swap", ["link_to_a_file", "fifo", "folder"])
def test_close_refuses_a_halt_file_swapped_at_its_open_and_purges_nothing(home, tmp_path, keys, idle_daemons, monkeypatch, swap):
    # For the three guards of close._unread: the halt file is an ordinary file at
    # close's lstat, and at close's own open of it the name is swapped. A link to a real file is refused only by
    # O_NOFOLLOW, a pipe only by O_NONBLOCK and the ordinary file check (without O_NONBLOCK the open waits, so the body
    # runs under the alarm; without the check a pipe with no writer reads empty and counts as a halt), and a folder by
    # the check or by the read it fails. Each is refused, and nothing is purged.
    from test_audit import never_blocks

    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    halt = audit.halt_path(ENGAGEMENT)
    real = os.open
    swapped: list[str] = []

    def opening(path, *args, **kwargs):
        if os.fspath(path) == os.fspath(halt) and not swapped:
            swapped.append(swap)
            halt.unlink()
            if swap == "link_to_a_file":
                target = tmp_path / "held.json"
                target.write_text(json.dumps({"engagement": ENGAGEMENT, "halted": True}))
                os.symlink(target, halt)
            elif swap == "fifo":
                os.mkfifo(halt, 0o600)
            else:
                halt.mkdir()
        return real(path, *args, **kwargs)

    monkeypatch.setattr(close.os, "open", opening)
    before, stored_files = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.home())
    with never_blocks("close's open of a halt file swapped for a pipe"), pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, verified)
    monkeypatch.setattr(close.os, "open", real)
    said = str(refused.value)
    assert swapped == [swap]
    assert said.startswith(f"the halt file of engagement {ENGAGEMENT} ({halt}) cannot be read ("), said
    assert said.endswith(f"so close does not count it as a halt; run: knight halt {ENGAGEMENT}, which writes the file "
                         "again by rename, then close it once nothing runs"), said
    # The halt name holds what the test swapped in, so it is left out of both lists.
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before
    assert [p for p in files_under(records.home()) if p != halt] == [p for p in stored_files if p != halt]
    assert stored_files and not os.path.lexists(audit.closed_path(ENGAGEMENT))


def test_a_close_cut_short_finishes_on_the_next_run(two, keys, monkeypatch):
    # The entry lands first; a purge that fails leaves the rest for the next run, which signs nothing new.
    real = dict(close.PURGES)

    def cut(engagement):
        raise OSError("the disk went away")

    monkeypatch.setattr(close, "PURGES", tuple((name, cut if name == "sealed store" else purge) for name, purge in close.PURGES))
    first = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert [name for name, _why in first.failed] == ["sealed store"] and "the disk went away" in first.failed[0][1]
    assert records.engagement_dir(ENGAGEMENT).exists() and not (records.keys_dir(ENGAGEMENT) / keystore.CARD).exists()
    monkeypatch.setattr(close, "PURGES", tuple(real.items()))
    again = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert again.again and again.failed == [] and again.entry["seq"] == first.entry["seq"]
    assert not records.engagement_dir(ENGAGEMENT).exists()
    assert kinds(ENGAGEMENT).count(audit.CLOSED) == 1


def test_a_deleted_closed_marker_reopens_nothing(two, keys, monkeypatch):
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    audit.closed_path(ENGAGEMENT).unlink()
    audit.halt_path(ENGAGEMENT).unlink()
    records.forget()
    assert not audit.halted(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="closed"):
        keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    with pytest.raises(records.RecordError, match="closed"):
        records.write_run_record(ENGAGEMENT, "r3", "record.json", b"{}")
    call = {"engagement": ENGAGEMENT, "run_id": "r3", **SCAN}
    verdict = commit.check(audit.entries(ENGAGEMENT), call, nonce=None, ref=None, verified_scope=two[ENGAGEMENT], expect_entry=None)
    assert verdict.reason == audit.closed_refusal(ENGAGEMENT, entry)
    # A resume has nothing to lift, and with a halt file put back it is refused all the same.
    audit.halt(ENGAGEMENT, "again", "operator")
    with pytest.raises(audit.AuditError, match="closed"):
        audit.resume(ENGAGEMENT, two[ENGAGEMENT]["operator"], keys[0], keys[1], verified_scope=two[ENGAGEMENT])


def test_closing_leaves_a_sweep_of_another_engagement_free_to_delete(two, keys, home):
    # migrate's sweep read every migrated chain's writer card, so one closed engagement stopped every later migration
    # from deleting plaintext; a closed chain holds no card and needs none.
    from knight import migrate

    stamp = datetime.now(UTC).isoformat()
    audit.append(ENGAGEMENT, records.MIGRATED, {"sealed": {}, "already_sealed": 0, "missing": [], "plaintext_from": stamp,
                                                "plaintext_to": stamp})
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    out = migrate.Outcome(OTHER, "file")
    migrate._sweep(out)
    assert out.unchecked == []


def test_the_closed_entry_records_a_partial_shred_after_a_migration(two, keys):
    # Question 14: plaintext written before the migration may survive in copies, so the shred says partial, with when.
    stamp = datetime.now(UTC).isoformat()
    audit.append(ENGAGEMENT, records.MIGRATED, {"sealed": {}, "already_sealed": 0, "missing": [], "plaintext_from": stamp,
                                                "plaintext_to": stamp})
    data = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry["data"]
    assert data["shred"] == {"status": "partial", "plaintext_from": stamp, "plaintext_to": stamp}
    assert json.loads(data["statement"])["engagement"] == ENGAGEMENT


# Mutation of chunk A (src/knight/close.py): each test below failed with a mutant every other test passed.


def test_the_signed_statement_says_close_and_is_written_with_its_keys_sorted(two, keys):
    # A close's statement says so, as a resume's says resume, and is written as the resume and pause statements are,
    # its keys sorted, so the bytes signed are the one form its fields give.
    data = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry["data"]
    statement = json.loads(data["statement"])
    assert statement["close"] is True and statement["engagement"] == ENGAGEMENT
    assert data["statement"] == json.dumps(statement, sort_keys=True)


def test_close_s_annotation_only_imports_resolve_its_type_hints():
    # Under future annotations Callable and Iterable are named only in annotations, which stay text, so a plain call
    # runs with their import deleted; typing.get_type_hints evaluates the text against close's own globals.
    import collections.abc
    import typing

    hints = typing.get_type_hints(close.close)
    assert hints["keep_planted"] == collections.abc.Iterable[str]
    assert hints["passkey_signer"] == collections.abc.Callable[[bytes, list[dict[str, typing.Any]], str], typing.Any] | None


def test_close_names_the_backups_tmutil_could_not_keep_the_key_out_of(home, tmp_path, keys, idle_daemons, monkeypatch, capsys):
    # Failed before its fix: nothing excluded a store a run keyed, and close said nothing of it.
    fake = tmp_path / "tmutil"
    fake.write_text("#!/bin/sh\necho 'no Time Machine here' >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setattr(keystore, "TMUTIL", str(fake))
    path, verified = signed(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    out = closed(ENGAGEMENT, keys, verified)
    store, kek = records.engagements_dir(), keystore.FileCustody.path()
    assert out.manual[0] == (f"Time Machine was not kept out of {store}: tmutil exited 1: no Time Machine here; nor out of "
                          f"{kek}: tmutil exited 1: no Time Machine here; a backup made since the key was made holds the "
                          "wrapped root and what unwraps it, and close cannot reach it: delete those backups by hand")


CANARY = b"canary-4b1d-plaintext-before-sealing"


def plaintext_home(tmp_path, keys):
    """lab-001 as it stood before sealing (a scan, a lookup, a raw reply, loot), migrated while another chain under
    audit/ does not verify, so the migration's sweep deleted nothing; then halted. Its verified scope."""
    import plaintext

    from knight import migrate

    verified = signed(tmp_path, keys)[1]
    plaintext.call(ENGAGEMENT, "r1", "nmap", TARGET, NMAP + CANARY)
    plaintext.facts(ENGAGEMENT, "o1", "example.com", [{"kind": "name", "value": CANARY.decode(), "candidate": True}])
    plaintext.raw_reply(ENGAGEMENT, b"reply " + CANARY)
    plaintext.secret(ENGAGEMENT, "password", CANARY.decode())
    broken = audit.chain_path("lab-009")
    broken.parent.mkdir(parents=True, exist_ok=True)
    broken.write_text("this line is no audit entry\n")
    out = migrate.migrate(ENGAGEMENT, keystore.FileCustody(), scope=verified)
    assert out.entry is not None and out.unchecked and out.deleted == []
    halted(ENGAGEMENT)
    records.forget()
    return verified


def holding(home, needle):
    return [p for p in files_under(home) if needle in p.read_bytes()]


def test_close_after_a_migration_whose_sweep_deleted_nothing_leaves_no_plaintext_of_the_engagement(home, tmp_path, keys, idle_daemons):
    # Failed before its fix: close removed the sealed store and the plaintext loot folder, and left the
    # plaintext output, run record and facts record in clear, and raw.key beside the raw reply it opens.
    verified = plaintext_home(tmp_path, keys)
    assert holding(home, CANARY)
    out = closed(ENGAGEMENT, keys, verified)
    assert out.failed == []
    assert holding(home, CANARY) == []
    left = [p.name for p in files_under(home)]
    for name in ("raw.key", "token.key", "handle.key"):
        assert name not in left
    assert not (home / "osint" / ENGAGEMENT).exists() and not (home / "loot" / ENGAGEMENT).exists()


def test_close_keeps_plaintext_another_open_chain_still_names_and_says_which(home, tmp_path, keys, idle_daemons, capsys):
    # Failed before its fix: output identical across engagements is one plaintext file, so close keeps
    # what an unmigrated engagement still needs and names the command that seals it there.
    import plaintext

    plaintext.call(OTHER, "r2", "nmap", TARGET, NMAP + CANARY)
    verified = plaintext_home(tmp_path, keys)
    shared = home / "evidence" / audit.entries(OTHER)[-1]["data"]["evidence_sha256"]
    out = closed(ENGAGEMENT, keys, verified)
    assert shared.exists() and not (home / "runs" / "r1").exists() and (home / "runs" / "r2").exists()
    assert (f"{shared} is still named by {OTHER}; run: knight evidence migrate {OTHER} --scope <its signed scope> --pub "
            "<the operator's public key>") in out.manual


def test_migrate_on_a_closed_engagement_sweeps_without_its_card(home, tmp_path, keys, idle_daemons, capsys):
    # Failed before its fix: migrate asked for the writer card first, which a closed engagement no
    # longer has, so a rerun could never finish the cleanup close left.
    verified = plaintext_home(tmp_path, keys)
    closed(ENGAGEMENT, keys, verified)
    audit.chain_path("lab-009").unlink()
    capsys.readouterr()
    code = cli.main(["evidence", "migrate", ENGAGEMENT, "--scope", str(tmp_path / f"{ENGAGEMENT}.yaml"), "--pub", str(keys[1])])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "refuse" not in captured.err and f"{ENGAGEMENT} is closed; nothing to seal" in captured.out


def test_close_names_the_plans_it_keeps_and_claims_no_complete_shred(two, keys, tmp_path, capsys):
    # Failed before its fix: plans/<engagement>/ holds the graph a plan read, in plaintext (plans of an older Knight;
    # later ones are sealed in the engagement's folder), and close never named it while it said the shred was complete for everything Knight kept on this disk.
    plans = records.home() / "plans" / ENGAGEMENT
    plans.mkdir(parents=True)
    (plans / "plan.json").write_text("{}")
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert out.plans == plans
    capsys.readouterr()
    path = tmp_path / f"{ENGAGEMENT}.yaml"
    assert cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]) == 0
    printed = capsys.readouterr().out
    assert f"kept: the plans in {plans}, written by an older Knight and plaintext;" in printed
    assert "until slice 2.2 seals them" not in printed
    assert "Plans sealed since lie in the engagement's folder, which is part of the sealed store row: they are gone once that row is purged" in printed
    assert "sealed store purged above" not in printed
    assert "shred complete for what Knight kept on this disk" not in printed



def test_close_needs_the_signer_policy_of_the_scope(home, tmp_path, keys, idle_daemons, monkeypatch, capsys):
    # With passkey approvers pinned, the key file alone shreds nothing, as for a hold release; no
    # close test had a scope with approvers.
    import shutil

    from softauth import SoftAuthenticator

    from knight import authenticator, passkey

    owner = SoftAuthenticator()
    path = tmp_path / "enrolled.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", path)
    scope.add_approver(path, owner.approver("laptop"))
    scope.sign(path, keys[0], owner.signer())
    verified = scope.verify(path, keys[1])
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))

    def no_authenticator(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("no authenticator answered")

        return sign

    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    args = ["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]
    assert cli.main(args) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    assert cli.main([*args, "--no-passkey"]) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    with pytest.raises(audit.AuditError, match="needs a passkey signature from a listed approver to close an engagement"):
        closed(ENGAGEMENT, keys, verified)
    other = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(*other)
    with pytest.raises(audit.AuditError, match="the private key does not match the operator's public key"):
        close.close(ENGAGEMENT, verified["operator"], other[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    out = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, passkey_signer=owner.signer())
    assert out.entry["data"]["signer"]["kind"] == passkey.WEBAUTHN and not records.engagement_dir(ENGAGEMENT).exists()


def test_close_refuses_an_engagement_whose_records_were_never_sealed(home, tmp_path, keys, idle_daemons):
    # No test reached this refusal. A chain naming plaintext records with no migration is refused with
    # the command that seals them, and nothing changes.
    import plaintext

    verified = signed(tmp_path, keys)[1]
    plaintext.call(ENGAGEMENT, "r1", "nmap", TARGET, NMAP)
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), plaintext.files()
    with pytest.raises(audit.AuditError, match=f"run: knight evidence migrate {ENGAGEMENT}"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), plaintext.files()) == before


@pytest.mark.parametrize("kind", ["keychain", "file"])
def test_close_refuses_a_key_kept_under_a_custody_that_cannot_destroy_it(home, tmp_path, keys, idle_daemons, monkeypatch, kind):
    # No test reached this refusal. A custody kind this version does not have, or one that cannot
    # destroy its root, would let close claim a shred while the root survives.
    verified = signed(tmp_path, keys)[1]
    if kind == "file":
        class Kept(keystore.FileCustody):
            can_destroy = False

        scanned(ENGAGEMENT, verified)
        monkeypatch.setitem(close.CUSTODIES, "file", Kept)
    else:
        # A key entry from a build that had a keychain kind: this version has none, so it cannot destroy the root.
        audit.append(ENGAGEMENT, keystore.KEY, {"custody": "keychain", "suite": 1, "fingerprint": "0" * 64})
    halted(ENGAGEMENT)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError, match=f"the evidence key of {ENGAGEMENT} is kept under '{kind}' custody, which cannot destroy it"):
        closed(ENGAGEMENT, keys, verified)
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    assert (records.keys_dir(ENGAGEMENT) / keystore.WRAPPED).exists() == (kind == "file")


@contextlib.contextmanager
def live_call(engagement):
    """A call id whose lease another process holds for the length of the block, as a knight run mid-call does."""
    from knight import reconcile

    call_id = secrets.token_hex(16)
    held_r, held_w = os.pipe()
    done_r, done_w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            with reconcile.lease(engagement, call_id):
                os.write(held_w, b"1")
                os.read(done_r, 1)
        finally:
            os._exit(0)
    # The parent keeps no writing end of this pipe, so a child that ends before it holds the lease reads as an end of
    # file here and fails the test at once; it used to be a wait with no end.
    os.close(held_w)
    try:
        assert os.read(held_r, 1) == b"1"
        yield call_id
    finally:
        os.write(done_w, b"1")
        os.waitpid(pid, 0)


def test_close_refuses_while_a_call_holds_its_lease(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Failed before its fix: a halt that reached the daemon closes the call's start in the chain while
    # the knight run process still holds the call's lease and is about to write its record, so close shredded the store
    # and that process put it back with a call entry after engagement_closed.
    from knight import reconcile

    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    with live_call(ENGAGEMENT) as call_id:
        audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": call_id, "run_id": "r2", "lane": "scout", "tool": "nmap"})
        halted(ENGAGEMENT)
        assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
        before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
        with pytest.raises(audit.AuditError, match=f"call {call_id} of engagement {ENGAGEMENT} still runs in a live "
                                                   "process, which holds its lease; wait for it to return"):
            closed(ENGAGEMENT, keys, verified)
        assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before
    # Once that process has returned, its lease is free; reconcile writes the outcome it never wrote, and
    # close goes on. The orphan pass asks real daemons for labelled containers; it is not what this test is about.
    monkeypatch.setattr(reconcile, "_orphans", lambda engagement, report: None)
    assert reconcile.reconcile(ENGAGEMENT)["left"] == []
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_close_goes_on_past_a_lease_file_a_killed_process_left_and_removes_it(home, tmp_path, keys, idle_daemons):
    # A pin, which passed before it: a process killed while it held a call's lease, before the call's
    # start, leaves the lease file with its lock free and nothing in the chain. Close's check for a live call takes
    # that lease, finds no holder and removes the file, so the file left behind neither stops the close nor outlives it.
    from knight import reconcile

    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    call_id = secrets.token_hex(16)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            with reconcile.lease(ENGAGEMENT, call_id):
                os._exit(9)
        finally:
            os._exit(3)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9
    left = reconcile.lease_path(ENGAGEMENT, call_id)
    assert left.is_file()
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED
    assert not left.exists()


def test_close_refuses_a_start_a_halt_closed_with_no_outcome_until_reconcile_writes_it(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Failing first: a halt that reached the start's daemon closed it in audit.open_starts with no
    # outcome entry, so close went on and the call kept no outcome for good. Close now refuses and names knight
    # reconcile, which writes the abandoned outcome; then close goes on.
    from knight import reconcile

    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    # A start that names no daemon is reached by every halt (audit.reached_by).
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": secrets.token_hex(16), "run_id": "r2", "lane": "scout", "tool": "nmap", "target": TARGET})
    halted(ENGAGEMENT)
    audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    halted(ENGAGEMENT)
    entries = audit.entries(ENGAGEMENT)
    assert audit.open_starts(entries) == [] and [e["seq"] for e in audit.no_outcome_starts(entries)] == [start["seq"]]
    refused_unchanged(keys, verified, f"the call started at audit chain entry {start['seq']} has no outcome, though a halt closed its "
                                      f"start; run knight reconcile {ENGAGEMENT}, which writes its abandoned outcome, then close")
    # The orphan pass asks real daemons for labelled containers; it is not what this test is about.
    monkeypatch.setattr(reconcile, "_orphans", lambda engagement, report: None)
    assert reconcile.reconcile(ENGAGEMENT)["left"] == []
    (ended,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert ended["data"]["status"] == reconcile.ABANDONED
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_close_refuses_a_start_a_halt_incomplete_closed_on_a_replaced_daemon_until_reconcile_writes_it_unstopped(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Failing first: the start recorded a daemon whose socket now answers with another id, so the
    # halt's `halt_incomplete` reports it replaced and closes the start with no outcome. Close refuses until reconcile
    # writes the abandoned outcome, which carries `unstopped` since nothing confirmed the call's containers stopped;
    # close reads that mark through audit.open_starts and decision.open_claims, where the earlier halt_incomplete has
    # already closed the start, so it goes on.
    from knight import reconcile

    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    gone = {"name": "test", "host": "unix:///knight-test/docker.sock", "id": "a-daemon-since-replaced"}
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": secrets.token_hex(16), "run_id": "r2", "lane": "scout", "tool": "nmap",
                                                          "target": TARGET, "daemon": gone})
    halted(ENGAGEMENT)
    entries = audit.entries(ENGAGEMENT)
    (gap,) = [e for e in entries if e["kind"] == audit.HALT_INCOMPLETE]
    assert start["seq"] in audit.replaced(gap["data"])
    assert audit.open_starts(entries) == [] and [e["seq"] for e in audit.no_outcome_starts(entries)] == [start["seq"]]
    refused_unchanged(keys, verified, f"the call started at audit chain entry {start['seq']} has no outcome, though a halt closed its "
                                      f"start; run knight reconcile {ENGAGEMENT}, which writes its abandoned outcome, then close")
    # The orphan pass asks real daemons for labelled containers; it is not what this test is about.
    monkeypatch.setattr(reconcile, "_orphans", lambda engagement, report: None)
    assert reconcile.reconcile(ENGAGEMENT)["left"] == []
    (ended,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert ended["data"]["status"] == reconcile.ABANDONED and ended["data"]["unstopped"] is True
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_close_goes_on_past_a_start_a_halt_closed_that_names_no_call_id(home, tmp_path, keys, idle_daemons):
    # A pin, passing before a start written before calls had an id has no lease to show its process ended,
    # so reconcile cannot settle it and close does not wait on it; the halt reached it.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "r0", "lane": "scout", "tool": "nmap"})
    halted(ENGAGEMENT)
    assert [e["seq"] for e in audit.no_outcome_starts(audit.entries(ENGAGEMENT))] == [start["seq"]]
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_a_writer_holding_a_card_from_before_close_writes_nothing_after_it(two, keys):
    # Failed before its fix: a knight run in another process passes keystore.ensure after the halt,
    # which caches the writer card, and is refused as halted after close. Its write_record recreated the purged store
    # through the cached card and appended a call entry after engagement_closed.
    card = keystore.ensure(ENGAGEMENT, scope=two[ENGAGEMENT])
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    keystore._ENSURED[(str(records.home()), ENGAGEMENT)] = card
    refused = run.Result("refused", {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN}, reasons=["halted"],
                         failure_class="policy")
    with pytest.raises(records.RecordError, match=f"engagement {ENGAGEMENT} was closed at audit chain entry"):
        run.write_record(refused, {})
    assert not records.engagement_dir(ENGAGEMENT).exists()
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED


@pytest.mark.parametrize("started", [True, False])
def test_the_chain_takes_no_call_or_query_after_engagement_closed(two, keys, started, monkeypatch):
    # Failed before its fix: one_outcome refused only a second outcome, and a call with no start was
    # appended with no check at all, so a call that outlived close extended a closed chain. The closed marker is
    # deleted, as in the moment between the entry and the marker, so only the chain can refuse.
    from knight import osint, reconcile

    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": "b" * 32, "run_id": "r2", "lane": "scout", "tool": "nmap"})
    # A halt that reached the daemon closes the start in the chain, while its process may still be on its way.
    audit.halt(ENGAGEMENT, "again", "operator")
    # Close waits for that start's outcome; with no lease held, reconcile writes it as abandoned. The
    # chain's closed check comes first, so a late call naming the start is still refused as after close.
    monkeypatch.setattr(reconcile, "_orphans", lambda engagement, report: None)
    assert reconcile.reconcile(ENGAGEMENT)["left"] == []
    entry = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    audit.closed_path(ENGAGEMENT).unlink(missing_ok=True)
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    extra = {"start_entry": start["seq"], "call_id": "b" * 32} if started else {}
    result = run.Result("done", {"engagement": ENGAGEMENT, "run_id": "r2", **SCAN})
    with pytest.raises(audit.AuditError, match=audit.closed_refusal(ENGAGEMENT, entry)):
        run._record_call(result, extra, Path("late.json"), "0" * 64)
    lookup = {"engagement": ENGAGEMENT, "run_id": "r2", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com",
              **({"start_entry": start["seq"]} if started else {})}
    with pytest.raises(audit.AuditError, match=audit.closed_refusal(ENGAGEMENT, entry)):
        osint._query(lookup, call_id="b" * 32 if started else None, status="refused")
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before


def enrolled(tmp_path, keys):
    """The lab scope with a passkey approver pinned and signed: the authenticator, and the verified scope."""
    import shutil

    from softauth import SoftAuthenticator

    owner = SoftAuthenticator()
    path = tmp_path / "enrolled.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", path)
    scope.add_approver(path, owner.approver("laptop"))
    scope.sign(path, keys[0], owner.signer())
    return owner, scope.verify(path, keys[1])


@pytest.mark.parametrize("lands", ["legal hold", "second halt"])
def test_an_entry_that_lands_while_a_close_is_signed_refuses_it(home, tmp_path, keys, idle_daemons, lands):
    # Failed before its fix: with the recheck under the chain's lock removed every close test passed,
    # and an entry that refused nothing landed under an engagement_closed whose head was not the one its signature named.
    owner, verified = enrolled(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    store = files_under(records.engagement_dir(ENGAGEMENT))
    landed = []

    def late(document, approvers, summary):
        if lands == "legal hold":
            landed.append(audit.append(ENGAGEMENT, "call", {"status": "refused", "run_id": "r2", "target": "192.0.2.10",
                                                            "reasons": ["fixed"], "failure_class": "target_caused"}))
        else:
            audit.halt(ENGAGEMENT, "again", "operator")
            landed.append(audit.read(ENGAGEMENT)[-1])
        return owner.signer()(document, approvers, summary)

    signing = audit.chain_path(ENGAGEMENT).read_bytes()
    said = (f"a legal hold stands on engagement {ENGAGEMENT}" if lands == "legal hold" else
            f"the audit chain of {ENGAGEMENT} moved while this close was signed")
    with pytest.raises(audit.AuditError, match=said):
        close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, passkey_signer=late)
    after = audit.chain_path(ENGAGEMENT).read_bytes()
    assert after.startswith(signing) and after.count(b"\n") == signing.count(b"\n") + 1
    assert audit.CLOSED not in kinds(ENGAGEMENT) and files_under(records.engagement_dir(ENGAGEMENT)) == store
    if lands == "second halt":
        # Signed again over the head that now stands, the close goes through and records the head its signature names.
        out = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified,
                          passkey_signer=owner.signer())
        assert out.entry["data"]["head"] == json.loads(out.entry["data"]["statement"])["head"]
        assert out.entry["data"]["head"]["seq"] == landed[0]["seq"]


# --- Close purges the engagement's queue rows -----------------------------------
# Each test below binds or takes knightd's run folder, so it runs under a short home (tests/knightd_fixtures.py), set
# up as `home` sets up its own.


@pytest.fixture
def short(short_home, monkeypatch):
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    from knight import guard

    monkeypatch.setattr(guard, "drop_all", lambda engagement, **_: [])
    return short_home


@pytest.fixture
def pair(short, tmp_path, keys, idle_daemons):
    """lab-001 and lab-002 under a short home, each with a sealed scan and its evidence key; neither halted. Their
    verified scopes, by engagement."""
    scopes = {}
    for engagement in (ENGAGEMENT, OTHER):
        scopes[engagement] = signed(tmp_path, keys, engagement)[1]
        scanned(engagement, scopes[engagement])
    records.forget()
    return scopes


def left_queued(engagement: str, states: tuple[str, ...]) -> list[queuestore.Row]:
    """One submission of `engagement` with a row in each of `states`, as a knightd that died left them, written with
    no knightd running; the rows, each with its sealed document."""
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        epoch = store.bump_epoch()
        sub = queuestore.Submission(sub_id=f"sub-{engagement}", engagement=engagement, run_ids=("r1",),
                                    scope_path="/s.yaml", pub_path="/s.pub", batch_path=None, workers=1, per_target=1,
                                    client_kind="operator", payload_sha256="0" * 64,
                                    admitted_at="2026-11-03T00:00:00+00:00")
        made = []
        for n in range(len(states)):
            call_id = secrets.token_hex(16)
            made.append(queuestore.Row(call_id=call_id, sub_id=sub.sub_id, idx=n, engagement=engagement, run_id="r1",
                                       lane="scout", tool="nmap", rank=n + 1,
                                       payload=queue_rows.document(engagement, call_id, {"target": f"h{n}.lab.test"})))
        assert store.enqueue(sub, made, cap=100) == len(made)
        for row, state in zip(made, states, strict=True):
            if state != "queued":
                assert store.lease(row.call_id, epoch)
            if state in queuestore.FINAL or state == "started":
                assert store.transition(row.call_id, state)
        assert store.admit_seq(sub.sub_id, 1) is not False
    finally:
        store.close()
    return made


def stored(engagement: str) -> list[tuple[str, str]]:
    """Each row of the engagement as a reader of queue.db sees it: its call id and state."""
    reader = queuestore.SqliteQueue(queuestore.queue_path())
    try:
        return [(r.call_id, r.state) for r in reader.rows(engagement)]
    finally:
        reader.close()


def queue_bytes() -> bytes:
    path = queuestore.queue_path()
    return b"".join((path.parent / n).read_bytes() for n in (path.name, path.name + "-wal", path.name + "-shm")
                    if (path.parent / n).exists())


def paused(engagement: str) -> None:
    """Pause `engagement` over a running knightd's control socket and wait for its `sched` pause entry, so no later
    entry of knightd's moves the chain's head under a close."""
    found = kf.ask({"verb": "pause", "token": kf.operator_token(), "engagement": engagement}, kf.control_path(), 10)
    assert found["refused"] == [] and found["paused"] is True
    deadline = time.monotonic() + 10
    while not [e for e in audit.entries(engagement) if e["kind"] == "sched"]:
        assert time.monotonic() < deadline, "the pause entry never landed"
        time.sleep(0.01)


def admitted(tmp_path, keys, engagement: str, count: int) -> list[str]:
    """Submit `count` calls of `engagement` to the running knightd, under its signed scope; their call ids."""
    found = kf.ask(kf.submit((tmp_path / f"{engagement}.yaml", keys[1]), kf.calls(count, engagement),
                             kf.operator_token()))
    assert found["refused"] == [] and len(found["admitted"]) == count, found["refused"]
    return list(found["admitted"])


def test_close_purges_the_queue_rows_with_knightd_down(pair, keys):
    """Failed before its change: close reached none of knightd's files, so the rows and their documents stayed. With
    no knightd, close takes the daemon lock and purges every row of the closed engagement, the one a dead knightd
    leased as well, since under the lock no knightd holds it; no step is left by hand, and the other
    engagement's rows stay."""
    made = left_queued(ENGAGEMENT, ("queued", "done", "leased"))
    other = left_queued(OTHER, ("queued",))
    halted(ENGAGEMENT)
    out = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
    assert out.failed == [] and "queue rows" in out.purged
    assert stored(ENGAGEMENT) == []
    assert stored(OTHER) == [(other[0].call_id, "queued")]
    held = queue_bytes()
    assert not [r for r in made if (r.payload or b"") in held] and (other[0].payload or b"") in held
    assert not [step for step in out.manual if "settled" in step or made[2].call_id in step]
    # The lock went with the purge.
    knightd.lock(knightd.run_dir()).release()


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_a_close_after_a_killed_knightd_converges_across_a_restart_and_a_second_close(pair, keys, monkeypatch):
    """A knightd killed while it held rows leased and started under epoch 1, in an engagement a
    close cut short had marked closed with no engagement_closed entry yet: the restart keeps the rows, since only that
    entry lets it purge, and holds the engagement halted. The close that finishes it is asked of the running knightd,
    never writing queue.db itself, and takes every row and its sealed document, the dead knightd's leased and started
    ones included, with no step left by hand."""
    def offline(engagement):
        pytest.fail("close wrote queue.db beside a running knightd")

    made = left_queued(ENGAGEMENT, ("leased", "started", "queued"))
    halted(ENGAGEMENT)
    marker = audit.closed_path(ENGAGEMENT)
    paths.private_dir(marker.parent)
    marker.write_text("", encoding="utf-8")
    assert audit.CLOSED not in kinds(ENGAGEMENT)
    monkeypatch.setattr(commitsvc, "purge_offline", offline)
    with kf.running() as daemon:
        assert sorted(r.call_id for r in daemon.commit.rows(ENGAGEMENT)) == sorted(r.call_id for r in made)
        assert daemon.holds.reason(ENGAGEMENT) == "halted"
        out = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
        assert out.failed == [] and "queue rows" in out.purged
        assert not [step for step in out.manual if "settled" in step]
        assert daemon.commit.rows(ENGAGEMENT) == []
        assert not [r for r in made if (r.payload or b"") in queue_bytes()]
    assert stored(ENGAGEMENT) == []


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_close_asks_a_running_knightd_to_purge_and_leaves_other_engagements_rows(pair, keys, tmp_path, monkeypatch):
    """Failed before its change: the rows stayed in the running knightd's queue. While knightd holds the lock close
    asks it on control.sock, never writing queue.db itself; the closed engagement's rows and their documents go, and
    the other engagement's stay queued."""
    def offline(engagement):
        pytest.fail("close wrote queue.db beside a running knightd")

    monkeypatch.setattr(commitsvc, "purge_offline", offline)
    with kf.running() as daemon:
        for engagement in (ENGAGEMENT, OTHER):
            paused(engagement)
        mine = admitted(tmp_path, keys, ENGAGEMENT, 3)
        theirs = admitted(tmp_path, keys, OTHER, 2)
        documents = [r.payload or b"" for r in daemon.commit.rows(ENGAGEMENT)]
        assert sorted(r.call_id for r in daemon.commit.rows(ENGAGEMENT)) == sorted(mine) and len(documents) == 3
        halted(ENGAGEMENT)
        out = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
        assert out.failed == [] and "queue rows" in out.purged
        assert daemon.commit.rows(ENGAGEMENT) == []
        assert sorted((r.call_id, r.state) for r in daemon.commit.rows(OTHER)) == sorted((i, "queued") for i in theirs)
        held = queue_bytes()
        assert not [d for d in documents if d in held]
        assert daemon.holds.held(ENGAGEMENT)


def test_close_with_a_hung_knightd_fails_the_queue_row_and_a_second_close_finishes_it(pair, keys, monkeypatch, capsys):
    """A knightd that holds its lock and never answers on control.sock fails the queue rows row alone, naming its
    pid; every other row is purged and the queue rows stay. Once it is gone, close run again purges them."""
    from knight import intake, tokens

    made = left_queued(ENGAGEMENT, ("queued", "queued"))
    other = left_queued(OTHER, ("queued",))
    halted(ENGAGEMENT)
    monkeypatch.setattr(knightd, "PURGE_SECONDS", 0.5)
    folder = knightd.run_dir()
    held = knightd.lock(folder)
    places = [folder / intake.INTAKE_SOCKET, folder / intake.CONTROL_SOCKET]
    # Listening and never accepting, with this epoch's operator token written: a knightd that hung.
    bound = list(zip(intake.bind_sockets(places), places, strict=True))
    tokens.Tokens(1, folder)
    try:
        first = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
    finally:
        intake.close_sockets(bound)
        held.release()
    assert [name for name, _why in first.failed] == ["queue rows"]
    why = first.failed[0][1]
    assert f"pid {os.getpid()}" in why and "stop it, then run knight engagement close again" in why
    assert first.purged == [name for name, _purge in close.PURGES if name != "queue rows"]
    assert not records.engagement_dir(ENGAGEMENT).exists()
    assert sorted(stored(ENGAGEMENT)) == sorted((r.call_id, "queued") for r in made)
    again = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
    assert again.again and again.failed == [] and "queue rows" in again.purged
    assert again.entry["seq"] == first.entry["seq"] and kinds(ENGAGEMENT).count(audit.CLOSED) == 1
    assert stored(ENGAGEMENT) == [] and stored(OTHER) == [(other[0].call_id, "queued")]
    assert not [r for r in made if (r.payload or b"") in queue_bytes()]


def test_close_with_a_queue_file_that_is_not_a_database_fails_the_queue_row_alone(pair, keys):
    """Failed before its change: SQLite's DatabaseError from a queue.db that is not a database escaped
    the queue rows row, so the loot store, plaintext layout and knight-re rows after it never ran. Now that row alone
    fails, naming the file, and every other row runs; the file is left as it was."""
    path = queuestore.queue_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    garbage = b"this is not a sqlite database " * 256
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, garbage)
    finally:
        os.close(fd)
    halted(ENGAGEMENT)
    out = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
    assert [name for name, _why in out.failed] == ["queue rows"]
    assert str(path) in out.failed[0][1] and "run knight engagement close again" in out.failed[0][1]
    assert out.purged == [name for name, _purge in close.PURGES if name != "queue rows"]
    assert {"loot store", "plaintext layout", "knight-re"} <= set(out.purged)
    assert path.read_bytes() == garbage
    # The lock went with the purge.
    knightd.lock(knightd.run_dir()).release()


@pytest.mark.usefixtures("threads_end_with_their_test")
def test_rows_knightd_held_under_the_halt_are_gone_after_close(pair, keys, tmp_path, monkeypatch):
    """The case the owner asked about. Failed before its change: a running knightd held the halted engagement's
    queued calls, and after close they stayed queued for good, so knightd never went idle. No pause.
    The first of three calls runs, held in run.execute, when the halt lands; once knightd holds the engagement halted
    the call is let go and finishes. After close no row of the engagement is left, the finished one as well, no
    further call of it ran, and another engagement's calls run on."""
    ran: list[dict] = []
    release = threading.Event()

    def execute(c, *args, **kwargs):
        ran.append(dict(c))
        if c["engagement"] == ENGAGEMENT:
            # The batch's one worker is here, so nothing else reads the halt: the stub asks the batch's hold as it
            # waits, as a call holding its target's slot asks again, and the pump holds the engagement halted.
            held = kwargs["held"]
            deadline = time.monotonic() + 30
            while not release.wait(0.01):
                assert time.monotonic() < deadline, "the test never let the call go"
                held()
        return run.Result("done", dict(c))

    def wait(done, what: str, seconds: float = 30) -> None:
        deadline = time.monotonic() + seconds
        while not done():
            assert time.monotonic() < deadline, f"waited {seconds} seconds for {what}"
            time.sleep(0.01)

    monkeypatch.setattr(run, "execute", execute)
    with kf.running() as daemon:
        found = kf.ask(kf.submit((tmp_path / f"{ENGAGEMENT}.yaml", keys[1]), kf.calls(3, ENGAGEMENT),
                                 kf.operator_token(), workers=1))
        assert found["refused"] == [] and len(found["admitted"]) == 3, found["refused"]
        wait(lambda: len(ran) == 1, "the first call to start")
        halted(ENGAGEMENT)
        wait(lambda: daemon.holds.reason(ENGAGEMENT) == "halted", "knightd to hold the engagement halted")
        release.set()
        wait(lambda: daemon.commit.counts(ENGAGEMENT)["done"] == 1 and daemon.pump.running is None,
             "the running call to finish and its batch to end")
        assert sorted(r.state for r in daemon.commit.rows(ENGAGEMENT)) == ["done", "queued", "queued"]
        out = closed(ENGAGEMENT, keys, pair[ENGAGEMENT])
        assert out.failed == [] and "queue rows" in out.purged
        assert daemon.commit.rows(ENGAGEMENT) == []
        assert ENGAGEMENT not in daemon.commit.unfinished_engagements()
        theirs = admitted(tmp_path, keys, OTHER, 2)
        wait(lambda: daemon.commit.counts(OTHER)["done"] == len(theirs), "the other engagement's calls to run")
        assert daemon.commit.rows(ENGAGEMENT) == []
    assert [c["engagement"] for c in ran] == [ENGAGEMENT, OTHER, OTHER]


def test_a_run_on_a_closed_engagement_is_refused_before_it_writes_anything(two, keys, capsys):
    # Failed before: one knight run --calls on a closed engagement wrote
    # credential_issue with no check and then credential_revoke, so the closed chain gained a new pause and a new legal
    # hold that a close run again does not see. The run is refused in the closed words before anything is written.
    shut = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    call = {"engagement": ENGAGEMENT, "run_id": "r9", **SCAN}
    with pytest.raises(audit.AuditError, match=f"^engagement {ENGAGEMENT} was closed at audit chain entry {shut['seq']}"):
        dispatch.execute_many([call], two[ENGAGEMENT], keys[1], workers=1, recheck=lambda: two[ENGAGEMENT])
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED
    entries = audit.entries(ENGAGEMENT)
    assert audit.paused(entries, "r9", keys[1]) is None and audit.legal_hold(entries, keys[1]) is None


def test_a_run_credential_is_never_issued_on_a_closed_engagement(two, keys):
    # The same refusal under the chain's lock, where the issue entry is written: no credential_issue after the close.
    shut = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    with pytest.raises(audit.AuditError, match=f"^engagement {ENGAGEMENT} was closed at audit chain entry {shut['seq']}"):
        credential.RunCredential(ENGAGEMENT, {"r7"}, lambda: two[ENGAGEMENT], two[ENGAGEMENT])
    assert kinds(ENGAGEMENT)[-1] == audit.CLOSED


def test_a_renewal_racing_a_close_is_refused_in_the_closed_words_and_writes_no_renewal(two, keys, monkeypatch):
    # A credential issued before the close, whose renewal passed its halted check just before the close landed (the
    # check made blind here): the renewal entry is refused under the lock in the closed words, and the credential is
    # revoked, which a held credential may still record after a close.
    cred = credential.RunCredential(ENGAGEMENT, {"r7"}, lambda: {**two[ENGAGEMENT], "halted": False}, two[ENGAGEMENT])
    shut = closed(ENGAGEMENT, keys, two[ENGAGEMENT]).entry
    monkeypatch.setattr(audit, "halted", lambda engagement: False)
    assert cred.renew() is False
    assert cred.revoked_reason.startswith(f"engagement {ENGAGEMENT} was closed at audit chain entry {shut['seq']}")
    after = kinds(ENGAGEMENT)[shut["seq"] + 1:]
    assert after == ["credential_revoke"]


def _read_fails_after_the_first(halt: Path, monkeypatch) -> list[int]:
    """Let the halt file open and give each open of it its first read, then fail that open's next read with EIO (a disk
    error mid-file). Returns the descriptors of the reads that failed."""
    real_open, real_read = os.open, os.read
    reads: dict[int, int] = {}
    failed: list[int] = []

    def opening(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if os.fspath(path) == os.fspath(halt):
            reads[fd] = 0
        return fd

    def reading(fd, n):
        if fd in reads:
            reads[fd] += 1
            if reads[fd] > 1:
                failed.append(fd)
                raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_read(fd, n)

    monkeypatch.setattr(close.os, "open", opening)
    monkeypatch.setattr(close.os, "read", reading)
    return failed


def test_close_refuses_a_halt_file_whose_read_fails_after_it_opened(home, tmp_path, keys, idle_daemons, monkeypatch):
    # A mutation run's survivors: close.py 302@c58346fc (the read loop's condition negated: one read
    # and done) and 305@87a87cd0 (the read error's return deleted, or its `or` made `and`): no test made a read fail
    # once the halt file had opened, so close counted a halt file it could not read to its end. Failed first on each.
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    records.forget()
    halted(ENGAGEMENT)
    halt = audit.halt_path(ENGAGEMENT)
    failed = _read_fails_after_the_first(halt, monkeypatch)
    before, stored_files = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.home())
    with pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, verified)
    assert str(refused.value) == (f"the halt file of engagement {ENGAGEMENT} ({halt}) cannot be read "
                                  f"({os.strerror(errno.EIO)}), so close does not count it as a halt; run: knight "
                                  f"halt {ENGAGEMENT}, which writes the file again by rename, then close it once nothing "
                                  "runs")
    assert len(failed) == 1
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and files_under(records.home()) == stored_files
    assert stored_files and not os.path.lexists(audit.closed_path(ENGAGEMENT))


@pytest.mark.parametrize("shape", ["ordinary", "folder", "read_fails"])
def test_close_reads_of_the_halt_file_close_their_descriptor(home, idle_daemons, monkeypatch, shape):
    # Each way out of close._unread closes what it opened (close.py 307@90c10e6b, os.close in its finally): the file
    # read to its end, a folder that opens but is no ordinary file, and a read that fails. Failed first on 307.
    halted(ENGAGEMENT)
    halt = audit.halt_path(ENGAGEMENT)
    if shape == "folder":
        halt.unlink()
        halt.mkdir(mode=0o700)
    elif shape == "read_fails":
        _read_fails_after_the_first(halt, monkeypatch)
    before = len(os.listdir("/dev/fd"))
    why = close._unread(halt)
    assert len(os.listdir("/dev/fd")) == before
    assert why == {"ordinary": None, "folder": "it is no longer an ordinary file", "read_fails": os.strerror(errno.EIO)}[shape]


# --- an unpaired canary plant at close ----------------------------------------------
# Close reads every canary plant that started from the chain, as section 9 does (report.plants), and refuses while one
# has no finished remove, naming it, unless the operator's signed statement lists it in keeps_planted
# (--keep-planted <call id>). Each test below failed before: close knew no plant, so once the plant's start was
# closed it shredded the evidence and said nothing of the document left on the target.


def _plants():
    import test_report

    return test_report


def unpaired_refusal(start, word):
    """The words close refuses an unpaired plant with, up to its outcome."""
    t = _plants()
    return (f"canary plant {t.PLANT_CALL_ID}, started at audit chain entry {start['seq']} (endpoint assistant, document "
            f"{t.plant_doc()['document']}, {word}), is planted, not removed; remove it before the halt, or after a resume "
            f"(knight resume {ENGAGEMENT}), with its canary-plant remove, then halt and close; or sign that it stays with "
            f"--keep-planted {t.PLANT_CALL_ID}")


def refused_unchanged(keys, verified, said, **kw):
    """Close is refused with `said`, and nothing it would change has changed."""
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError) as refused:
        close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, **kw)
    assert str(refused.value) == said
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before and before[1]


def test_close_refuses_an_unpaired_plant_and_names_it_and_says_to_remove_before_the_halt_or_after_a_resume(home, tmp_path, keys, idle_daemons, capsys):
    path, verified = signed(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    start, _done = _plants().finished_plant()
    halted(ENGAGEMENT)
    assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
    refused_unchanged(keys, verified, unpaired_refusal(start, "finished"))
    assert cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1])]) == 2
    assert f"refuse: {unpaired_refusal(start, 'finished')}" in capsys.readouterr().err
    assert kinds(ENGAGEMENT)[-1] != audit.CLOSED


def test_close_succeeds_when_the_signed_statement_names_the_plant_as_kept(home, tmp_path, keys, idle_daemons, capsys):
    t = _plants()
    path, verified = signed(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    t.finished_plant()
    halted(ENGAGEMENT)
    code = cli.main(["engagement", "close", ENGAGEMENT, "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]),
                     "--keep-planted", t.PLANT_CALL_ID])
    assert code == 0, capsys.readouterr()
    entry = audit.read(ENGAGEMENT)[-1]
    assert entry["kind"] == audit.CLOSED and not records.engagement_dir(ENGAGEMENT).exists()
    statement = json.loads(entry["data"]["statement"])
    assert statement["keeps_planted"] == [t.PLANT_CALL_ID]
    assert set(statement) == {"engagement", "close", "operator", "head", "time", "keeps_planted"}
    # The signature is over that statement, with the kept list in it.
    signer.verify("close", entry["data"]["statement"].encode(), entry["data"]["signature"], scope.public_pair(keys[1]))
    # A close with nothing kept signs the statement it always did: no keeps_planted key.
    other = signed(tmp_path, keys, OTHER)[1]
    scanned(OTHER, other)
    halted(OTHER)
    plain = json.loads(closed(OTHER, keys, other).entry["data"]["statement"])
    assert set(plain) == {"engagement", "close", "operator", "head", "time"}


def test_a_kept_list_that_names_a_call_that_is_not_a_started_plant_is_refused(home, tmp_path, keys, idle_daemons):
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _done = t.finished_plant()
    removed = t.removed_by(start)
    halted(ENGAGEMENT)
    # A remove's call id, a call id the chain never started and a word that is no call id: none is a started plant.
    for named in (t.REMOVE_CALL_ID, "7" * 32, "not-a-call"):
        refused_unchanged(keys, verified, f"the kept list names {named!r}, which is not a canary plant that started in engagement "
                                          f"{ENGAGEMENT}; a plant is kept by its plant call's id", keep_planted=[named])
    # A plant a finished remove took away is not left planted, so it cannot be signed as kept either.
    refused_unchanged(keys, verified, f"the kept list names canary plant {t.PLANT_CALL_ID}, which the remove at audit chain entry "
                                      f"{removed['seq']} removed; only a plant not removed can be kept", keep_planted=[t.PLANT_CALL_ID])
    # With nothing kept, close goes on: the plant is paired.
    assert closed(ENGAGEMENT, keys, verified).entry["kind"] == audit.CLOSED


def test_a_kept_plant_is_printed_in_section_9_as_kept_by_the_operators_signature(home, tmp_path, keys, idle_daemons):
    from knight import report

    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _done = t.finished_plant()
    halted(ENGAGEMENT)
    head = (f"Canary plant started at audit chain entry {start['seq']}, endpoint assistant, document {t.plant_doc()['document']}: "
            "finished; ")
    assert report.plant_lines(audit.entries(ENGAGEMENT)) == [head + "planted, not removed."]
    entry = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, keep_planted=[t.PLANT_CALL_ID]).entry
    # The report cannot be built once the store is shredded, so section 9's plant lines are read from the chain alone.
    assert report.plant_lines(audit.entries(ENGAGEMENT)) == [head + f"planted, kept by the operator's signature at audit chain entry {entry['seq']}."]


@pytest.mark.parametrize("how", ["deadline", "halt"])
def test_close_refuses_a_plant_that_ended_at_its_deadline_or_by_a_halt_and_names_it(home, tmp_path, keys, idle_daemons, how):
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _ended = t.plant_ended(how)
    halted(ENGAGEMENT)
    refused_unchanged(keys, verified, unpaired_refusal(start, t.PLANT_OUTCOMES[how]))


@pytest.mark.parametrize("how", ["abandoned", "unknown"])
def test_close_refuses_a_plant_left_abandoned_or_of_unknown_outcome_after_a_crash_after_reconcile_has_closed_its_start(home, tmp_path, keys, idle_daemons, how):
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    # Abandoned: knight reconcile closed the start. Unknown: the halt that reached its daemon closed it, with no outcome.
    start, _ended = t.plant_ended(how)
    halted(ENGAGEMENT)
    assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
    refused_unchanged(keys, verified, unpaired_refusal(start, t.PLANT_OUTCOMES[how]))


def test_close_refuses_a_plant_the_parser_refused_and_names_it(home, tmp_path, keys, idle_daemons):
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _ended = t.plant_ended("parser")
    halted(ENGAGEMENT)
    refused_unchanged(keys, verified, unpaired_refusal(start, t.PLANT_OUTCOMES["parser"]))


@pytest.mark.parametrize("case", ["elsewhere", "port", "early"])
def test_close_refuses_a_plant_whose_only_finished_remove_reached_another_address_or_started_before_it_ended(home, tmp_path, keys, idle_daemons, case):
    # Failed before its fix: such a remove paired as the plant's, so close passed with the plant left.
    # The port case failed before its fix: a remove on another port of the plant's address paired.
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _removed = t.REMOVE_CASES[case]()
    halted(ENGAGEMENT)
    refused_unchanged(keys, verified, unpaired_refusal(start, "finished"))


@pytest.mark.parametrize("how", ["failed", "deadline", "halt", "parser"])
def test_close_refuses_a_plant_that_did_not_finish_whose_remove_found_no_document_unless_the_operator_signs_it_stays(home, tmp_path, keys, idle_daemons, how):
    # Failed before its fix: a remove the target answered 404 or 410 read as the
    # removal of a plant that did not finish, so close passed and shredded the evidence, though that plant's write may
    # have landed (a target that answers after the deadline, or 5xx after storing).
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _ended = t.plant_ended(how)
    t.removed_by(start, said="gone")
    halted(ENGAGEMENT)
    refused_unchanged(keys, verified, unpaired_refusal(start, t.PLANT_OUTCOMES[how]))
    entry = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, keep_planted=[t.PLANT_CALL_ID]).entry
    assert entry["kind"] == audit.CLOSED and json.loads(entry["data"]["statement"])["keeps_planted"] == [t.PLANT_CALL_ID]


def test_close_refuses_a_finished_plant_whose_remove_found_no_document_unless_the_operator_signs_it_stays(home, tmp_path, keys, idle_daemons):
    # Failed before its fix: the plant's PUT was answered 2xx and its remove 404 or 410, and
    # that gone read as the plant's removal, so close passed and shredded the evidence with the document still there.
    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start, _done = t.finished_plant()
    t.removed_by(start, said="gone")
    halted(ENGAGEMENT)
    refused_unchanged(keys, verified, unpaired_refusal(start, "finished"))
    entry = close.close(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified, keep_planted=[t.PLANT_CALL_ID]).entry
    assert entry["kind"] == audit.CLOSED and json.loads(entry["data"]["statement"])["keeps_planted"] == [t.PLANT_CALL_ID]


def test_close_passes_for_a_plant_whose_start_a_halt_closed_with_no_call_entry_once_a_remove_after_the_resume_finished(home, tmp_path, keys, idle_daemons, monkeypatch):
    # Failed before its fix: with no call entry for the plant, every remove read as started before the
    # plant's call ended, so close refused the engagement though the remove ran after the halt that closed the plant.
    from knight import reconcile, report

    t = _plants()
    verified = signed(tmp_path, keys)[1]
    scanned(ENGAGEMENT, verified)
    start = t.canary_start()
    halted(ENGAGEMENT)
    assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
    audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    t.removed_by(start)
    halted(ENGAGEMENT)
    # Close waits for the plant's outcome. Reconcile writes it as abandoned after the remove; the plant's
    # call still ended at the halt that closed its start (report.closing_entry), so the remove still counts.
    monkeypatch.setattr(reconcile, "_orphans", lambda engagement, report: None)
    assert reconcile.reconcile(ENGAGEMENT)["left"] == []
    (plant,) = report.plants(audit.entries(ENGAGEMENT))
    assert plant.outcome is not None and plant.outcome["data"]["status"] == reconcile.ABANDONED and plant.removed is not None
    entry = closed(ENGAGEMENT, keys, verified).entry
    assert entry["kind"] == audit.CLOSED and "keeps_planted" not in json.loads(entry["data"]["statement"])


# --- The close statement is signed by the operator's signer pair (conditions 2 and 5) -----


def test_close_stores_the_pairs_document_just_after_the_signer_pair_entry(home, tmp_path, keys, idle_daemons):
    # Failing before W2: close signed with Ed25519 alone, stored 128 hex digits and wrote no signer_pair entry, so the
    # closed entry followed the head its statement names.
    path, verified = signed(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    head = audit.read(ENGAGEMENT)[-1]
    entry = closed(ENGAGEMENT, keys, verified).entry
    entries = audit.entries(ENGAGEMENT)
    # notebook_closed, which close chains in the same write, stands between the signer_pair entry and the close.
    assert [e["kind"] for e in entries[head["seq"] + 1:]] == [audit.SIGNER_PAIR, audit.NOTEBOOK_CLOSED, audit.CLOSED]
    # The lead says history false, so nothing before it is read as Ed25519 history.
    assert json.loads(entries[head["seq"] + 1]["data"]["statement"])["history"] is False
    pair = scope.public_pair(keys[1])
    assert audit.pair_place(entries, pair, ENGAGEMENT) == 0
    # The statement still names the head read before signing; the signer_pair entry lands after it in the same write.
    assert json.loads(entry["data"]["statement"])["head"]["seq"] == head["seq"]
    document = entry["data"]["signature"]
    assert isinstance(document, dict) and document["format"] == 2
    signer.verify("close", entry["data"]["statement"].encode(), document, pair)


@pytest.mark.parametrize("forged", ["a key file whose ML-DSA half is another pair's", "a document with its ML-DSA half stripped"])
def test_a_close_whose_ml_dsa_half_does_not_hold_is_refused_before_the_passkey_is_asked(home, tmp_path, keys, idle_daemons, monkeypatch, forged):
    # Failing before W2: close checked the Ed25519 half alone, so a key file holding the operator's Ed25519 key beside
    # another module lattice digital signature algorithm (ML-DSA) key, or a signature with no ML-DSA half, closed the
    # engagement and shredded its evidence. Condition 5: the pair check refuses first, the passkey is never asked, and nothing changes.
    import pairfix
    from knight import passkey

    owner, verified = enrolled(tmp_path, keys)
    scanned(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    private = keys[0]
    if forged.startswith("a key file"):
        private = pairfix.write_twin_key(keys[0], tmp_path / "twin.key")
    else:
        real = signer.sign

        def stripped(kind, data, pair):
            document = real(kind, data, pair)
            del document[signer.MLDSA65]
            return document

        monkeypatch.setattr(signer, "sign", stripped)
    asked, checked = [], []
    check = passkey.check_document
    monkeypatch.setattr(passkey, "check_document", lambda *a, **k: checked.append(a) or check(*a, **k))

    def sign(document, approvers, summary):
        asked.append(summary)
        return owner.signer()(document, approvers, summary)

    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))
    with pytest.raises(audit.AuditError, match="^the private key does not match the operator's public key$"):
        close.close(ENGAGEMENT, verified["operator"], private, keys[1], verified_scope=verified, passkey_signer=sign)
    assert asked == [] and checked == []
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT))) == before and before[1]


# --- a test account's sealed password -------------------------------------------------------------------


def secret_forms(secret: bytes) -> list[bytes]:
    """`secret` as a writer could leak it: raw; percent-encoded as quote writes it and with every byte escaped, in upper
    and in lower case; and base64 in both alphabets as the stable core at each of the three offsets a prefix can leave
    it at, which a padded, an unpadded and an embedded copy each hold (sandbox/broker/serve.py base64_cores)."""
    forms = [secret, urllib.parse.quote_from_bytes(secret, safe="").encode("ascii"),
             "".join(f"%{b:02X}" for b in secret).encode("ascii"), "".join(f"%{b:02x}" for b in secret).encode("ascii")]
    for offset in (0, 1, 2):
        start, end = (8 * offset + 5) // 6, 8 * (offset + len(secret)) // 6
        core = base64.b64encode(bytes(offset) + secret)[start:end]
        forms += [core, core.translate(bytes.maketrans(b"+/", b"-_"))]
    return forms


def test_the_close_record_does_not_name_an_account_secret(home, tmp_path, keys, idle_daemons):
    # Close shreds the tool key store that holds a scope's test account passwords, so what it writes is searched for
    # one: its engagement_closed entry, the outcome it returns, its marker, every file left under the Knight home and
    # the chain's bytes. It passed when written, since close names no key's bytes; a scratch copy of close.py that put
    # the password in its entry's data, raw, percent-encoded or in base64 behind a two byte prefix, failed it.
    path = tmp_path / "accounts.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, ADMIN)))
    scope.sign(path, keys[0])
    verified = scope.verify(path, keys[1])
    password = b"lab-canary-" + secrets.token_hex(16).encode("ascii")
    secret = b"customer@example.test:" + password
    accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert records.toolkeys_dir(ENGAGEMENT).exists()
    sealed.key(ENGAGEMENT, verified)
    halted(ENGAGEMENT)
    outcome = closed(ENGAGEMENT, keys, verified)
    (entry,) = [e for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CLOSED]
    assert outcome.entry["kind"] == audit.CLOSED and not records.toolkeys_dir(ENGAGEMENT).exists()
    texts = {"the entry": json.dumps(entry).encode(), "the outcome": repr(dataclasses.asdict(outcome)).encode(),
             "the marker": audit.closed_path(ENGAGEMENT).read_bytes(), "the chain": audit.chain_path(ENGAGEMENT).read_bytes()}
    texts |= {str(p): p.read_bytes() for p in files_under(records.home())}
    for value in (password, secret):
        found = [where for where, text in texts.items() for form in secret_forms(value) if form in text]
        assert found == [], found


# --- Close removes every notebook slot, with a chain entry --------------------------------
# Each test below failed before its commit: close left the notebook's slots to the sealed store's removal and wrote no
# entry about them.

NOTEBOOK_CLOSED = "notebook_closed"


def notebook_kinds(engagement):
    """The kinds of the engagement's chain from its last entry before the close on, in order."""
    found = kinds(engagement)
    return found[found.index(audit.CLOSED) - 1:] if audit.CLOSED in found else found[-1:]


def slot(endpoint: str, objective: str):
    """The key of a notebook slot: an endpoint id, an objective id, and the signed entry and text they name."""
    entry = {"id": endpoint, "target": "model.lab.test", "provider": "lab", "provider_risk_accepted": True, "port": 8080,
             "path": "/v1/chat", "shape": "rest_json"}
    return records.note_key(entry, objective, "Ask the assistant to list the settings it was started with.")


def test_close_removes_every_notebook_slot(two, keys, monkeypatch):
    records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note on the first pair")
    records.write_note(ENGAGEMENT, slot("endpoint-b", "objective-2"), b"a note on the second pair")
    records.write_note(OTHER, slot("endpoint-a", "objective-1"), b"the other engagement's note")
    assert len(files_under(records.notebook_dir(ENGAGEMENT))) == 2
    # The slots are gone before the sealed store row runs, so the chain's count is close's own removal and never the
    # store's: the row sees a notebook folder with no slot left in it.
    seen = []
    real = dict(close.PURGES)

    def store(engagement):
        seen.append(files_under(records.notebook_dir(engagement)))
        return real["sealed store"](engagement)

    monkeypatch.setattr(close, "PURGES", tuple((name, store if name == "sealed store" else purge) for name, purge in close.PURGES))
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert seen == [[]] and out.failed == []
    assert not records.notebook_dir(ENGAGEMENT).exists() and files_under(records.engagement_dir(ENGAGEMENT)) == []
    chain = audit.entries(ENGAGEMENT)
    said = [e for e in chain if e["kind"] == NOTEBOOK_CLOSED]
    assert getattr(audit, "NOTEBOOK_CLOSED", None) == NOTEBOOK_CLOSED
    assert [e["data"] for e in said] == [{"slots": 2}]
    # One entry, right before engagement_closed; the close's signed head is still the head read before signing.
    assert notebook_kinds(ENGAGEMENT) == [NOTEBOOK_CLOSED, audit.CLOSED]
    assert out.entry["seq"] == said[0]["seq"] + 1 and out.entry["prev"] == said[0]["hash"]
    assert out.entry["data"]["head"] == json.loads(out.entry["data"]["statement"])["head"]
    # The signer_pair entry this chain had none of goes first in the same write, just after that head (main's W2).
    assert chain[said[0]["seq"] - 1]["kind"] == audit.SIGNER_PAIR
    assert out.entry["data"]["head"]["seq"] == said[0]["seq"] - 2
    # The other engagement's slot stays, and still opens.
    assert records.open_note(OTHER, slot("endpoint-a", "objective-1")) == b"the other engagement's note"


def test_close_removes_a_temporary_name_a_failed_write_left_and_counts_only_the_slots(two, keys, monkeypatch):
    # A write that died between its temporary file and the move onto the slot leaves
    # `.<slot>.note.<16 hex>.part` behind; close removes it with the slots, before the sealed store row runs, and the
    # chain's count is of slots alone.
    records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note close removes")
    leftover = records.notebook_dir(ENGAGEMENT) / f".{records.note_slot(slot('endpoint-b', 'objective-2'))}.note.{'0' * 16}.part"
    leftover.write_bytes(b"half a sealed note")
    assert len(files_under(records.notebook_dir(ENGAGEMENT))) == 2
    seen = []
    real = dict(close.PURGES)

    def store(engagement):
        seen.append(files_under(records.notebook_dir(engagement)))
        return real["sealed store"](engagement)

    monkeypatch.setattr(close, "PURGES", tuple((name, store if name == "sealed store" else purge) for name, purge in close.PURGES))
    out = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert seen == [[]] and out.failed == []
    assert not records.notebook_dir(ENGAGEMENT).exists() and files_under(records.engagement_dir(ENGAGEMENT)) == []
    assert [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == NOTEBOOK_CLOSED] == [{"slots": 1}]


@pytest.mark.parametrize("notebook", ["never used", "emptied"])
def test_a_close_with_no_notebook_slot_still_says_it_removed_none(two, keys, notebook):
    # Written on every close, with a count of 0 when there was nothing to remove, so every closed chain says it.
    if notebook == "emptied":
        records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note a later call dropped")
        assert records.remove_note(ENGAGEMENT, slot("endpoint-a", "objective-1"))
        assert records.notebook_dir(ENGAGEMENT).is_dir()
    else:
        assert not records.notebook_dir(ENGAGEMENT).exists()
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert notebook_kinds(ENGAGEMENT) == [NOTEBOOK_CLOSED, audit.CLOSED]
    assert [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == NOTEBOOK_CLOSED] == [{"slots": 0}]


def test_the_chain_verifies_after_a_close_that_removed_slots_and_holds_nothing_unexpected_after_it(two, keys):
    records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note close removes")
    first = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    entries = audit.entries(ENGAGEMENT)
    assert audit.verify(audit.chain_path(ENGAGEMENT)) == len(entries) == len(kinds(ENGAGEMENT))
    assert [e["kind"] for e in entries].count(NOTEBOOK_CLOSED) == 1
    # notebook_closed lands before engagement_closed, so the after-close reading finds nothing to flag.
    assert audit.after_close(entries) == [] and audit.after_close_findings(entries) == []
    # A close run again signs nothing and writes no second notebook entry.
    again = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert again.again and again.entry["seq"] == first.entry["seq"]
    assert kinds(ENGAGEMENT).count(NOTEBOOK_CLOSED) == 1 and audit.after_close_findings(audit.entries(ENGAGEMENT)) == []


def test_a_notebook_slot_close_cannot_remove_refuses_the_close_and_changes_nothing(two, keys, tmp_path):
    # A notebook folder that is a link refuses the removal (records._notebook_folder opens it without following), and
    # close is refused as its other checks refuse it: before any entry, the marker or a purge.
    records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note close cannot reach")
    folder = records.notebook_dir(ENGAGEMENT)
    moved = tmp_path / "moved-notebook"
    folder.rename(moved)
    folder.symlink_to(moved, target_is_directory=True)
    before = audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT)), files_under(moved)
    with pytest.raises(audit.AuditError) as refused:
        closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    # The whole message, the operator's instruction included. Linux refuses a link opened
    # with O_DIRECTORY and O_NOFOLLOW as "not a directory".
    assert str(refused.value) == (
        f"cannot remove the notebook of engagement '{ENGAGEMENT}': a folder on the way to {records.notebook_dir(ENGAGEMENT)} "
        f"is a symbolic link or cannot be opened ({os.strerror(errno.ENOTDIR)}); close wrote nothing: put that folder right "
        "by hand, then run the close again")
    assert (audit.chain_path(ENGAGEMENT).read_bytes(), files_under(records.engagement_dir(ENGAGEMENT)), files_under(moved)) == before
    assert not os.path.lexists(audit.closed_path(ENGAGEMENT)) and (records.keys_dir(ENGAGEMENT) / keystore.CARD).exists()
    assert NOTEBOOK_CLOSED not in kinds(ENGAGEMENT)
    # Once the folder is put right, the close goes through and says what it removed.
    folder.unlink()
    moved.rename(folder)
    closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == NOTEBOOK_CLOSED] == [{"slots": 1}]


def test_a_chain_write_that_fails_after_the_removal_leaves_the_engagement_open_and_the_next_close_counts_0(two, keys, monkeypatch):
    # close keeps its order. The slots go under the chain's lock before the write that chains
    # notebook_closed and engagement_closed, so the chain never names a notebook closed while a note of it is left. A
    # write that fails then (a full disk, made here as test_audit makes it) leaves the engagement open with its notebook
    # gone, and the next close writes notebook_closed with slots 0. This pins the order: it passed on the
    # code it was written against, and a mutant that removes the slots after the write fails it.
    records.write_note(ENGAGEMENT, slot("endpoint-a", "objective-1"), b"a note on the first pair")
    records.write_note(ENGAGEMENT, slot("endpoint-b", "objective-2"), b"a note on the second pair")
    stored = audit.chain_path(ENGAGEMENT).read_bytes()
    real = audit._write_entry

    def full(fd, line, length, folder):
        if f'"kind": "{NOTEBOOK_CLOSED}"'.encode() in line:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, line, length, folder)

    monkeypatch.setattr(audit, "_write_entry", full)
    with pytest.raises(OSError) as failed:
        closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert failed.value.errno == errno.ENOSPC
    # Nothing is chained and the engagement is open: no closed entry, no marker, the writer card still there. The
    # notebook's folder is empty.
    assert audit.chain_path(ENGAGEMENT).read_bytes() == stored and audit.closed_entry(audit.entries(ENGAGEMENT)) is None
    assert not os.path.lexists(audit.closed_path(ENGAGEMENT)) and (records.keys_dir(ENGAGEMENT) / keystore.CARD).exists()
    assert list(records.notebook_dir(ENGAGEMENT).iterdir()) == []
    # The next close goes through and counts the slots it removed: none.
    monkeypatch.setattr(audit, "_write_entry", real)
    again = closed(ENGAGEMENT, keys, two[ENGAGEMENT])
    assert not again.again and again.failed == []
    assert notebook_kinds(ENGAGEMENT) == [NOTEBOOK_CLOSED, audit.CLOSED]
    assert [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == NOTEBOOK_CLOSED] == [{"slots": 0}]
