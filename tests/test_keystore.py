"""src/knight/keystore.py: one wrapped root per engagement, its custody and the writer card.

Each test below failed before its fix: there was no keystore.py, so no
engagement had an evidence key, nothing anchored one in the audit chain, and
no custody kind could wrap or destroy one. The keys and passphrases here are
made fresh in each test; the canary is synthetic.
"""

import errno
import fcntl
import hashlib
import json
import os
import re
import resource
import shutil
import sqlite3
import threading
from pathlib import Path
from datetime import datetime

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

import conftest
import queue_rows
import sealed
from knight import audit, decision, evidence, keystore, paths, queuestore, records

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ENGAGEMENT = "keystore-unit-001"
OTHER = "keystore-unit-002"
CANARY = b"KNIGHTCANARY21KEYSTORE"
SELF_OWNED = {"authorization": {"mode": "self_owned"}}
LETTER = {"authorization": {"mode": "letter"}}


def passphrase(value: bytes = b"correct horse battery staple"):
    return keystore.PassphraseCustody(lambda new: value)


def kinds(engagement: str) -> list[str]:
    return [entry["kind"] for entry in audit.entries(engagement)]


def test_a_key_is_made_once_and_its_fingerprint_is_in_the_chain() -> None:
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)

    keys = [entry for entry in audit.entries(ENGAGEMENT) if entry["kind"] == keystore.KEY]
    assert len(keys) == 1
    assert keys[0]["data"]["fingerprint"] == card.fingerprint() == keystore.fingerprint(card.public_key)
    assert keys[0]["data"]["custody"] == "file" and keys[0]["data"]["suite"] == evidence.HYBRID
    assert keystore.writer_card(ENGAGEMENT) == card
    folder = records.keys_dir(ENGAGEMENT)
    assert {p.name for p in folder.iterdir()} == {"root.wrapped", "writer.json"}
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in folder.iterdir())
    # Making the key again is refused, so a second root never replaces the one evidence is sealed to.
    with pytest.raises(keystore.KeystoreError, match="has its evidence key already"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert kinds(ENGAGEMENT).count(keystore.KEY) == 1
    # The entry changes no fact a plan was made from.
    assert keystore.KEY in decision.NO_FACT
    # Each engagement gets a root of its own.
    other = keystore.create(OTHER, keystore.FileCustody(), scope=SELF_OWNED)
    assert other.fingerprint() != card.fingerprint() and other.name_key != card.name_key


def test_the_writer_card_holds_no_key_that_opens_evidence() -> None:
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    data = b"tool output\n" + CANARY
    digest = hashlib.sha256(data).hexdigest()
    blob = evidence.seal(card.public_key, header, data, suite=card.suite)
    raw = (records.keys_dir(ENGAGEMENT) / "writer.json").read_bytes()
    assert CANARY not in raw

    secrets = [card.name_key, card.token_key, card.loot_key, card.public_key.x25519.public_bytes_raw()]
    assert len(set(secrets)) == len(secrets)
    for value in secrets:
        guess = evidence.PrivateKey(x25519=x25519.X25519PrivateKey.from_private_bytes(value[:32]),
                                    mlkem768=mlkem.MLKEM768PrivateKey.from_seed_bytes((value * 2)[:64]))
        with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
            evidence.open_(guess, blob, header, digest)
    # Only the root, unwrapped through custody, opens it.
    with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()) as keys:
        assert keys.card == card
        assert evidence.open_(keys.private_key, blob, header, digest) == data


def test_no_writer_card_value_is_either_half_of_the_private_key() -> None:
    # The test above guessed both halves from one value, so a card value equal to the X25519 private
    # key still failed the hybrid open and passed. Each half is checked on its own here, and against an X25519-only seal.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    sealed.assert_card_opens_nothing(ENGAGEMENT)


def test_a_planted_writer_card_is_refused() -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    keystore.create(OTHER, keystore.FileCustody(), scope=SELF_OWNED)
    mine, theirs = records.keys_dir(ENGAGEMENT), records.keys_dir(OTHER)
    original = (mine / "writer.json").read_bytes()

    # Another engagement's card, renamed to this one: its public key is not the one this chain names.
    planted = json.loads((theirs / "writer.json").read_bytes())
    planted["engagement"] = ENGAGEMENT
    (mine / "writer.json").write_bytes(json.dumps(planted).encode())
    with pytest.raises(keystore.KeystoreError, match="does not match the evidence key its audit chain names"):
        keystore.writer_card(ENGAGEMENT)
    # The right public key with a name key of someone else's choosing is refused as well.
    swapped = json.loads(original)
    swapped["name_key"] = bytes(32).hex()
    (mine / "writer.json").write_bytes(json.dumps(swapped).encode())
    with pytest.raises(keystore.KeystoreError, match="does not match the evidence key its audit chain names"):
        keystore.writer_card(ENGAGEMENT)
    (mine / "writer.json").write_bytes(original)
    assert keystore.writer_card(ENGAGEMENT).engagement == ENGAGEMENT
    # Another engagement's wrapped root opens nothing here, under the same key encryption key.
    (mine / "root.wrapped").write_bytes((theirs / "root.wrapped").read_bytes())
    with pytest.raises(keystore.KeystoreError, match=f"evidence key for {ENGAGEMENT} is unavailable"):
        with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()):
            pass
    # A card with no evidence_key entry in the chain is refused, whatever it holds.
    (theirs / "writer.json").unlink()
    (theirs / "root.wrapped").unlink()
    fresh = "keystore-unit-003"
    paths.private_dir(records.keys_dir(fresh))
    planted["engagement"] = fresh
    (records.keys_dir(fresh) / "writer.json").write_bytes(json.dumps(planted).encode())
    with pytest.raises(keystore.KeystoreError, match="no evidence key in its audit chain"):
        keystore.writer_card(fresh)


def test_a_kind_that_cannot_destroy_refuses_a_shred_engagement() -> None:
    class Kept(keystore.FileCustody):
        kind = "kept"
        can_destroy = False

    with pytest.raises(keystore.KeystoreError, match="cannot destroy"):
        keystore.create(ENGAGEMENT, Kept(), scope=SELF_OWNED)
    assert not records.keys_dir(ENGAGEMENT).exists()
    assert kinds(ENGAGEMENT) == []


def test_file_custody_is_refused_for_a_letter_mode_scope() -> None:
    with pytest.raises(keystore.KeystoreError, match="file custody is refused for a letter mode scope"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=LETTER)
    assert not records.keys_dir(ENGAGEMENT).exists() and kinds(ENGAGEMENT) == []
    # Passphrase custody is what a client's letter calls for.
    card = keystore.create(ENGAGEMENT, passphrase(), scope=LETTER)
    assert kinds(ENGAGEMENT) == [keystore.KEY] and audit.entries(ENGAGEMENT)[0]["data"]["custody"] == "passphrase"
    assert keystore.writer_card(ENGAGEMENT) == card


def test_core_dumps_are_off_while_a_root_is_unwrapped(monkeypatch) -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()):
        assert resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    # The limit stays (0, 0) for the rest of the process once any test unwrapped a root, so the check
    # above holds whatever this unwrap does. The calls are recorded instead: the limit is set before custody unwraps.
    said: list[object] = []
    real_unwrap = keystore.FileCustody.unwrap
    monkeypatch.setattr(keystore.resource, "setrlimit", lambda which, limits: said.append((which, limits)))
    monkeypatch.setattr(keystore.FileCustody, "unwrap", lambda self, *a: said.append("unwrap") or real_unwrap(self, *a))
    with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()):
        pass
    assert said == [(resource.RLIMIT_CORE, (0, 0)), "unwrap"]
    # A process that cannot switch them off unwraps nothing.
    said.clear()

    def refused(which, limits):
        raise ValueError("not allowed")

    monkeypatch.setattr(keystore.resource, "setrlimit", refused)
    with pytest.raises(keystore.KeystoreError, match=r"core dumps could not be switched off \(not allowed\), so no root is unwrapped"):
        with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()):
            pass
    assert said == []


@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase])
def test_core_dumps_are_off_before_a_root_is_made(monkeypatch, custody) -> None:
    # Failed before its fix: create made the root and wrapped it, under passphrase custody after reading the passphrase,
    # with core dumps still on; only unwrapped switched them off.
    order: list[str] = []
    real_token_bytes = keystore.secrets.token_bytes
    monkeypatch.setattr(keystore, "_no_core", lambda: order.append("no core"))
    monkeypatch.setattr(keystore.secrets, "token_bytes", lambda n=None: order.append("random") or real_token_bytes(n))
    keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert order[0] == "no core" and "random" in order


def test_passphrase_custody_wraps_with_argon2id_and_refuses_another_passphrase() -> None:
    card = keystore.create(ENGAGEMENT, passphrase(), scope=SELF_OWNED)
    wrapped = (records.keys_dir(ENGAGEMENT) / "root.wrapped").read_bytes()
    doc = json.loads(wrapped)
    assert doc["kind"] == "passphrase" and doc["kdf"] == "argon2id"
    assert (doc["iterations"], doc["memory_kib"], doc["lanes"]) == keystore.ARGON2ID
    assert b"correct horse" not in wrapped

    with keystore.unwrapped(ENGAGEMENT, passphrase()) as keys:
        assert keys.card == card
    with pytest.raises(keystore.KeystoreError, match="unavailable: the passphrase does not open it"):
        with keystore.unwrapped(ENGAGEMENT, passphrase(b"another passphrase entirely")):
            pass
    # A root wrapped under one custody kind is not read as another.
    with pytest.raises(keystore.KeystoreError, match="wrapped under passphrase custody, not file"):
        with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()):
            pass
    with pytest.raises(keystore.KeystoreError, match="empty"):
        keystore.create(OTHER, passphrase(b""), scope=SELF_OWNED)


def test_destroying_the_wrapped_root_leaves_nothing_that_unwraps() -> None:
    custody = keystore.FileCustody()
    keystore.create(ENGAGEMENT, custody, scope=SELF_OWNED)
    custody.destroy(ENGAGEMENT)

    assert not (records.keys_dir(ENGAGEMENT) / "root.wrapped").exists()
    with pytest.raises(keystore.KeystoreError, match=f"evidence key for {ENGAGEMENT} is unavailable"):
        with keystore.unwrapped(ENGAGEMENT, custody):
            pass


def test_no_key_is_made_for_a_closed_engagement() -> None:
    audit.append(ENGAGEMENT, keystore.CLOSED, {"by": "unit"})

    with pytest.raises(keystore.KeystoreError, match="is closed"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert not records.keys_dir(ENGAGEMENT).exists() and kinds(ENGAGEMENT) == [keystore.CLOSED]


def test_files_a_cut_short_creation_left_are_replaced() -> None:
    folder = paths.private_dir(records.keys_dir(ENGAGEMENT))
    (folder / "root.wrapped").write_bytes(b"left by a creation the chain never recorded")
    paths.private_dir(audit.chain_path(ENGAGEMENT).parent)
    audit.chain_path(ENGAGEMENT).touch(mode=0o600)

    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert keystore.writer_card(ENGAGEMENT) == card
    with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()) as keys:
        assert keys.card == card


SCOPE = {"engagement": ENGAGEMENT, **SELF_OWNED}


def key_files() -> dict[str, bytes]:
    """Every file in the engagement's keys folder, by name."""
    return {path.name: path.read_bytes() for path in sorted(records.keys_dir(ENGAGEMENT).iterdir())}


def cut_short(monkeypatch, custody: keystore.Custody) -> None:
    """A creation stopped after its files are written and before its entry is, which leaves an empty chain file."""

    def stop(*args, **kwargs):
        raise RuntimeError("stopped before the evidence_key entry is written")

    with monkeypatch.context() as patch:
        patch.setattr(audit, "_write_entry", stop)
        with pytest.raises(RuntimeError, match="stopped before"):
            keystore.create(ENGAGEMENT, custody, scope=SELF_OWNED)
    assert audit.chain_path(ENGAGEMENT).read_bytes() == b""


def set_aside() -> dict[str, bytes]:
    """The files the keys folder now holds under a set aside name, by the name they had."""
    return {name.split(".set-aside-")[0]: raw for name, raw in key_files().items() if ".set-aside-" in name}


def test_files_left_with_no_chain_file_are_refused_and_kept() -> None:
    folder = paths.private_dir(records.keys_dir(ENGAGEMENT))
    (folder / "root.wrapped").write_bytes(b"left by a creation the chain never recorded")

    with pytest.raises(keystore.KeystoreError, match="has no audit chain"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert key_files() == {"root.wrapped": b"left by a creation the chain never recorded"}
    assert not audit.chain_path(ENGAGEMENT).exists()


@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_a_key_whose_chain_is_missing_is_refused_and_kept(custody) -> None:
    keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    before = key_files()
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()

    with pytest.raises(keystore.KeystoreError) as refused:
        if custody is keystore.FileCustody:
            keystore.ensure(ENGAGEMENT, scope=SCOPE)
        else:
            keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    why = str(refused.value)
    for words in (ENGAGEMENT, "has no audit chain", "root.wrapped", "writer.json", "kept", "backup",
                  f"knight halt {ENGAGEMENT}", f"knight engagement close {ENGAGEMENT}"):
        assert words in why
    assert key_files() == before
    assert not audit.chain_path(ENGAGEMENT).exists()


def test_a_key_whose_chain_names_no_evidence_key_is_refused_and_kept() -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    before = key_files()
    audit.chain_path(ENGAGEMENT).unlink()
    audit.append(ENGAGEMENT, "unit_note", {"by": "unit"})
    keystore.forget()

    with pytest.raises(keystore.KeystoreError, match="names no evidence key") as refused:
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert "root.wrapped" in str(refused.value) and "kept" in str(refused.value)
    assert key_files() == before
    assert kinds(ENGAGEMENT) == ["unit_note"]


# A sealed store whose key files and chain-named key are both gone must not get a new evidence key; a
# new key would orphan what the old one sealed. _leftovers_refusal returned None when no key file was left, so create
# made the key. Each maker a cardless engagement reaches gets its own case; create, ensure and migrate are below (each
# failed first on main 2182fd35), ci.run is in tests/test_ci.py. A rendered report needs no key, so it is not such state.


def _store_only(engagement: str) -> None:
    """Seal evidence, then take the key files and the chain away, leaving a store under a key the chain no longer names."""
    keystore.create(engagement, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(engagement, CANARY)
    shutil.rmtree(records.keys_dir(engagement))
    audit.chain_path(engagement).unlink()
    keystore.forget()


def _no_key_made(engagement: str) -> None:
    """The refusal made no key: it did not recreate the chain with an evidence_key entry, nor write the key files."""
    assert not audit.chain_path(engagement).exists()  # no evidence_key entry was appended (the chain is still gone)
    assert not records.keys_dir(engagement).exists()  # no key files were written


def test_create_refuses_a_new_key_over_a_sealed_store_with_no_key_files() -> None:
    _store_only(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="would orphan what is sealed") as refused:
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    msg = str(refused.value)
    assert "no longer names" in msg and keystore.WRAPPED not in msg and keystore.CARD not in msg  # names the store, not keys
    _no_key_made(ENGAGEMENT)


def test_ensure_refuses_a_new_key_over_a_sealed_store_with_no_key_files() -> None:
    # keystore.ensure is the run path's maker (card_refusal). With no evidence_key in the chain it calls create.
    _store_only(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="no longer names") as refused:
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert "would orphan what is sealed" in str(refused.value)
    _no_key_made(ENGAGEMENT)


def test_migrate_refuses_a_new_key_over_a_sealed_store_with_no_key_files() -> None:
    # migrate._card makes a key when the chain names none; with a sealed store and no key files its create must refuse,
    # and migrate lets the KeystoreError out (it catches only RecordError).
    from knight import migrate
    _store_only(ENGAGEMENT)
    with pytest.raises(keystore.KeystoreError, match="no longer names") as refused:
        migrate.migrate(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert "would orphan what is sealed" in str(refused.value)
    _no_key_made(ENGAGEMENT)


def _store_only_with(engagement: str, seal) -> None:
    """Make the key, seal something with `seal`, then take the key files and the chain away, leaving that sealed thing
    under a key the chain no longer names and no key file to show for it."""
    keystore.create(engagement, keystore.FileCustody(), scope=SELF_OWNED)
    seal()
    records.forget()
    shutil.rmtree(records.keys_dir(engagement))
    audit.chain_path(engagement).unlink()
    keystore.forget()


@pytest.mark.parametrize("place", ["evidence", "tool keys", "queue"])
def test_create_refuses_a_new_key_over_a_sealed_record_tool_key_or_queue_row_with_no_key_files(monkeypatch, place) -> None:
    monkeypatch.setattr(queuestore, "TMUTIL", None)  # the queue param writes a row; keep the real tmutil off a dev host
    # A sealed record (evidence.MAGIC), a sealed tool key (toolkeys/<source>.key,
    # records.TOOL_KEY_PREFIX) and a sealed queue row (queue.db, queuestore.SEALED_PREFIX) are sealed under a key derived
    # from the same card root as the evidence key, so a new key over them orphans them too. The old _sealed_present read
    # only evidence.MAGIC and the engagement folder, so with no key files it missed the latter two and let create
    # overwrite the lost key. create must refuse for all three.
    _store_only_with(ENGAGEMENT, SEALED_IN[place])
    with pytest.raises(keystore.KeystoreError, match="would orphan what is sealed") as refused:
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    msg = str(refused.value)
    assert "no longer names" in msg
    assert {"evidence": "sealed record", "tool keys": "sealed tool key", "queue": "sealed queued call row"}[place] in msg  # names the kind
    move_out = "if that file is not this engagement's sealed data, move it out of the folder"
    # The move-it-out clause fits a sealed record and a sealed tool key, each its own file under the engagement folder;
    # it does not fit a sealed queue row, whose file is the shared queue.db. The record case pins that
    # the clause is not gated on the tool key alone: a mutant giving it only when "tool key" is in the
    # description would drop it for a sealed record, which this kills.
    assert (move_out in msg) == (place != "queue")
    _no_key_made(ENGAGEMENT)


def test_a_plaintext_queue_row_with_no_key_files_still_makes_a_key(monkeypatch) -> None:
    monkeypatch.setattr(queuestore, "TMUTIL", None)  # queued_row writes a row; keep the real tmutil off a dev host
    # _sealed_queue_row counts only a row whose call document is sealed under the payload key (queuestore.SEALED_PREFIX);
    # a plaintext document, as a queuestore upgrade leaves, does not block a new key when no key file is left. Kills the
    # and -> or mutant that would count every bytes payload.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    queued_row()
    records.forget()
    conn = sqlite3.connect(queuestore.queue_path())
    try:
        conn.execute("UPDATE calls SET payload = ?", (b'{"idx": 0}',))
        conn.commit()
    finally:
        conn.close()
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert card is not None and sum(e.get("kind") == keystore.KEY for e in audit.entries(ENGAGEMENT)) == 1


def test_an_unsealed_file_in_the_toolkeys_folder_with_no_key_files_still_makes_a_key() -> None:
    # _sealed_present counts a tool key only for a file in the toolkeys folder whose bytes after the id line are a sealed
    # tool key (records.TOOL_KEY_PREFIX); an unsealed file there does not block a new key. Kills the and -> or mutant
    # that would refuse on any file in the toolkeys folder.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    tk = records.toolkeys_dir(ENGAGEMENT)
    paths.private_dir(tk)
    (tk / "censys.key").write_bytes(b"0123456789abcdef\nnot a sealed key\n")
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert card is not None and sum(e.get("kind") == keystore.KEY for e in audit.entries(ENGAGEMENT)) == 1


def test_the_queue_the_store_only_check_reads_is_closed_again(monkeypatch) -> None:
    # _sealed_queue_row opens the queue once to look for a sealed row and closes it again, whatever it finds.
    monkeypatch.setattr(queuestore, "TMUTIL", None)  # queued_row writes a row; keep the real tmutil off a dev host
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    queued_row()
    records.forget()
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    opened, closed = [], []
    init, close = queuestore.SqliteQueue.__init__, queuestore.SqliteQueue.close
    monkeypatch.setattr(queuestore.SqliteQueue, "__init__", lambda self, *a, **k: opened.append(self) or init(self, *a, **k))
    monkeypatch.setattr(queuestore.SqliteQueue, "close", lambda self: closed.append(self) or close(self))
    with pytest.raises(keystore.KeystoreError, match="would orphan what is sealed"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert opened and closed == opened


@pytest.mark.parametrize("state", ["fresh", "cut short", "keyless with a report", "a stray unsealed file"])
def test_an_engagement_with_nothing_sealed_under_its_key_still_makes_one(state) -> None:
    # The guard reads the seal, not a file on disk, so nothing sealed under the evidence key -> create still makes the
    # key. A zero-byte chain a creation cut short left, a rendered report (not under the engagement folder, no key), and
    # a stray unsealed file in the engagement folder are all such states. Unsealed queue rows likewise do not count:
    # the test_queuestore upgrade tests, whose plaintext rows no longer block the engagement's key.
    if state == "cut short":
        paths.private_dir(audit.chain_path(ENGAGEMENT).parent)
        audit.chain_path(ENGAGEMENT).write_bytes(b"")
    elif state == "keyless with a report":
        audit.append(ENGAGEMENT, "unit_note", {"by": "unit"})
        records.write_report(ENGAGEMENT, "at0-full-0123456789ab.md", b"# report\n")
    elif state == "a stray unsealed file":
        paths.private_dir(records.engagement_dir(ENGAGEMENT))
        (records.engagement_dir(ENGAGEMENT) / "stray.bin").write_bytes(b"not a seal\n")
    keystore.forget()
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert card is not None and sum(e.get("kind") == keystore.KEY for e in audit.entries(ENGAGEMENT)) == 1


@pytest.mark.parametrize("target_kind", ["a folder", "an outside sealed file"])
def test_create_fails_closed_on_a_symlink_in_the_engagement_folder(tmp_path, target_kind) -> None:
    # The seal scan opens each entry O_NOFOLLOW and reads only a regular file, so a symlink is refused unread and the
    # scan never follows it out of the engagement folder. A link to a folder fails closed either way; a link to an
    # outside file sealed with evidence.MAGIC must refuse as unreadable, not as "a sealed record" - today's open()
    # follows the link and reads the target, so that case fails first against today's code.
    paths.private_dir(records.engagement_dir(ENGAGEMENT))
    if target_kind == "a folder":
        target = records.engagement_dir(ENGAGEMENT) / "real"
        paths.private_dir(target)
    else:
        target = tmp_path / "outside-sealed.bin"
        target.write_bytes(evidence.MAGIC + b"\x00the seal scan must not read this")
    os.symlink(target, records.engagement_dir(ENGAGEMENT) / "link")
    keystore.forget()
    with pytest.raises(keystore.KeystoreError, match="cannot be read") as refused:
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert "sealed record" not in str(refused.value)  # the scan was refused at the link, never followed to the target


def test_create_fails_closed_on_a_fifo_in_the_engagement_folder() -> None:
    # A named pipe under the engagement folder once hung the seal scan forever on a blocking open(). The scan now
    # opens O_NONBLOCK and reads only a regular file, so a named pipe is refused unread and create returns rather than hangs.
    paths.private_dir(records.engagement_dir(ENGAGEMENT))
    os.mkfifo(records.engagement_dir(ENGAGEMENT) / "pipe")
    keystore.forget()
    with pytest.raises(keystore.KeystoreError, match="cannot be read"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)


def test_the_seal_scan_closes_every_file_it_opens(monkeypatch) -> None:
    # _sealed_present opens each entry with os.open(O_NONBLOCK) and must close that fd, whatever it reads, so the walk
    # leaks no descriptor. The kernel reuses descriptor numbers, so this keeps a live set (add on the scan's open,
    # discard on any close) and asserts it is empty at the end rather than comparing final sets of numbers: a leaked fd
    # keeps its number allocated, so no later open reuses it, and the live set still holds it. Kills `os.close -> pass`.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    d = records.engagement_dir(ENGAGEMENT)
    paths.private_dir(d)
    for i in range(6):
        (d / f"stray{i}.bin").write_bytes(b"not a seal\n")
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    opened, live = [], set()
    real_open, real_close = keystore.os.open, keystore.os.close
    def rec_open(path, flags, *a, **k):
        fd = real_open(path, flags, *a, **k)
        # The seal scan's own opens alone, by their place: the audit chain is opened O_NONBLOCK too (audit._open_chain) and
        # closed by its file object, which this never sees, so its number stood in the live set until another file took it.
        if flags & os.O_NONBLOCK and Path(path).is_relative_to(d):
            opened.append(fd)
            live.add(fd)
        return fd
    def rec_close(fd):
        live.discard(fd)
        return real_close(fd)
    monkeypatch.setattr(keystore.os, "open", rec_open)
    monkeypatch.setattr(keystore.os, "close", rec_close)
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert len(opened) >= 6 and not live  # every descriptor the scan opened was closed again


def test_an_unreadable_queue_refuses_the_first_key_of_a_keyless_engagement_with_a_remedy() -> None:
    # _sealed_queue_row runs on every create that finds no key file, so a corrupt or
    # non-regular queue.db now blocks the first key of a keyless engagement. It stays fail closed, and the refusal
    # names a next step (the old message gave none).
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    paths.private_dir(queuestore.queue_path().parent)
    queuestore.queue_path().write_bytes(b"not a queue file")
    with pytest.raises(keystore.KeystoreError, match="cannot be read for rows") as refused:
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert "stop knightd, then repair the queue or move it aside" in str(refused.value)


def test_a_file_that_vanishes_between_the_listing_and_the_open_is_skipped(monkeypatch) -> None:
    # A file gone between the scandir and the open raises FileNotFoundError, an OSError, which
    # once refused the create; the scan now skips it, as it skips a vanished folder. Nothing else is sealed, so the key
    # is made. Fails first: the create was refused "cannot be read ... No such file or directory".
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    d = records.engagement_dir(ENGAGEMENT)
    paths.private_dir(d)
    vanishing = d / "vanishing.bin"
    vanishing.write_bytes(b"gone by the open\n")
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    real_open = keystore.os.open
    def racing_open(path, flags, *a, **k):
        if str(path) == str(vanishing):
            vanishing.unlink()  # the file is gone the instant before the open
        return real_open(path, flags, *a, **k)
    monkeypatch.setattr(keystore.os, "open", racing_open)
    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert card is not None and sum(e.get("kind") == keystore.KEY for e in audit.entries(ENGAGEMENT)) == 1


def test_the_store_only_check_runs_again_under_the_chain_lock(monkeypatch) -> None:
    # A sealed record that appears after the pre-lock check but before the key is anchored is
    # caught by the second _sealed_present inside install, under the chain lock. It is planted from exclude_from_backups,
    # which create calls between the two checks. Deleting that second check lets create make a key over it: this fails then.
    paths.private_dir(records.engagement_dir(ENGAGEMENT))
    real = keystore.exclude_from_backups
    def plant(targets):
        (records.engagement_dir(ENGAGEMENT) / "late.bin").write_bytes(evidence.MAGIC + b"\x00planted after the first check")
        return real(targets)
    monkeypatch.setattr(keystore, "exclude_from_backups", plant)
    keystore.forget()
    with pytest.raises(keystore.KeystoreError, match="a sealed record"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    # The pre-lock check passed and the append opened the chain under its lock, so a chain file may exist; what matters
    # is that install refused before writing a key: no KEY entry and no key files.
    assert sum(e.get("kind") == keystore.KEY for e in audit.entries(ENGAGEMENT)) == 0
    assert not (records.keys_dir(ENGAGEMENT) / keystore.WRAPPED).exists()


def test_a_keys_folder_of_only_set_aside_files_beside_a_sealed_store_refuses() -> None:
    # _sealed_present's docstring says it runs when the keys folder holds only set-aside files.
    # A creation cut short set the key files aside under dated names; a sealed store is beside them and the chain is
    # gone, so _left() is empty, _sealed_present runs, and create refuses rather than make a key over the sealed store.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    records.forget()
    folder = records.keys_dir(ENGAGEMENT)
    for name in (keystore.WRAPPED, keystore.CARD):
        (folder / name).rename(folder / f"{name}.set-aside-{STAMP}")
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    assert keystore._left(ENGAGEMENT) == []  # only set-aside files remain
    with pytest.raises(keystore.KeystoreError, match="would orphan what is sealed"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    # No new key was written and the set-aside files are kept as they were.
    assert {p.name for p in folder.iterdir()} == {f"{keystore.WRAPPED}.set-aside-{STAMP}", f"{keystore.CARD}.set-aside-{STAMP}"}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a folder of mode 000")
def test_create_fails_closed_when_a_folder_in_the_engagement_store_cannot_be_read() -> None:
    # A folder under the engagement that cannot be scanned for a seal fails the guard closed; no new key is made.
    shut = records.engagement_dir(ENGAGEMENT) / "evidence"
    paths.private_dir(shut)
    shut.chmod(0)
    keystore.forget()
    try:
        with pytest.raises(keystore.KeystoreError, match="cannot be read"):
            keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    finally:
        shut.chmod(0o700)


@pytest.mark.parametrize("damage", ["directory", "not utf-8", "not an entry"])
def test_a_key_whose_chain_cannot_be_read_is_refused_and_kept(damage) -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    before = key_files()
    chain = audit.chain_path(ENGAGEMENT)
    chain.unlink()
    if damage == "directory":
        chain.mkdir()
    else:
        chain.write_bytes(b"\xff\xfe\x00 not a chain\n" if damage == "not utf-8" else b"not an entry\n")
    keystore.forget()

    with pytest.raises(keystore.KeystoreError, match=f"audit chain of {ENGAGEMENT}"):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert key_files() == before


@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_a_creation_cut_short_sets_its_files_aside_and_the_chain_names_them(monkeypatch, custody) -> None:
    cut_short(monkeypatch, custody())
    before = key_files()
    assert set(before) == {"root.wrapped", "writer.json"}

    if custody is keystore.FileCustody:
        card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    else:
        card = keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert set_aside() == before
    entry = audit.entries(ENGAGEMENT)[0]
    assert entry["kind"] == keystore.KEY
    assert sorted(entry["data"]["set_aside"]) == sorted(name for name in key_files() if ".set-aside-" in name)
    assert keystore.writer_card(ENGAGEMENT) == card
    with keystore.unwrapped(ENGAGEMENT, custody()) as keys:
        assert keys.card == card


def test_a_chain_file_swapped_between_the_read_and_the_lock_refuses_and_keeps_the_key_files(monkeypatch) -> None:
    # create reads the chain file once before the chain's lock and once
    # under it (install), and a chain file other than the one read before the lock counts as none, since the append may
    # have just made it. So key files beside a chain file that was swapped in between are refused and kept, never set
    # aside as a creation cut short. With install's "same file" test gone, every other test passed.
    cut_short(monkeypatch, keystore.FileCustody())
    before = key_files()
    assert set(before) == {"root.wrapped", "writer.json"}
    real = keystore._chain_file
    seen = []

    def swapped(engagement):
        found = real(engagement)
        seen.append(found)
        # The first read is the one before the lock. Every later one is of another file: the same device, another inode.
        return found if len(seen) == 1 or found is None else (found[0], found[1] + 1, found[2])

    monkeypatch.setattr(keystore, "_chain_file", swapped)
    with pytest.raises(keystore.KeystoreError, match=rf"engagement {ENGAGEMENT} has no audit chain at .* Knight kept the files as they are and made no key"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert len(seen) == 2 and seen[0] is not None and seen[0] == seen[1]
    assert key_files() == before
    assert audit.chain_path(ENGAGEMENT).read_bytes() == b""


@pytest.mark.parametrize("chain", ["emptied", "removed"])
def test_files_left_beside_a_sealed_store_are_refused_and_kept(chain) -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    before = key_files()
    if chain == "emptied":
        audit.chain_path(ENGAGEMENT).write_bytes(b"")
    else:
        audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()

    with pytest.raises(keystore.KeystoreError, match="sealed" if chain == "emptied" else "has no audit chain"):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert key_files() == before


# --- A knight-net call is refused while its audit chain holds no entries but sealed state is on disk -----------
# audit.entries reads an absent chain, and a present one of zero bytes, as empty, so without this check a knight-net
# call of an engagement whose chain was removed, lost or cut short would run though the chain that names its state is
# gone. keystore.missing_chain_refusal decides it (read only); run.net_missing_chain_refusal wraps it and the caller
# returns the refusal unrecorded. The fail-open these close is shown failing-first end to end in
# test_run.py (test_a_knight_net_call_whose_chain_is_gone_...); the cases below pin the pieces.


def _home_state() -> dict[str, str]:
    root = Path(os.environ["KNIGHT_HOME"])
    state: dict[str, str] = {}
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            state[rel] = "L:" + os.readlink(p)
        elif p.is_file():
            state[rel] = "F:" + hashlib.sha256(p.read_bytes()).hexdigest()
        else:
            state[rel] = "D"
    return state


@pytest.mark.parametrize("chain", ["removed", "emptied"])
def test_missing_chain_refusal_refuses_a_gone_chain_beside_sealed_state_and_writes_nothing_of_its_own(chain) -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    queuestore.SqliteQueue(queuestore.queue_path(), writer=True).close()  # a write-ahead-logging queue _stored reads; its sidecars are allowed
    if chain == "emptied":
        audit.chain_path(ENGAGEMENT).write_bytes(b"")
    else:
        audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    before = _home_state()
    why = keystore.missing_chain_refusal(ENGAGEMENT, audit.entries(ENGAGEMENT))
    assert why is not None and "no call runs on knight-net" in why and "the store holds" in why
    assert ("has no audit chain" if chain == "removed" else "has an audit chain of zero bytes") in why
    after = _home_state()
    changed = {p for p in set(before) | set(after) if before.get(p) != after.get(p)}
    assert all(p.endswith(("-wal", "-shm")) for p in changed), changed  # writes nothing of its own; only SQLite sidecars


def test_missing_chain_refusal_refuses_key_files_with_a_gone_chain_and_nothing_else_sealed() -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    why = keystore.missing_chain_refusal(ENGAGEMENT, [])
    assert why is not None and "root.wrapped" in why and "writer.json" in why and "are there" in why
    assert "the store holds" not in why  # nothing sealed beyond the key files; the text must not claim a store


def test_missing_chain_refusal_refuses_a_sealed_store_with_no_key_files_and_a_gone_chain() -> None:
    # The store-only hole: the chain and the key files are both gone (lost, or set aside under dated names _left skips),
    # but evidence sealed under the engagement's key remains. _left is empty, so the refusal names the store, not keys.
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    shutil.rmtree(records.keys_dir(ENGAGEMENT))
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    why = keystore.missing_chain_refusal(ENGAGEMENT, [])
    assert why is not None and "the store holds" in why
    assert "root.wrapped" not in why and "writer.json" not in why


def test_missing_chain_refusal_runs_a_fresh_engagement_and_a_chain_with_entries() -> None:
    assert keystore.missing_chain_refusal(ENGAGEMENT, []) is None  # nothing sealed, no key files: the first call writes the chain
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    assert keystore.missing_chain_refusal(ENGAGEMENT, audit.entries(ENGAGEMENT)) is None  # the chain holds entries


def test_missing_chain_refusal_propagates_a_store_that_cannot_be_read(monkeypatch) -> None:
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()

    def boom(engagement):
        raise keystore.KeystoreError("the store cannot be read in the test")

    monkeypatch.setattr(keystore, "_stored", boom)
    with pytest.raises(keystore.KeystoreError, match="the store cannot be read in the test"):
        keystore.missing_chain_refusal(ENGAGEMENT, [])


@pytest.mark.parametrize("chain", ["removed", "emptied"])
def test_net_missing_chain_refusal_refuses_a_knight_net_call_whose_chain_is_gone_beside_sealed_state(chain) -> None:
    from knight import failure, run

    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    if chain == "emptied":
        audit.chain_path(ENGAGEMENT).write_bytes(b"")
    else:
        audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()
    refused = run.net_missing_chain_refusal("knight-net-sock-id", ENGAGEMENT)
    assert refused is not None
    reason, cls = refused
    assert "no call runs on knight-net" in reason and cls == failure.POLICY


def test_net_missing_chain_refusal_fails_closed_when_the_store_cannot_be_read(monkeypatch) -> None:
    from knight import failure, run

    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    audit.chain_path(ENGAGEMENT).unlink()
    keystore.forget()

    def boom(engagement):
        raise keystore.KeystoreError("store unreadable in the test")

    monkeypatch.setattr(keystore, "_stored", boom)
    refused = run.net_missing_chain_refusal("knight-net-sock-id", ENGAGEMENT)
    assert refused is not None
    reason, cls = refused
    assert "cannot be read" in reason and "no call runs on it" in reason and cls == failure.POLICY


def test_net_missing_chain_refusal_runs_a_fresh_engagement_and_passes_an_unreadable_chain(monkeypatch) -> None:
    from knight import run

    assert run.net_missing_chain_refusal("knight-net-sock-id", "fresh-net-eng-001") is None  # fresh: nothing to protect
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    records.store_evidence(ENGAGEMENT, CANARY)
    keystore.forget()

    def corrupt(engagement):
        raise audit.AuditError("corrupt chain in the test")

    monkeypatch.setattr(audit, "entries", corrupt)  # an unreadable chain is net_chain_refusal's recorded branch, not this one
    assert run.net_missing_chain_refusal("knight-net-sock-id", ENGAGEMENT) is None


def mark_closed() -> None:
    """The closed marker close writes (audit.closed_path), with nothing in the chain saying so."""
    marker = audit.closed_path(ENGAGEMENT)
    paths.private_dir(marker.parent)
    marker.write_bytes(b"")


def chain_bytes() -> bytes | None:
    chain = audit.chain_path(ENGAGEMENT)
    return chain.read_bytes() if chain.exists() else None


# Fail-open audit E2, requirement (c). Failed before its fix in every case: the closed marker was read by neither create
# nor ensure. A removed chain or one naming no key gave a new key, a creation cut short was set aside and a new key
# made, and a chain naming a key (its evidence_key entry, the anchor) had ensure hand out the card. Where create already
# refused, beside key files or a named key, it was for another reason than the close.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
@pytest.mark.parametrize("chain", ["missing", "missing beside key files", "zero bytes after a cut short", "names a key",
                                   "names no key"])
def test_a_closed_marker_refuses_a_key_whatever_the_chain_holds(monkeypatch, custody, chain) -> None:
    if chain == "zero bytes after a cut short":
        cut_short(monkeypatch, custody())
    elif chain != "missing":
        keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
        if chain != "names a key":
            audit.chain_path(ENGAGEMENT).unlink()
        if chain == "names no key":
            for name in ("root.wrapped", "writer.json"):
                (records.keys_dir(ENGAGEMENT) / name).unlink()
            audit.append(ENGAGEMENT, "unit_note", {"by": "unit"})
    mark_closed()
    keystore.forget()
    files = key_files() if records.keys_dir(ENGAGEMENT).exists() else None
    lines = chain_bytes()

    with pytest.raises(keystore.KeystoreError, match=f"engagement {ENGAGEMENT} is closed"):
        keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    with pytest.raises(keystore.KeystoreError, match=f"engagement {ENGAGEMENT} is closed"):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert (key_files() if records.keys_dir(ENGAGEMENT).exists() else None) == files
    assert chain_bytes() == lines


def queued_row() -> None:
    """One submission of the engagement with one queued row, its call document sealed as admission seals it."""
    store = queuestore.SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        sub = queuestore.Submission(sub_id="sub-unit", engagement=ENGAGEMENT, run_ids=("r1",), scope_path="/s.yaml",
                                    pub_path="/s.pub", batch_path=None, workers=1, per_target=1, client_kind="operator",
                                    payload_sha256="0" * 64, admitted_at="2026-11-15T00:00:00+00:00")
        row = queuestore.Row(call_id="0" * 32, sub_id=sub.sub_id, idx=0, engagement=ENGAGEMENT, run_id="r1", lane="scout",
                             tool="nmap", rank=1, payload=queue_rows.document(ENGAGEMENT, "0" * 32, {"target": "h.lab.test"}))
        assert store.enqueue(sub, [row], cap=100) == 1
    finally:
        store.close()


# Every place something sealed under the engagement's key lives, each written by Knight's own writer for it.
SEALED_IN = {
    "evidence": lambda: records.store_evidence(ENGAGEMENT, CANARY),
    "runs": lambda: records.write_run_record(ENGAGEMENT, "r1", "unit.json", b'{"canary": "unit"}\n'),
    "osint records": lambda: records.write_osint_record(ENGAGEMENT, "20261115T000000Z-crtsh.json", b'{"canary": "unit"}\n'),
    "osint raw replies": lambda: records.keep_sealed(ENGAGEMENT, hashlib.sha256(CANARY).hexdigest(), CANARY),
    "loot": lambda: records.write_loot(ENGAGEMENT, "L-0123456789ab", b'{"secret": "unit"}'),
    "plans": lambda: records.write_plan({"engagement": ENGAGEMENT, "sha256": "a" * 64, "recorded": {}}),
    "tool keys": lambda: records.write_tool_key(ENGAGEMENT, "censys", b"KNIGHTUNITKEY*0123456789abcdef"),
    "reports": lambda: records.write_report(ENGAGEMENT, "at1-full-0123456789ab.md", b"# unit report\n"),
    "queue": queued_row,
}


# Fail-open audit E2, requirement (b). The reports folder and the queue failed before their fix: the store check read
# only the engagement's folder, so with an empty chain file the old key files were set aside and a new key made while
# a report or a queued call document the old key sealed was there. Every other place passed before this commit, the
# first round's store check having read it already.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
@pytest.mark.parametrize("place", sorted(SEALED_IN))
def test_something_sealed_in_any_place_refuses_a_cut_short_set_aside(monkeypatch, custody, place) -> None:
    monkeypatch.setattr(queuestore, "TMUTIL", None)
    keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    SEALED_IN[place]()
    records.forget()
    keystore.forget()
    before = key_files()
    audit.chain_path(ENGAGEMENT).write_bytes(b"")

    with pytest.raises(keystore.KeystoreError, match="sealed under the key"):
        keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert key_files() == before
    assert chain_bytes() == b""


def test_a_queue_that_cannot_be_read_refuses_a_cut_short_set_aside(monkeypatch) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    before = key_files()
    paths.private_dir(queuestore.queue_path().parent)
    queuestore.queue_path().write_bytes(b"not a queue file")

    with pytest.raises(keystore.KeystoreError, match="cannot be read"):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert key_files() == before


STAMP = "20261115T120000Z"


def same_second(monkeypatch) -> None:
    """Every set aside name made in the same second, so two moves in a row ask for the same name."""

    class Frozen:
        @staticmethod
        def now(tz):
            return datetime(2026, 11, 15, 12, 0, 0, tzinfo=tz)

    monkeypatch.setattr(keystore, "datetime", Frozen)


def aside_by_name() -> dict[str, bytes]:
    return {name: raw for name, raw in key_files().items() if ".set-aside-" in name}


# Fail-open audit E2, requirement (d). Passed before this commit: the first round's move asked for a name no file held.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_two_creations_cut_short_in_a_row_keep_both_sets(monkeypatch, custody) -> None:
    same_second(monkeypatch)
    cut_short(monkeypatch, custody())
    first = key_files()
    # The second creation sets the first one's files aside, writes its own, and is cut short before its entry too.
    cut_short(monkeypatch, custody())
    second = {name: raw for name, raw in key_files().items() if ".set-aside-" not in name}
    assert set(second) == {"root.wrapped", "writer.json"} and second != first

    keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    kept = aside_by_name()
    assert len(kept) == 4
    assert sorted(kept.values()) == sorted([*first.values(), *second.values()])
    assert sorted(kept) == sorted(f"{name}.set-aside-{STAMP}{tail}" for name in ("root.wrapped", "writer.json")
                                  for tail in ("", "-1"))


# Failed before its fix: the move asked whether a name was free and then renamed onto it, so a file that took the name
# between the two was written over. The test answers "free" for every set aside name, as a race would, and the file
# already there is kept: the move now makes a hard link, which never replaces a file, and only then drops the old name.
def test_a_set_aside_name_taken_after_the_check_is_never_written_over(monkeypatch) -> None:
    same_second(monkeypatch)
    cut_short(monkeypatch, keystore.FileCustody())
    left = key_files()
    folder = records.keys_dir(ENGAGEMENT)
    planted = {f"{name}.set-aside-{STAMP}": f"set aside earlier: {name}".encode() for name in left}
    for name, raw in planted.items():
        (folder / name).write_bytes(raw)
    real = os.path.lexists
    monkeypatch.setattr(keystore.os.path, "lexists", lambda path: ".set-aside-" not in str(path) and real(path))

    keystore.ensure(ENGAGEMENT, scope=SCOPE)
    monkeypatch.setattr(keystore.os.path, "lexists", real)
    kept = aside_by_name()
    assert {name: kept.get(name) for name in planted} == planted
    assert sorted(raw for name, raw in kept.items() if name not in planted) == sorted(left.values())


# Nothing held the refusal of a set aside that cannot be
# made. On a volume that makes no hard link the move raises OSError; install must refuse and leave both key files as
# they are. With its return gone the new key files were written over the old ones, and with its catch gone the
# OSError left create as no KeystoreError.
def test_a_volume_that_makes_no_hard_link_refuses_the_set_aside_and_keeps_the_key_files(monkeypatch) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    left = key_files()
    assert set(left) == {"root.wrapped", "writer.json"}

    def no_link(src, dst, **kwargs):
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(keystore.os, "link", no_link)
    with pytest.raises(keystore.KeystoreError, match=rf"the key files a creation of {ENGAGEMENT} cut short left could not be set aside \(.*Operation not supported"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    # Byte for byte, under their own names, and no set aside name beside them; the chain names no key.
    assert key_files() == left
    assert audit.chain_path(ENGAGEMENT).read_bytes() == b""


# With every set aside name taken the move gives up, and with its
# raise gone the key file was unlinked with no link made, so the key was lost.
def test_a_set_aside_with_every_name_taken_refuses_and_keeps_the_key_files(monkeypatch) -> None:
    same_second(monkeypatch)
    monkeypatch.setattr(keystore, "SET_ASIDE_TRIES", 3)
    cut_short(monkeypatch, keystore.FileCustody())
    left = key_files()
    folder = records.keys_dir(ENGAGEMENT)
    taken = {f"{name}.set-aside-{STAMP}{f'-{n}' if n else ''}": f"set aside earlier: {name} {n}".encode() for name in left for n in range(3)}
    for name, raw in taken.items():
        (folder / name).write_bytes(raw)

    with pytest.raises(keystore.KeystoreError, match=r"could not be set aside \(no free name to set .* aside under after 3 tries\)"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    # The key files are under their own names, byte for byte; every name that was taken holds what it held.
    assert key_files() == left | taken
    assert audit.chain_path(ENGAGEMENT).read_bytes() == b""


# Passed before this commit: the move runs inside the evidence_key append's check, under the chain's exclusive lock.
def test_the_move_aside_runs_under_the_engagements_chain_lock(monkeypatch) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    real = keystore._set_aside
    tried: list[str] = []

    def probe(folder, names):
        fd = os.open(audit.chain_path(ENGAGEMENT), os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            tried.append("free")
        except BlockingIOError:
            tried.append("held")
        finally:
            os.close(fd)
        return real(folder, names)

    monkeypatch.setattr(keystore, "_set_aside", probe)
    keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert tried == ["held"]
    assert len(aside_by_name()) == 2


# Fail-open audit E2, requirement (a): only a chain file of zero bytes is what a creation cut short leaves. Passed before
# this commit: the verified read already refused each of these bytes as a line that is blank or not an entry.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
@pytest.mark.parametrize("held", [b"\n", b" ", b"\r\n", b"\xef\xbb\xbf", b"\x00", b"{}\n"],
                         ids=["newline", "space", "crlf", "byte order mark", "nul", "empty object"])
def test_a_chain_file_holding_any_byte_is_not_a_creation_cut_short(monkeypatch, custody, held) -> None:
    cut_short(monkeypatch, custody())
    before = key_files()
    audit.chain_path(ENGAGEMENT).write_bytes(held)

    with pytest.raises(keystore.KeystoreError, match=f"audit chain of {ENGAGEMENT}"):
        keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert key_files() == before
    assert chain_bytes() == held


# Failed before its fix: the keystore took a chain read as no entries for an empty one, whatever its file held, so a
# reader that read less than the file holds would have had the old key files set aside. Now the file's size decides.
def test_a_chain_read_as_no_entries_while_its_file_holds_bytes_refuses(monkeypatch) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    before = key_files()
    audit.chain_path(ENGAGEMENT).write_bytes(b"what a reader passed over\n")
    monkeypatch.setattr(audit, "verified_entries", lambda text, engagement=None: [])

    with pytest.raises(keystore.KeystoreError, match="not zero bytes"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert key_files() == before
    assert chain_bytes() == b"what a reader passed over\n"


# Fail-open audit E2, requirement (e): the states a second cut leaves. Both passed before this commit.
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_a_chain_naming_the_key_whose_files_are_gone_refuses_and_keeps_what_was_set_aside(monkeypatch, custody) -> None:
    # A creation cut short, then one that set its files aside and anchored its own key, whose files are then lost.
    cut_short(monkeypatch, custody())
    keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    for name in ("root.wrapped", "writer.json"):
        (records.keys_dir(ENGAGEMENT) / name).unlink()
    keystore.forget()
    aside, lines = aside_by_name(), chain_bytes()
    assert len(aside) == 2 and kinds(ENGAGEMENT) == [keystore.KEY]

    with pytest.raises(keystore.KeystoreError, match="has its evidence key already"):
        keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    with pytest.raises(keystore.KeystoreError, match="has no writer card"):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert key_files() == aside
    assert chain_bytes() == lines


@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_a_second_cut_after_the_move_and_before_the_new_files_keeps_the_set_aside_files(monkeypatch, custody) -> None:
    cut_short(monkeypatch, custody())
    left = key_files()

    def stop(path, data, *rest):
        raise RuntimeError("stopped after the move and before the new files")

    whole = keystore._create_whole
    with monkeypatch.context() as patch:
        patch.setattr(keystore.paths, "write_private", stop)
        # Create writes each key file whole through _create_whole; the key encryption key's goes on.
        patch.setattr(keystore, "_create_whole", lambda path, data, *rest: stop(path, data) if path.name in ("root.wrapped", "writer.json")
                      else whole(path, data, *rest))
        with pytest.raises(RuntimeError, match="stopped after the move"):
            keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    aside = aside_by_name()
    assert sorted(aside.values()) == sorted(left.values()) and set(key_files()) == set(aside)
    assert chain_bytes() == b""

    card = keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert {name: raw for name, raw in key_files().items() if name in aside} == aside
    assert "set_aside" not in audit.entries(ENGAGEMENT)[0]["data"]
    assert keystore.writer_card(ENGAGEMENT) == card


def test_a_first_key_on_a_clean_engagement_sets_nothing_aside() -> None:
    keystore.ensure(ENGAGEMENT, scope=SCOPE)

    assert set(key_files()) == {"root.wrapped", "writer.json"}
    assert "set_aside" not in audit.entries(ENGAGEMENT)[0]["data"]


def test_the_custody_kind_comes_from_knight_toml(real_configured: None) -> None:
    settings = records.home() / "knight.toml"
    assert isinstance(keystore.configured(), keystore.PassphraseCustody)
    settings.write_text('[evidence]\ncustody = "file"\n')
    assert isinstance(keystore.configured(), keystore.FileCustody)
    settings.write_text('[evidence]\ncustody = "keychain"\n')
    with pytest.raises(keystore.KeystoreError, match="keychain"):
        keystore.configured()


def test_a_passphrase_is_read_from_a_file_descriptor() -> None:
    read, write = os.pipe()
    os.write(write, b"a passphrase from a script\n")
    os.close(write)
    ask = keystore.passphrase_fd(read)
    assert ask(False) == b"a passphrase from a script" and ask(False) == b"a passphrase from a script"


def test_a_passphrase_prompt_needs_a_terminal(monkeypatch) -> None:
    monkeypatch.setattr(keystore.sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(keystore.KeystoreError, match="--passphrase-fd"):
        conftest.REAL_PASSPHRASE_PROMPT()(False)


def test_two_calls_making_the_key_encryption_key_at_once_read_the_same_whole_key(monkeypatch) -> None:
    # Failed before its fix: file custody made kek.file under its name and then wrote it, so a
    # second call that found the name between the two read an empty file and refused it (two runs racing in
    # test_decision met this).
    real_write = os.write
    first_in, second_done = threading.Event(), threading.Event()

    def write(fd: int, data: bytes) -> int:
        if threading.current_thread().name == "first" and not first_in.is_set():
            first_in.set()
            second_done.wait(10)
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", write)
    got: dict[str, object] = {}

    def make(name: str) -> None:
        try:
            got[name] = keystore.FileCustody()._kek(create=True)
        except keystore.KeystoreError as exc:
            got[name] = exc

    first = threading.Thread(target=make, args=("first",), name="first")
    first.start()
    assert first_in.wait(10)
    make("second")
    second_done.set()
    first.join(10)
    assert got["first"] == got["second"] and isinstance(got["second"], bytes) and len(got["second"]) == 32


def test_create_whole_reports_false_to_a_writer_that_lost_the_link_race(tmp_path) -> None:
    # The writer that lost the race keeps the winner's key. When the name already holds a file, os.link raises
    # FileExistsError and _create_whole must report False, and set no `linked` flag, so a caller (FileCustody.made)
    # never claims a kek another writer made. The concurrent test above checks both readers get the same key, never the
    # bool a loser gets; a mutant that returns True regardless (made initialised True, or `return True`) survived every
    # named file before.
    target = tmp_path / "kek.file"
    target.write_bytes(b"made by another writer")
    linked = [False]
    assert keystore._create_whole(target, b"k" * 32, linked) is False
    assert linked == [False]  # the mutable flag is left unset when the link loses
    assert target.read_bytes() == b"made by another writer"  # the first writer's file is untouched
    # And the winner: a fresh name links in, returns True, and sets the flag.
    fresh = tmp_path / "fresh.file"
    won = [False]
    assert keystore._create_whole(fresh, b"k" * 32, won) is True and won == [True] and len(fresh.read_bytes()) == 32


def test_the_kek_flag_is_set_when_the_link_wins_even_if_a_later_fsync_fails(monkeypatch) -> None:
    # Made is set the instant os.link wins, before fsync_dir and the temp cleanup, so a failure in
    # one of those after the link cannot leave made False with this job's own kek already on disk. Before the fix made
    # came only from _create_whole's return, so an fsync error after the link unwound without setting it.
    def boom(_path: object) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(paths, "fsync_dir", boom)
    custody = keystore.FileCustody()
    with pytest.raises(OSError):
        custody._kek(create=True)
    assert custody.made is True  # the link won, so this job owns the kek even though the fsync after it failed
    assert keystore.FileCustody.path().exists()  # and the kek is on disk


def test_made_is_false_when_the_kek_link_loses_the_race_inside_create(monkeypatch) -> None:
    # _kek enters the create branch (no kek at the exists check), but another process links the
    # kek in before _kek's own os.link, so _create_whole loses and leaves the `linked` flag at its seeded value. That
    # seed must be False, so made is False and shred never removes the adopted kek. Pins `linked = [False]`: a mutant
    # seeding it True would make made True and shred orphan a kek this job did not make (two jobs that share one
    # home).
    real_link = os.link

    def racing_link(src: object, dst: object) -> None:
        if not os.path.lexists(dst):
            real_link(src, dst)  # a kek appears at the name just before our link, as another process's would
        raise FileExistsError(errno.EEXIST, "File exists")

    monkeypatch.setattr(os, "link", racing_link)
    custody = keystore.FileCustody()
    got = custody._kek(create=True)
    assert custody.made is False and len(got) == 32  # the link lost, so this job does not own the kek it read


def test_ensure_refuses_an_engagement_its_scope_does_not_name() -> None:
    # Failed before its fix: ensure made a key for the call's engagement before the gate compared it
    # with the scope's, judged by the other scope's authorization mode, and anchored it in a chain the gate then refused.
    with pytest.raises(keystore.KeystoreError, match=f"names engagement {OTHER}, and its verified scope is for {ENGAGEMENT!r}"):
        keystore.ensure(OTHER, scope={"engagement": ENGAGEMENT, **SELF_OWNED})
    assert not records.engagement_dir(OTHER).exists()
    assert audit.read(OTHER) == []
    # The scope's own engagement gets its key.
    card = keystore.ensure(ENGAGEMENT, scope={"engagement": ENGAGEMENT, **SELF_OWNED})
    assert kinds(ENGAGEMENT) == [keystore.KEY] and card == keystore.writer_card(ENGAGEMENT)


def fake_tmutil(tmp_path, monkeypatch, status: int = 0):
    """A tmutil that logs its arguments, one call a line, and exits with `status`; the log's path."""
    log = tmp_path / "tmutil.log"
    fake = tmp_path / "tmutil"
    fake.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\necho "tmutil said no" >&2\nexit {status}\n')
    fake.chmod(0o755)
    monkeypatch.setattr(keystore, "TMUTIL", str(fake))
    return log


def test_making_a_key_keeps_the_store_and_the_key_encryption_key_out_of_time_machine(tmp_path, monkeypatch) -> None:
    # Failed before its fix: only knight evidence migrate ran tmutil addexclusion, so an engagement
    # whose first run made its key under file custody left the store and kek.file, which unwraps it, in every backup.
    log = fake_tmutil(tmp_path, monkeypatch)
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert log.read_text().splitlines() == [f"addexclusion {records.engagements_dir()}", f"addexclusion {keystore.FileCustody.path()}"]
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == keystore.KEY]
    assert "not_excluded" not in entry["data"]
    # Under passphrase custody there is no key encryption key file to exclude.
    log.unlink()
    keystore.FileCustody.path().unlink()
    keystore.create(OTHER, passphrase(), scope=SELF_OWNED)
    assert log.read_text().splitlines() == [f"addexclusion {records.engagements_dir()}"]


def test_a_store_tmutil_could_not_exclude_is_named_in_the_key_entry(tmp_path, monkeypatch) -> None:
    # Failed before its fix: nothing excluded the store, and nothing recorded that it was not.
    fake_tmutil(tmp_path, monkeypatch, status=1)
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == keystore.KEY]
    assert entry["data"]["not_excluded"] == [f"{records.engagements_dir()}: tmutil exited 1: tmutil said no",
                                             f"{keystore.FileCustody.path()}: tmutil exited 1: tmutil said no"]


def test_a_key_made_under_file_custody_is_refused_for_a_later_letter_mode_scope() -> None:
    # Failed before its fix: file custody was refused for a letter mode scope only when the key was
    # made, so a letter mode scope signed later for the same engagement kept sealing and reading under kek.file.
    from knight import migrate

    own, letter = {"engagement": ENGAGEMENT, **SELF_OWNED}, {"engagement": ENGAGEMENT, **LETTER}
    card = keystore.ensure(ENGAGEMENT, scope=own)
    records.forget()
    said = (f"the evidence key of {ENGAGEMENT} was made under file custody, which is refused for a letter mode scope: "
            "its key encryption key sits on the same disk as the evidence; a key never changes custody, so do the "
            "client work under a new engagement id with [evidence] custody = \"passphrase\" in knight.toml")
    with pytest.raises(keystore.KeystoreError, match=f"^{re.escape(said)}$"):
        keystore.ensure(ENGAGEMENT, scope=letter)
    with pytest.raises(keystore.KeystoreError, match=re.escape(said)):
        migrate.migrate(ENGAGEMENT, keystore.FileCustody(), scope=letter)
    assert kinds(ENGAGEMENT) == [keystore.KEY]
    # The scope the key was made under still gets its card.
    assert keystore.ensure(ENGAGEMENT, scope=own) == card


@pytest.mark.parametrize("short", [b"a", b"1234", b"eleven char"])
def test_a_new_root_is_never_wrapped_under_a_short_passphrase(monkeypatch, short) -> None:
    # Failed before its fix: only an empty passphrase was refused, so a root wrapped under "a" fell to
    # an offline guess at its copied root.wrapped in minutes.
    with pytest.raises(keystore.KeystoreError, match=f"a new evidence key passphrase must be at least "
                                                     f"{keystore.PASSPHRASE_MIN} characters long; this one has {len(short)}"):
        keystore.create(ENGAGEMENT, passphrase(short), scope=SELF_OWNED)
    assert not (records.keys_dir(ENGAGEMENT) / keystore.WRAPPED).exists() and kinds(ENGAGEMENT) == []
    # The rule is for new roots only: a root wrapped before it still opens under its passphrase.
    floor = keystore.PASSPHRASE_MIN
    monkeypatch.setattr(keystore, "PASSPHRASE_MIN", 1)
    card = keystore.create(ENGAGEMENT, passphrase(short), scope=SELF_OWNED)
    monkeypatch.setattr(keystore, "PASSPHRASE_MIN", floor)
    with keystore.unwrapped(ENGAGEMENT, passphrase(short)) as keys:
        assert keys.card == card
    # Twelve characters, here non-ASCII ones, are enough.
    keystore.create(OTHER, passphrase("ünïcødé-pass".encode()), scope=SELF_OWNED)
    assert kinds(OTHER) == [keystore.KEY]


#  Failed before its fix: _ensure read the closed
# marker before its try, and audit.closed_path refuses an id that differs only by case from an existing one with a bare
# audit.AuditError, which run.py, osint.py and callback.py do not catch around keystore.ensure. On main the same refusal
# came from audit.entries inside the try and was a KeystoreError.
def test_ensure_refuses_an_id_that_differs_only_by_case_with_a_keystore_error(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    audit.append("lab-001", "operator_note", {"text": "the engagement that is there"})
    with pytest.raises(keystore.KeystoreError, match=r"the audit chain of LAB-001 does not verify: engagement id 'LAB-001' differs only by case from the existing 'lab-001'"):
        keystore.ensure("LAB-001", scope={"engagement": "LAB-001"})
    assert not records.keys_dir("LAB-001").exists()


# --- The blocking mutation of a2671229 over main 88508913, keystore.py: six survivors the tests below kill --------------
# Each test fails on its mutant, applied by hand, and passes on a2671229. Four more survivors are a `continue` or a
# closing `return None` whose removal changes nothing; those are not tested here.


# keystore.py 516: _entries turns a chain that cannot be read into a KeystoreError that says the key files are kept.
@pytest.mark.parametrize("fault", [OSError(errno.EIO, "Input/output error"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")], ids=["os_error", "not_utf8"])
def test_a_chain_that_cannot_be_read_refuses_a_key_with_a_keystore_error(monkeypatch, fault) -> None:
    def unreadable(engagement, *a, **k):
        raise fault

    monkeypatch.setattr(audit, "entries", unreadable)
    with pytest.raises(keystore.KeystoreError, match=rf"the audit chain of {ENGAGEMENT} cannot be read .*no key is read or made for it"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert not records.keys_dir(ENGAGEMENT).exists()


# keystore.py 537: a chain file that cannot be looked at (lstat refused) is no "there is no chain": create refuses.
def test_a_chain_file_that_cannot_be_looked_at_refuses_a_key(monkeypatch) -> None:
    chain = audit.chain_path(ENGAGEMENT)
    real = os.lstat

    def refused(path, *a, **k):
        if Path(path) == chain:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real(path, *a, **k)

    monkeypatch.setattr(keystore.os, "lstat", refused)
    with pytest.raises(keystore.KeystoreError, match=rf"the audit chain of {ENGAGEMENT} cannot be read"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    monkeypatch.setattr(keystore.os, "lstat", real)
    assert not records.keys_dir(ENGAGEMENT).exists() and not chain.exists()


# keystore.py 562: the queue the set aside check reads is closed again, whatever it finds.
def test_the_queue_a_set_aside_check_reads_is_closed_again(monkeypatch) -> None:
    monkeypatch.setattr(queuestore, "TMUTIL", None)
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    SEALED_IN["queue"]()
    records.forget()
    keystore.forget()
    audit.chain_path(ENGAGEMENT).write_bytes(b"")
    opened, closed = [], []
    init, close = queuestore.SqliteQueue.__init__, queuestore.SqliteQueue.close
    monkeypatch.setattr(queuestore.SqliteQueue, "__init__", lambda self, *a, **k: opened.append(self) or init(self, *a, **k))
    monkeypatch.setattr(queuestore.SqliteQueue, "close", lambda self: closed.append(self) or close(self))
    with pytest.raises(keystore.KeystoreError, match="queued call row"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert len(opened) == 1 and closed == opened


# keystore.py 576: a link in the store is something the store holds; it is never walked as a folder.
def test_a_link_to_a_folder_in_the_store_refuses_a_cut_short_set_aside(monkeypatch, tmp_path) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    before = key_files()
    empty = tmp_path / "an-empty-folder"
    empty.mkdir()
    link = records.engagement_dir(ENGAGEMENT) / "linked"
    os.symlink(empty, link)
    with pytest.raises(keystore.KeystoreError, match=rf"the store of {ENGAGEMENT} holds .*linked, sealed under the key"):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert key_files() == before and chain_bytes() == b""


# keystore.py 635: a key file that is a link is set aside as itself, the same link under the new name; what it points
# at is neither moved nor linked. Shown on Linux and on macOS 27 (APFS) by the E2 probe before this test was written.
@pytest.mark.parametrize("which", ["root.wrapped", "writer.json"])
def test_a_key_file_that_is_a_link_is_set_aside_as_the_link_itself(monkeypatch, tmp_path, which) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    folder = records.keys_dir(ENGAGEMENT)
    elsewhere = tmp_path / f"elsewhere-{which}"
    os.rename(folder / which, elsewhere)
    os.symlink(elsewhere, folder / which)
    kept, link_inode, file_links = elsewhere.read_bytes(), os.lstat(folder / which).st_ino, os.lstat(elsewhere).st_nlink

    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    (aside,) = [p for p in folder.iterdir() if p.name.startswith(f"{which}.set-aside-")]
    assert aside.is_symlink() and os.lstat(aside).st_ino == link_inode and os.readlink(aside) == str(elsewhere)
    assert elsewhere.read_bytes() == kept and os.lstat(elsewhere).st_nlink == file_links
    # The new key file is a file of its own.
    assert not (folder / which).is_symlink() and (folder / which).is_file()


# keystore.py 643: the move aside is flushed to the folder before a new key file is written into it.
def test_a_set_aside_is_flushed_to_its_folder_before_the_new_key_files_are_written(monkeypatch) -> None:
    cut_short(monkeypatch, keystore.FileCustody())
    folder = records.keys_dir(ENGAGEMENT)
    order: list[tuple[str, str]] = []
    fsync_dir, write_private = paths.fsync_dir, paths.write_private
    monkeypatch.setattr(paths, "fsync_dir", lambda path: order.append(("fsync", str(path))) or fsync_dir(path))
    monkeypatch.setattr(paths, "write_private", lambda path, data: order.append(("write", str(path))) or write_private(path, data))
    # Create writes each key file whole through _create_whole; both writers are recorded.
    whole = keystore._create_whole
    monkeypatch.setattr(keystore, "_create_whole", lambda path, data, *rest: order.append(("write", str(path))) or whole(path, data, *rest))

    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    writes = [i for i, (what, path) in enumerate(order) if what == "write" and Path(path).parent == folder]
    assert writes, order
    assert ("fsync", str(folder)) in order[: writes[0]], order



# --- A creation cut short beside a chain that already holds an entry ------------------------------------------------
# Before the mend create's install wrote both key files and only then the evidence_key line. A cut there beside a chain
# holding any entry (a passkey scope's passkey_policy, a migration's records) left files every later create refused
# for good, in words that were not true. Now an evidence_key_intent entry names each file's SHA-256 before either is
# written, and each file is written whole or not at all. No name of the mend is read at module level, so this file
# loads on the code before it.

KEY_LINE = b'"kind": "evidence_key"'  # the evidence_key line alone; its intent's line reads "evidence_key_intent"
INTENT_LINE = b'"kind": "evidence_key_intent"'


def an_entry_first() -> None:
    """One entry in the chain before the key, as a scope with a passkey writes at its first verify."""
    audit.append(ENGAGEMENT, "passkey_policy", {"unit": True})


def cut_at_the_key_line(monkeypatch, custody: keystore.Custody, *, full: bool = False) -> None:
    """A creation stopped at its evidence_key line, after its files are written: killed there, or, with `full`, the disk
    full at that write, which audit._write_entry cuts back, so the line is not in the chain."""
    real = audit._write_entry

    def write(fd, line, length, folder):
        if KEY_LINE not in line:
            return real(fd, line, length, folder)
        if full:
            raise OSError(errno.ENOSPC, "No space left on device")
        raise RuntimeError("stopped before the evidence_key entry is written")

    with monkeypatch.context() as patch:
        patch.setattr(audit, "_write_entry", write)
        with pytest.raises(OSError if full else RuntimeError):
            keystore.create(ENGAGEMENT, custody, scope=SELF_OWNED)


def refused_and_kept(match: str = "made no key") -> None:
    before = key_files()
    with pytest.raises(keystore.KeystoreError, match=match):
        keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert key_files() == before


@pytest.mark.parametrize("full", [False, True], ids=["killed", "disk full"])
@pytest.mark.parametrize("custody", [keystore.FileCustody, passphrase], ids=["file", "passphrase"])
def test_a_creation_cut_at_its_key_line_beside_an_entry_is_set_aside_and_the_key_made(monkeypatch, custody, full) -> None:
    # Failed before the mend: the next create refused for good, saying the files
    # "are not what a creation cut short leaves".
    an_entry_first()
    cut_at_the_key_line(monkeypatch, custody(), full=full)
    left = key_files()
    assert set(left) == {"root.wrapped", "writer.json"}

    if custody is keystore.FileCustody:
        card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    else:
        card = keystore.create(ENGAGEMENT, custody(), scope=SELF_OWNED)
    assert set_aside() == left
    entries = audit.entries(ENGAGEMENT)
    assert [entry["kind"] for entry in entries] == ["passkey_policy", keystore.INTENT, keystore.INTENT, keystore.KEY]
    assert {field: entries[1]["data"][field] for field in ("wrapped_sha256", "card_sha256")} == {
        "wrapped_sha256": hashlib.sha256(left["root.wrapped"]).hexdigest(), "card_sha256": hashlib.sha256(left["writer.json"]).hexdigest()}
    assert sorted(entries[3]["data"]["set_aside"]) == sorted(entries[2]["data"]["set_aside"]) \
        == sorted(name for name in key_files() if ".set-aside-" in name)
    assert keystore.writer_card(ENGAGEMENT) == card


def test_a_creation_cut_between_its_two_files_beside_an_entry_sets_the_one_file_aside(monkeypatch) -> None:
    # Failed before the mend: the wrapped root alone, beside a chain with an entry, was refused for good.
    an_entry_first()
    whole, private = keystore._create_whole, paths.write_private

    def whole_stopped(path, data, *rest):
        if path.name == keystore.CARD:
            raise RuntimeError("stopped between the two files")
        return whole(path, data, *rest)

    def private_stopped(path, data):
        if path.name == keystore.CARD:
            raise RuntimeError("stopped between the two files")
        return private(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(keystore, "_create_whole", whole_stopped)
        patch.setattr(paths, "write_private", private_stopped)
        with pytest.raises(RuntimeError, match="between the two files"):
            keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    left = key_files()
    assert set(left) == {"root.wrapped"}

    card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert set_aside() == left
    assert keystore.writer_card(ENGAGEMENT) == card


class FullAtTheCard:
    """The os module as keystore and paths see it, but a write of the writer card's bytes finds the disk full after its
    first byte. Only those two modules see it, so no other thread's write is touched."""

    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def write(fd, data):
        if b'"name_key"' in bytes(data):
            os.write(fd, bytes(data)[:1])
            raise OSError(errno.ENOSPC, "No space left on device")
        return os.write(fd, data)


def test_a_full_disk_inside_the_writer_cards_write_leaves_no_part_of_it_and_the_next_creation_goes_on(monkeypatch) -> None:
    # Failed before the mend: paths.write_private wrote into the final name, so writer.json was left holding one byte,
    # which matches nothing, and beside a chain with an entry it was refused for good.
    an_entry_first()
    with monkeypatch.context() as patch:
        patch.setattr(keystore, "os", FullAtTheCard())
        patch.setattr(paths, "os", FullAtTheCard())
        with pytest.raises(OSError, match="No space left"):
            keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    left = key_files()
    assert set(left) == {"root.wrapped"}  # no writer.json of part of its bytes, and no temp file beside it

    card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert set_aside() == left
    assert keystore.writer_card(ENGAGEMENT) == card


def test_an_intent_another_creation_wrote_after_this_ones_does_not_stop_this_one(monkeypatch) -> None:
    # Of two creations at once, the first to reach install writes the key, as
    # before the intent, and ensure then hands out that card. A rule that asked for the last intent refused this one.
    an_entry_first()
    real = audit.append

    def append(engagement, kind, data, check=None, **rest):
        if kind == keystore.KEY:
            real(engagement, keystore.INTENT, {"wrapped_sha256": "0" * 64, "card_sha256": "1" * 64})
        return real(engagement, kind, data, check, **rest)

    with monkeypatch.context() as patch:
        patch.setattr(audit, "append", append)
        card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert kinds(ENGAGEMENT) == ["passkey_policy", keystore.INTENT, keystore.INTENT, keystore.KEY]
    keystore.forget()
    assert keystore.ensure(ENGAGEMENT, scope=SCOPE) == card


def test_a_full_disk_at_the_intent_line_writes_no_intent_and_no_key_file(monkeypatch) -> None:
    # Failed before the mend: there was no intent line, so the creation went through.
    an_entry_first()
    lines = chain_bytes()
    real = audit._write_entry

    def write(fd, line, length, folder):
        if INTENT_LINE in line:
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(fd, line, length, folder)

    with monkeypatch.context() as patch:
        patch.setattr(audit, "_write_entry", write)
        with pytest.raises(OSError, match="No space left"):
            keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert chain_bytes() == lines
    assert not records.keys_dir(ENGAGEMENT).exists() or key_files() == {}
    card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert keystore.writer_card(ENGAGEMENT) == card


@pytest.mark.parametrize("how", ["link", "mode 0644"])
def test_a_key_file_that_cannot_be_read_as_owner_only_matches_no_intent_and_is_kept(monkeypatch, how) -> None:
    # Failed before the mend for its words: the refusal said the files "are not what a creation
    # cut short leaves" whatever they were. Now a file _read_private refuses matches no intent, and the words say so.
    an_entry_first()
    cut_at_the_key_line(monkeypatch, keystore.FileCustody())
    folder = records.keys_dir(ENGAGEMENT)
    if how == "link":
        os.rename(folder / "root.wrapped", folder / "elsewhere")
        os.symlink("elsewhere", folder / "root.wrapped")
    else:
        os.chmod(folder / "writer.json", 0o644)
    refused_and_kept(match="no evidence_key_intent entry in it names their SHA-256")
    assert (folder / "root.wrapped").is_symlink() == (how == "link")


@pytest.mark.parametrize("where", ["evidence", "queue"])
def test_files_an_intent_names_beside_something_sealed_are_refused_and_kept(where) -> None:
    # The pin of the one row that moved: the chain cut back between a key's intent and its evidence_key entry, or restored
    # from a copy made then. The files are the real key's, and what it sealed is found by its seal, so they are kept.
    # Passed before the mend too (it refused every file beside a chain with entries).
    an_entry_first()
    keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    SEALED_IN[where]()
    lines = chain_bytes().splitlines(keepends=True)
    cut = next(i for i, line in enumerate(lines) if KEY_LINE in line)
    audit.chain_path(ENGAGEMENT).write_bytes(b"".join(lines[:cut]))
    keystore.forget()
    refused_and_kept()


def test_files_no_intent_names_beside_another_intent_are_refused_and_kept() -> None:
    # Passed before the mend too.
    an_entry_first()
    audit.append(ENGAGEMENT, "evidence_key_intent", {"wrapped_sha256": "0" * 64, "card_sha256": "1" * 64})
    paths.write_private(paths.private_dir(records.keys_dir(ENGAGEMENT)) / "root.wrapped", b"planted")
    refused_and_kept()
    assert key_files() == {"root.wrapped": b"planted"}


def test_two_key_files_two_different_intents_name_are_refused_and_kept(monkeypatch) -> None:
    # One intent must name both: the wrapped root matches this creation's intent and the card only another. Passed
    # before the mend too.
    an_entry_first()
    cut_at_the_key_line(monkeypatch, keystore.FileCustody())
    folder = records.keys_dir(ENGAGEMENT)
    other = b'{"another": "card"}'
    (folder / "writer.json").unlink()
    paths.write_private(folder / "writer.json", other)
    audit.append(ENGAGEMENT, "evidence_key_intent", {"wrapped_sha256": "0" * 64, "card_sha256": hashlib.sha256(other).hexdigest()})
    refused_and_kept()


def test_a_key_file_one_byte_short_of_what_its_intent_names_is_refused_and_kept(monkeypatch) -> None:
    # Only bytes equal to what the intent names count. Passed before the mend too.
    an_entry_first()
    cut_at_the_key_line(monkeypatch, keystore.FileCustody())
    card = records.keys_dir(ENGAGEMENT) / "writer.json"
    card.write_bytes(card.read_bytes()[:-1])
    refused_and_kept()


def test_a_lone_intent_with_no_key_file_lets_the_next_creation_go_on() -> None:
    # A creation killed after its intent and before its files. Passed before the mend too (no file, nothing sealed).
    an_entry_first()
    audit.append(ENGAGEMENT, "evidence_key_intent", {"wrapped_sha256": "0" * 64, "card_sha256": "1" * 64})
    card = keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert keystore.writer_card(ENGAGEMENT) == card


def test_the_intent_entry_makes_no_plan_stale() -> None:
    # Failed before the mend: there was no intent kind. Any kind decision.NO_FACT does not list is a fact, and an
    # intent written before a run's first key would make every plan made before it stale.
    assert decision.NO_FACT.count(keystore.INTENT) == 1
    audit.append(ENGAGEMENT, "note", {})
    head = audit.entries(ENGAGEMENT)[0]
    audit.append(ENGAGEMENT, keystore.INTENT, {"wrapped_sha256": "0" * 64, "card_sha256": "1" * 64})
    assert decision.moved(audit.entries(ENGAGEMENT), {"seq": head["seq"], "hash": head["hash"]}) == []


def test_a_key_made_beside_a_chain_with_no_entry_writes_no_intent() -> None:
    # The intent goes in only beside a chain that already holds an entry: a fresh engagement's chain is what it was
    # before the mend, its evidence_key entry first. Passed before the mend too.
    keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert kinds(ENGAGEMENT) == [keystore.KEY]


def test_a_chain_that_gains_an_entry_between_the_read_and_the_lock_gets_one_more_try_with_the_intent(monkeypatch) -> None:
    # Read empty, then an entry lands before the key's lock: that try writes no key file, since no intent would name
    # one, and the next try writes the intent first. Failed before the mend: there was no intent kind.
    real = audit.append
    landed = []

    def append(engagement, kind, data, check=None, **rest):
        if kind == keystore.KEY and not landed:
            landed.append(real(engagement, "note", {"unit": True}))
        return real(engagement, kind, data, check, **rest)

    with monkeypatch.context() as patch:
        patch.setattr(audit, "append", append)
        card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert kinds(ENGAGEMENT) == ["note", keystore.INTENT, keystore.KEY]
    assert set(key_files()) == {"root.wrapped", "writer.json"}
    assert keystore.writer_card(ENGAGEMENT) == card


TRUE_WORDS = "a creation cut short while the chain held no entry writes none"


@pytest.mark.parametrize("between", ["halt", "note"])
def test_a_first_key_cut_short_on_an_empty_chain_then_any_entry_is_refused_and_kept_in_words_that_say_why(monkeypatch, between) -> None:
    # Beside a chain with no entry a creation writes no
    # intent, so a cut there followed by any entry, a halt above all, leaves files no intent names beside a chain with
    # entries. They are refused and kept, as on the head, and the id is spent; docs/engineering/known-gaps.md says so. Failed before the
    # fold for its words, which said no creation this chain began had left the files. With the intent on every chain
    # (the next records) this turns round: the key is made.
    cut_short(monkeypatch, keystore.FileCustody())
    audit.append(ENGAGEMENT, between, {"reason": "operator"} if between == "halt" else {})
    before = key_files()
    with pytest.raises(keystore.KeystoreError, match=TRUE_WORDS):
        keystore.ensure(ENGAGEMENT, scope=SCOPE)
    assert key_files() == before
    assert kinds(ENGAGEMENT) == [between]
