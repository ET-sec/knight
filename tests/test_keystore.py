"""src/knight/keystore.py: one wrapped root per engagement, its custody and the writer card.

Each test below failed before its fix: there was no keystore.py, so no
engagement had an evidence key, nothing anchored one in the audit chain, and
no custody kind could wrap or destroy one. The keys and passphrases here are
made fresh in each test; the canary is synthetic.
"""

import hashlib
import json
import os
import re
import resource
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

import conftest
import sealed
from knight import audit, decision, evidence, keystore, paths, records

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

    card = keystore.create(ENGAGEMENT, keystore.FileCustody(), scope=SELF_OWNED)
    assert keystore.writer_card(ENGAGEMENT) == card
    with keystore.unwrapped(ENGAGEMENT, keystore.FileCustody()) as keys:
        assert keys.card == card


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
