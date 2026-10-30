"""The sealed store as a test reads it: an engagement's key, and a sealed record or evidence object opened by its path.

Every unit test's engagement keeps file custody (tests/conftest.py), so `key` makes its key with no passphrase, as
the engagement's first `knight run` would. A letter mode scope refuses file custody, so for one `key` names passphrase
custody in knight.toml and makes the key with the test passphrase, as the operator would before the first run. `raw`, `text` and `body` open a run record or an OSINT facts record the
way records.py does: the audit chain names the record, so the hash it is checked against is the chain's. `write`
puts plaintext in a sealed file under the engagement's own key, as someone holding the writer card could: a record
planted or changed after the call, for a test of what a reader does with one that opens. `assert_card_opens_nothing`
checks that no value the writer card holds is, or opens as, either half of the private key.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import x25519

from knight import audit, evidence, keystore, paths, records


def key(engagement: str, scope: dict[str, Any] | None = None) -> keystore.WriterCard:
    """The engagement's writer card, its key made first when it has none. `scope` defaults to one naming the engagement."""
    scope = {"engagement": engagement, **(scope or {})}
    if not any(entry.get("kind") == keystore.KEY for entry in audit.read(engagement)):
        if (scope.get("authorization") or {}).get("mode") == "letter":
            settings = records.home() / "knight.toml"
            settings.parent.mkdir(parents=True, exist_ok=True)
            settings.write_text('[evidence]\ncustody = "passphrase"\n')
        keystore.create(engagement, keystore.configured(keystore.passphrase_prompt()), scope=scope)
    return keystore.ensure(engagement, scope=scope)


def file_custody() -> None:
    """Name file custody in `$KNIGHT_HOME/knight.toml`, for a child process that runs without the test custody."""
    settings = records.home() / "knight.toml"
    settings.parent.mkdir(parents=True, exist_ok=True)
    text = settings.read_text() if settings.exists() else ""
    if "[evidence]" not in text:
        settings.write_text(text + '\n[evidence]\ncustody = "file"\n')


def _located(path: Path) -> tuple[str, str]:
    """The engagement and the kind of the run record or facts record at `path`, from where it lies."""
    path = Path(path)
    if path.parent.parent.name == "runs":
        folder, kind = path.parent.parent.parent.name, records.RUN
    elif path.parent.name == "records" and path.parent.parent.name == "osint":
        folder, kind = path.parent.parent.parent.name, records.FACTS
    else:
        raise AssertionError(f"{path} is no run record or facts record of the sealed store")
    return folder.removesuffix(".noindex"), kind


def _where(path: Path) -> tuple[str, str, str]:
    """The engagement, the kind and the chain hash of the run record or facts record at `path`."""
    engagement, kind = _located(path)
    path = Path(path)
    for entry in audit.read(engagement):
        data = entry.get("data")
        if isinstance(data, dict) and data.get("record") == path.name and data.get("record_sha256"):
            if kind == records.FACTS or data.get("run_id") == path.parent.name:
                return engagement, kind, data["record_sha256"]
    raise AssertionError(f"the audit chain of {engagement} names no record {path.name}")


def _private(engagement: str) -> evidence.PrivateKey:
    with keystore.unwrapped(engagement, keystore.configured(keystore.passphrase_prompt())) as keys:
        return keys.private_key


def assert_card_opens_nothing(engagement: str) -> None:
    """No value the engagement's writer card holds is either half of its private key, and none opens an object sealed to
    the X25519 half alone: each half is checked on its own, so a card that leaked one half fails here."""
    card = keystore.writer_card(engagement)
    values = [card.name_key, card.token_key, card.loot_key, card.x25519, card.mlkem768]
    private = _private(engagement)
    assert private.mlkem768 is not None
    classical, seed = private.x25519.private_bytes_raw(), private.mlkem768.private_bytes_raw()
    for value in values:
        for half in (classical, seed, seed[:32], seed[32:]):
            assert half not in value
    raw_card = (records.keys_dir(engagement) / keystore.CARD).read_bytes()
    for half in (classical, seed, seed[:32], seed[32:]):
        assert half.hex().encode() not in raw_card
    header = evidence.Header(engagement, records.EVIDENCE)
    data = b"sealed to the X25519 half alone"
    blob = evidence.seal(evidence.PublicKey(private.x25519.public_key()), header, data, suite=evidence.X25519)
    digest = hashlib.sha256(data).hexdigest()
    for value in values:
        for start in range(0, len(value) - 31, 32):
            guess = evidence.PrivateKey(x25519=x25519.X25519PrivateKey.from_private_bytes(value[start:start + 32]))
            try:
                evidence.open_(guess, blob, header, digest)
            except evidence.EvidenceError:
                continue
            raise AssertionError(f"a value of the writer card of {engagement} opens what is sealed to its X25519 half")
    assert evidence.open_(evidence.PrivateKey(private.x25519), blob, header, digest) == data


def raw(path: Path) -> bytes:
    """The plaintext of a sealed run record or facts record, checked against the hash its chain entry holds."""
    engagement, kind, digest = _where(path)
    return evidence.open_(_private(engagement), Path(path).read_bytes(), evidence.Header(engagement, kind), digest)


def text(path: Path) -> str:
    return raw(path).decode("utf-8")


def body(path: Path) -> Any:
    return json.loads(raw(path))


def evidence_file(engagement: str, digest: str) -> Path:
    """Where the engagement keeps the evidence whose plaintext hash is `digest`."""
    return records.evidence_path(engagement, keystore.writer_card(engagement).name_key, digest)


def evidence_bytes(engagement: str, digest: str) -> bytes:
    blob = evidence_file(engagement, digest).read_bytes()
    return evidence.open_(_private(engagement), blob, evidence.Header(engagement, records.EVIDENCE), digest)


def blob(engagement: str, kind: str, data: bytes) -> bytes:
    """`data` sealed to the engagement's key as `kind`, the key made first when it has none."""
    card = key(engagement)
    return evidence.seal(card.public_key, evidence.Header(engagement, kind), data, suite=card.suite)


def write(path: Path, data: bytes | str) -> Path:
    """Put `data` at `path` sealed to the engagement's key as the kind of record that lies there, replacing what was."""
    engagement, kind = _located(path)
    card = key(engagement)
    path = Path(path)
    path.unlink(missing_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode() if isinstance(data, str) else data
    paths.write_private(path, evidence.seal(card.public_key, evidence.Header(engagement, kind), raw, suite=card.suite))
    return path


def write_evidence(engagement: str, digest: str, data: bytes) -> Path:
    """Put `data` where the evidence named `digest` lies, sealed to the engagement's key, replacing what was."""
    card = key(engagement)
    path = evidence_file(engagement, digest)
    path.unlink(missing_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    paths.write_private(path, evidence.seal(card.public_key, evidence.Header(engagement, records.EVIDENCE), data, suite=card.suite))
    return path
