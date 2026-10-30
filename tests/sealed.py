"""The sealed store as a test reads it: an engagement's key, and a sealed record or evidence object opened by its path.

Every unit test's engagement keeps file custody (tests/conftest.py), so `key` makes its key with no passphrase, as
the engagement's first `knight run` would. A letter mode scope refuses file custody, so for one `key` names passphrase
custody in knight.toml and makes the key with the test passphrase, as the operator would before the first run. `raw`, `text` and `body` open a run record or an OSINT facts record the
way records.py does: the audit chain names the record, so the hash it is checked against is the chain's. `write`
puts plaintext in a sealed file under the engagement's own key, as someone holding the writer card could: a record
planted or changed after the call, for a test of what a reader does with one that opens.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
