"""The layout Knight kept before it sealed its evidence, written and read as Knight wrote and read it then.

Before sealing, tool output lay in plaintext under `$KNIGHT_HOME/evidence/<sha256>` and run records under
`runs/<run_id>/`, both shared by every engagement. Each engagement kept `osint/<engagement>/` (facts records under
`records/`, raw replies under `raw/` sealed with AES-256-GCM under its own `raw.key`, and the token key `token.key`)
and `loot/<engagement>/` (one JSON file per secret, and the handle key `handle.key`). The chain named every record with
its SHA-256, as it does now, and no `evidence_key` entry came before them.

The writers here leave exactly that on disk, so a test of `knight evidence migrate` starts from what an operator's
machine holds. `reading()` makes records.py read that layout for the length of a `with` block, as the reader before
sealing did: no key, each file checked against the hash its chain entry holds. A test uses it to see what the graph,
the findings and the OSINT facts said before the migration, and compares that with what they say after.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from knight import audit, evidence, loot, osint, records, run

ADDRESS = "172.18.0.2"


def root() -> Path:
    return records.home()


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def evidence_file(data: bytes) -> str:
    """Keep tool output under its SHA-256 in the shared plaintext folder; returns the hash."""
    digest = hashlib.sha256(data).hexdigest()
    _write(root() / "evidence" / digest, data)
    return digest


def _run_record(engagement: str, run_id: str, name: str, raw: bytes) -> tuple[Path, str]:
    return _write(root() / "runs" / run_id / name, raw), hashlib.sha256(raw).hexdigest()


def call(engagement: str, run_id: str, tool: str, target: str, output: bytes, *, lane: str = "scout",
         status: str = "done", stderr: bytes | None = None, extra: dict[str, Any] | None = None, **result: Any) -> Path:
    """A finished call as Knight recorded it before sealing: its output and record in plaintext, then its chain entry."""
    fields = {k: result.pop(k) for k in ("profile", "inputs") if k in result}
    spec = {"engagement": engagement, "run_id": run_id, "lane": lane, "tool": tool, "target": target,
            "resolved_address": ADDRESS, **fields}
    res = run.Result(status, spec, evidence_sha256=evidence_file(output), **result)
    more = dict(extra or {})
    if stderr is not None:
        more["stderr_sha256"] = evidence_file(stderr)
    with mock.patch.object(records, "write_run_record", _run_record):
        return run.write_record(res, more)


def token_key(engagement: str, key: bytes | None = None) -> bytes:
    """The engagement's plaintext token key, made with `key` (or random bytes) when it has none."""
    path = root() / "osint" / engagement / "token.key"
    if not path.exists():
        _write(path, key or secrets.token_bytes(32))
    return path.read_bytes()


def raw_key(engagement: str) -> bytes:
    path = root() / "osint" / engagement / "raw.key"
    if not path.exists():
        _write(path, secrets.token_bytes(32))
    return path.read_bytes()


def handle_key(engagement: str, key: bytes | None = None) -> bytes:
    path = root() / "loot" / engagement / "handle.key"
    if not path.exists():
        _write(path, key or secrets.token_bytes(32))
    return path.read_bytes()


def raw_reply(engagement: str, data: bytes) -> str:
    """Keep a raw reply as osint.keep_raw did: AES-256-GCM under the engagement's raw key, named by its SHA-256."""
    digest = hashlib.sha256(data).hexdigest()
    nonce = secrets.token_bytes(12)
    blob = nonce + AESGCM(raw_key(engagement)).encrypt(nonce, data, f"{engagement}:{digest}".encode())
    _write(root() / "osint" / engagement / "raw" / digest, blob)
    return digest


def token(engagement: str, value: str) -> str:
    """A person token as the redactor made it under the engagement's token key."""
    return hmac.new(token_key(engagement), value.encode(), hashlib.sha256).hexdigest()[:16]


def secret(engagement: str, kind: str, value: str, run_id: str = "r1", tool: str = "nuclei") -> str:
    """Keep one secret as loot._keep did, under its handle in the engagement's loot folder; returns the handle."""
    h = loot._handle(handle_key(engagement), kind, value)
    body = {"handle": h, "kind": kind, "value": value, "first_run": run_id, "tool": tool}
    _write(root() / "loot" / engagement / f"{h}.json", (json.dumps(body, indent=2, sort_keys=True) + "\n").encode())
    return h


def facts(engagement: str, run_id: str, subject: str, found: list[dict[str, Any]], source: str = "crtsh",
          stamp: str = "20261001T000000000000Z") -> Path:
    """An OSINT facts record as osint._keep_facts kept it: the record, its copy in the evidence store, its chain entry."""
    people = {"people_by_category": {"email": 1}, "tokens": [{"category": "email", "token": token(engagement, "a@b.example")}]}
    record = {"time": "2026-10-01T00:00:00.000000Z", "engagement": engagement, "run_id": run_id, "source": source,
              "subject_kind": "domain", "subject": subject, "destination": "crt.sh", "destination_address": "192.0.2.10",
              "daemon": None, "start_entry": None, "facts": found, "counts": {"names": len(found)}, "people": people}
    raw = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    path = _write(root() / "osint" / engagement / "records" / f"{stamp}-{source}.json", raw)
    digest = hashlib.sha256(raw).hexdigest()
    evidence_file(raw)
    audit.append(engagement, osint.FACTS, {
        "run_id": run_id, "source": source, "subject_kind": "domain", "subject": subject, "record": path.name,
        "record_sha256": digest, "evidence_sha256": digest, "facts": len(found),
        "candidates": sum(bool(f.get("candidate")) for f in found), "people": 1})
    return path


def files() -> list[Path]:
    """Every file left in the plaintext layout, relative to $KNIGHT_HOME."""
    out = []
    for top in ("evidence", "runs", "osint", "loot"):
        folder = root() / top
        if folder.is_dir():
            out += [p.relative_to(root()) for p in folder.rglob("*") if p.is_file()]
    return sorted(out)


@contextlib.contextmanager
def reading() -> Iterator[None]:
    """records.py reads the plaintext layout, as the reader before sealing did, for the length of the block."""

    def keys(self: records.Reader) -> tuple[None, bytes]:
        return None, b""

    def open_(self: records.Reader, blob: bytes, kind: str, sha256: Any) -> bytes:
        if hashlib.sha256(blob).hexdigest() != sha256:
            raise evidence.EvidenceError("its plaintext does not match its hash")
        return blob

    def plain_key(engagement: str) -> bytes:
        return handle_key(engagement)

    with contextlib.ExitStack() as stack:
        for target, name, value in (
            (records.Reader, "_keys", keys),
            (records.Reader, "_open", open_),
            (records, "run_dir", lambda engagement, run_id: root() / "runs" / run_id),
            (records, "osint_dir", lambda engagement: root() / "osint" / engagement),
            (records, "evidence_path", lambda engagement, name_key, digest: root() / "evidence" / digest),
            (loot, "_key", plain_key),
        ):
            stack.enter_context(mock.patch.object(target, name, value))
        yield
