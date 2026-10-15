"""The audit chain and the runtime halt.

Audit chain. Every proposal outcome, approval spend, halt and resume is one
line in `$KNIGHT_HOME/audit/<engagement>.jsonl`. Each entry carries the hash
of the entry before it and its own hash over everything else in it, so an
edited, deleted, reordered or inserted line breaks every hash after it.
`verify` checks a chain without trusting the code that wrote it. Nothing yet
anchors the newest hash outside this machine (LIMITATIONS.md).

Runtime halt. `$KNIGHT_HOME/halt/<engagement>.json` is the kill switch. It
needs no signature, because the person stopping a test in a hurry may not
hold the key. While it exists the harness hands the gate a halted scope, and
`halt` also kills every running container labelled with the engagement.
Resuming needs the operator's key.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from knight import approval

GENESIS = "0" * 64
SECOND_SWEEP_SECONDS = 1.0


class AuditError(Exception):
    """The chain is broken, or a halt or resume could not be carried out."""


def _home() -> Path:
    return approval.default_ledger().parent


def _safe(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) or name in (".", ".."):
        raise AuditError(f"engagement id {name!r} cannot name a file")
    return name


def _private_dir(path: Path) -> Path:
    for level in reversed([path, *path.parents]):
        if not level.exists():
            # Another writer may create it between the check and the mkdir.
            level.mkdir(mode=0o700, exist_ok=True)
    return path


def _one_case(name: str) -> str:
    """Refuse an engagement ID that differs from an existing one only by case.

    On macOS and Windows the two IDs would share one chain file and one halt
    file, so one engagement could write into the other's record.
    """
    for folder, suffix in (("audit", ".jsonl"), ("halt", ".json")):
        place = _home() / folder
        if not place.is_dir():
            continue
        for entry in place.iterdir():
            stem = entry.name[: -len(suffix)] if entry.name.endswith(suffix) else None
            if stem is not None and stem != name and stem.casefold() == name.casefold():
                raise AuditError(f"engagement id {name!r} differs only by case from the existing {stem!r}; use the existing id or a different one")
    return name


def chain_path(engagement: str) -> Path:
    return _home() / "audit" / f"{_one_case(_safe(engagement))}.jsonl"


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def append(
    engagement: str,
    kind: str,
    data: dict[str, Any],
    check: Callable[[list[dict[str, Any]]], str | None] | None = None,
) -> dict[str, Any]:
    """Add one entry under an exclusive lock, so two writers cannot fork the chain.

    `check`, when given, reads the verified chain under the same lock and
    returns why the entry must not be written, or None. Nothing can land
    between that check and the write, which is what makes a claim atomic.
    The check may fill in `data` from what it read; the entry is built after it.
    """
    path = chain_path(engagement)
    _private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        text = fh.read()
        if check is not None:
            refused = check(verified_entries(text))
            if refused:
                raise AuditError(refused)
        lines = [line for line in text.splitlines() if line.strip()]
        prev, seq = (GENESIS, 0)
        if lines:
            last = json.loads(lines[-1])
            prev, seq = last["hash"], last["seq"] + 1
        entry = {"seq": seq, "time": _now(), "engagement": engagement, "kind": kind, "prev": prev, "data": data}
        entry["hash"] = _digest(entry)
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def verify(path: Path) -> int:
    """Return the number of entries if the chain is whole; raise at the first break."""
    return len(verified_entries(path.read_text(encoding="utf-8")))


def verified_entries(text: str) -> list[dict[str, Any]]:
    """Parse and check a chain read once, so the entries used are the entries checked."""
    prev = GENESIS
    entries: list[dict[str, Any]] = []
    for n, line in enumerate(text.splitlines()):
        if not line.strip():
            raise AuditError(f"line {n + 1} is blank")
        try:
            entry = json.loads(line)
        except ValueError as exc:
            raise AuditError(f"line {n + 1} is not JSON") from exc
        if not isinstance(entry, dict):
            raise AuditError(f"line {n + 1} is not an entry")
        if type(entry.get("seq")) is not int or entry["seq"] != n:
            raise AuditError(f"line {n + 1} has seq {entry.get('seq')}, expected {n}")
        if entry.get("prev") != prev:
            raise AuditError(f"entry {n} does not follow entry {n - 1}")
        if entry.get("hash") != _digest(entry):
            raise AuditError(f"entry {n} was changed after it was written")
        prev = entry["hash"]
        entries.append(entry)
    return entries


def read_text(engagement: str) -> str | None:
    """The chain's text, read under a shared lock so a write in progress is never seen half done. None if there is no chain."""
    try:
        fd = os.open(chain_path(engagement), os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_SH)
        return fh.read()


def read(engagement: str) -> list[dict[str, Any]]:
    path = chain_path(engagement)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# --- runtime halt ------------------------------------------------------------


def halt_path(engagement: str) -> Path:
    return _home() / "halt" / f"{_one_case(_safe(engagement))}.json"


def halted(engagement: str) -> bool:
    return halt_path(engagement).exists()


def apply_halt(verified_scope: dict[str, Any]) -> dict[str, Any]:
    """The scope the gate sees: halted if the signed value says so or a halt file exists."""
    engagement = verified_scope.get("engagement")
    if isinstance(engagement, str) and halted(engagement):
        return {**verified_scope, "halted": True}
    return verified_scope


def stop_containers(engagement: str, lane: str | None = None) -> list[str]:
    """Kill every running container labelled with this engagement, or with this engagement and lane. Returns their ids."""
    docker = shutil.which("docker")
    if docker is None:
        return []
    filters = ["--filter", f"label=knight.engagement={engagement}"]
    if lane is not None:
        filters += ["--filter", f"label=knight.lane={lane}"]
    found = subprocess.run(
        [docker, "ps", "-q", *filters],
        capture_output=True, text=True, timeout=10, check=False,
    )
    ids = found.stdout.split()
    if ids:
        subprocess.run([docker, "kill", *ids], capture_output=True, timeout=10, check=False)
    return ids


def halt(engagement: str, reason: str, by: str) -> dict[str, Any]:
    """Write the halt file first, so no new call starts, then kill what is running."""
    path = halt_path(engagement)
    _private_dir(path.parent)
    doc = {"engagement": engagement, "halted": True, "reason": reason, "by": by, "time": _now()}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    from knight import guard

    # Guards drop every packet first, then the containers die.
    dropped = guard.drop_all(engagement)
    killed = stop_containers(engagement)
    # A call the gate allowed just before the halt file landed may start its
    # container a moment later; a second sweep catches it.
    time.sleep(SECOND_SWEEP_SECONDS)
    killed += stop_containers(engagement)
    append(engagement, "halt", {**doc, "guards_dropped": dropped, "containers_killed": killed})
    return {**doc, "guards_dropped": dropped, "containers_killed": killed}


def resume(engagement: str, operator: str, private_key: Path, public_key: Path) -> None:
    """Lift a halt. The operator proves they hold the key by signing the resume."""
    from knight.scope import _private_key, _public_key

    if not halted(engagement):
        raise AuditError(f"engagement {engagement!r} is not halted")
    statement = json.dumps({"engagement": engagement, "resume": True, "operator": operator, "time": _now()}, sort_keys=True).encode()
    signature = _private_key(private_key).sign(statement)
    try:
        _public_key(public_key).verify(signature, statement)
    except Exception as exc:  # noqa: BLE001 - any failure means the key does not match
        raise AuditError("the private key does not match the operator's public key") from exc
    halt_path(engagement).unlink()
    append(engagement, "resume", {"operator": operator, "statement": statement.decode(), "signature": signature.hex()})
