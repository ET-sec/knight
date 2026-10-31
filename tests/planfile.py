"""Plan files as a test makes them: sealed under the engagement's own key, and named by a `plan` entry in its chain.

records.py reads a plan only sealed, and only through the chain entry that names its file and the SHA-256 of its
plaintext. `sealed_copy` seals a plan document, forged or real, the way someone holding the writer card could, writes
it at `path` and appends the `plan` entry that names it, so the CLI opens it and checks what it holds. The entry
copies the newest record of the same plan hash, when the chain has one, so it agrees with the plan's other records.
`take_key` removes the key encryption key file custody unwraps with, so every reader of the engagement is refused.
"""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

import sealed
from knight import audit, decision, keystore, records


def sealed_copy(doc: dict[str, Any], path: Path, engagement: str | None = None) -> Path:
    """Seal `doc` for its engagement (or `engagement`) at `path`, owner-only, and name it in the chain; returns `path`."""
    engagement = engagement or doc["engagement"]
    path = Path(path)
    raw = records.plan_bytes(doc)
    blob = records._seal(sealed.key(engagement), records.PLAN, raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o600)
        path.unlink()
    path.write_bytes(blob)
    path.chmod(0o600)
    newest = decision.plan_entry(audit.read(engagement), doc.get("sha256")) if isinstance(doc.get("sha256"), str) else None
    data = copy.deepcopy(newest["data"]) if newest is not None else {"sha256": doc.get("sha256")}
    data.update(file=path.name, file_sha256=hashlib.sha256(raw).hexdigest())
    audit.append(engagement, decision.PLAN, data)
    return path


def take_key() -> None:
    """Remove the key encryption key and forget every key this process unwrapped: no engagement's key opens here."""
    keystore.FileCustody.path().unlink()
    records.forget()
