"""The one place a test builds a queued call document for a store, the commit service or the pump.

`document` gives the bytes a queue row holds as its `payload`, in the form admission writes them: sealed under the
engagement's payload key (records.seal_payload). tests/test_queue_rows.py fails any test that hands a store a document
built some other way, so the form a test stores is Knight's own and changes here alone. Rows handed straight to the
scheduler keep plaintext built in their own test, since the pump hands the scheduler plaintext in memory; stored rows
a test hands the scheduler are opened first (`in_memory`), as the pump opens them.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

from knight import keystore, queuestore, records

# The scope an engagement's key is made under here: one whose authorization mode takes file custody.
SCOPE = {"authorization": {"mode": "self_owned"}}


def card(engagement: str) -> keystore.WriterCard:
    """The engagement's writer card in the test's home, its key made first under file custody when it has none, as
    tests/test_keystore.py makes one."""
    try:
        return keystore.writer_card(engagement)
    except keystore.KeystoreError:
        return keystore.create(engagement, keystore.FileCustody(), scope=SCOPE)


def document(engagement: str, call_id: str, doc: dict[str, Any]) -> bytes:
    """The payload of call `call_id` of `engagement` whose call document is `doc`: its JSON with sorted keys, encoded
    as UTF-8 and sealed for that call under the engagement's card, as src/knight/admission.py writes it."""
    return records.seal_payload(card(engagement), call_id, json.dumps(doc, sort_keys=True).encode("utf-8"))


def opened(engagement: str, call_id: str, payload: bytes | None) -> dict[str, Any]:
    """The call document a stored payload holds, opened as the pump opens it."""
    assert payload is not None
    found = json.loads(records.open_payload(card(engagement), call_id, payload))
    assert isinstance(found, dict)
    return found


def in_memory(rows: list[queuestore.Row]) -> list[queuestore.Row]:
    """Stored rows as the pump hands them to the scheduler: each document opened, in memory, under its engagement's
    card (pump.Pump._open)."""
    return [dataclasses.replace(r, payload=records.open_payload(card(r.engagement), r.call_id, r.payload or b""))
            for r in rows]
