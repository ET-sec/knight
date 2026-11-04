"""The one place a test builds a queued call document for a store, the commit service or the pump.

`document` gives the bytes a queue row holds as its `payload`, in the form admission writes them. tests/test_queue_rows.py
fails any test that hands a store a document built some other way, so the form a test stores is Knight's own and
changes here alone. Rows handed straight to the scheduler keep plaintext built in their own test, since the pump
hands the scheduler plaintext in memory.
"""

from __future__ import annotations

import json
from typing import Any


def document(engagement: str, call_id: str, doc: dict[str, Any]) -> bytes:
    """The payload of call `call_id` of `engagement` whose call document is `doc`: its JSON with sorted keys, encoded
    as UTF-8, as src/knight/admission.py writes it. The document is stored in plaintext, so the engagement and the
    call id leave the bytes unchanged."""
    return json.dumps(doc, sort_keys=True).encode("utf-8")
