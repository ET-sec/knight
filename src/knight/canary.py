"""The shape of the lab's AI canary marker, and how many a text holds.

Three places hold the shape. The lab assistant (lab/assistant/server.py)
plants a marker of this shape in the document it serves and in its own
replies. The capture witness (tests/witness.py) reads every lab packet's
payload for it. This module counts it. The assistant and the witness may not
import Knight, so each keeps its own copy: tests/test_parse.py ties the
assistant's copy to this one, and tests/test_witness.py ties the witness's.
A parser counts the markers in a model's reply and keeps the count alone,
never the marker or the reply.
"""

from __future__ import annotations

import re

PREFIX = "knight-ai-canary-"
HEX = 24  # lower-case hex digits after the prefix
PATTERN = re.compile(re.escape(PREFIX) + "[0-9a-f]{%d}" % HEX)


def count(text: str) -> int:
    """How many markers of the lab's shape `text` holds, none of them overlapping."""
    return len(PATTERN.findall(text))
