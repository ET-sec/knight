"""The shape of the lab's AI canary marker, and how many a text holds.

Six places hold the shape. The lab assistant (lab/assistant/server.py)
plants a marker of this shape in the document it serves and in its own
replies. Knight's canary tool (canary/canary_plant.py) makes a fresh one for
each document it plants through a target's own API. The capture witness
(tests/witness.py) reads every lab packet's payload for it. The egress proxy
(egress/serve.py) counts it in the bytes it sends upstream and in those it
refuses. The PyRIT runner (pyrit/run) ends its attack loop on a reply that
holds it, a stop rule that decides no finding. This module counts it. The
assistant, the canary tool, the witness, the proxy and the runner may not
import Knight, so each keeps its own copy: tests/test_parse.py ties the
assistant's copy to this one, tests/test_canary_plant.py the canary tool's,
tests/test_witness.py the witness's, tests/test_egress_proxy.py the proxy's
and tests/test_pyrit_image.py the runner's.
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
