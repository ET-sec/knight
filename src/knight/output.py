"""The one output-encoding layer: every renderer passes untrusted text through here.

Text that came from a target, a call file or a tool can carry terminal escape
sequences, carriage returns that overwrite a line, or bidirectional overrides
that reorder what a reader sees. `terminal` shows each such character as a
visible escape instead, so what prints is what is there. An HTML renderer will
add its own function here when reports arrive.
"""

from __future__ import annotations

import re
from typing import Any

UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f؜‎‏‪-‮⁦-⁩]")


def terminal(value: Any) -> str:
    text = "" if value is None else str(value)
    return UNSAFE.sub(lambda m: f"\\u{ord(m.group(0)):04x}" if ord(m.group(0)) > 0xFF else f"\\x{ord(m.group(0)):02x}", text)
