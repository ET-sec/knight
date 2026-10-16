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

# Characters that change what a reader sees without being seen: C0 and C1 controls, the soft hyphen,
# combining grapheme joiner, Hangul and Khmer fillers, Mongolian variation selectors and vowel separator,
# zero-width characters, line and paragraph separators, bidirectional embeddings, overrides and isolates,
# invisible operators, variation selectors, the byte order mark, interlinear annotation marks, musical
# formatting characters, and the tag block, which can spell hidden text. Parsers strip them (parse.CLEAN);
# the terminal shows each as a visible escape.
INVISIBLE = (
    "\x00-\x1f\x7f-\x9f\xad͏؜ᅟᅠ឴឵᠋-᠏​-‏ -‮"
    "⁠-⁯ㅤ︀-️﻿ﾠ￹-￻\U0001d173-\U0001d17a\U000e0000-\U000e007f\U000e0100-\U000e01ef"
)
UNSAFE = re.compile(f"[{INVISIBLE}]")


def _escape(ch: str) -> str:
    n = ord(ch)
    return f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}"


def terminal(value: Any) -> str:
    text = "" if value is None else str(value)
    return UNSAFE.sub(lambda m: _escape(m.group(0)), text)
