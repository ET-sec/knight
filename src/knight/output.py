"""The one output-encoding layer: every renderer passes untrusted text through here.

Text that came from a target, a call file or a tool can carry terminal escape
sequences, carriage returns that overwrite a line, or bidirectional overrides
that reorder what a reader sees. `terminal` shows each such character as a
visible escape instead, so what prints is what is there. An HTML renderer will
add its own function here when reports arrive.
"""

from __future__ import annotations

import re
import unicodedata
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


def _class(points: list[int]) -> str:
    """A regular expression character class body for these code points, consecutive ones as ranges."""
    out, start = [], None
    for i, p in enumerate(points):
        if start is None:
            start = p
        if i + 1 == len(points) or points[i + 1] != p + 1:
            out.append(f"\\U{start:08x}" + (f"-\\U{p:08x}" if p != start else ""))
            start = None
    return "".join(out)


# Every format character (Unicode category Cf) as well, from the Unicode tables this Python carries, so a
# format character the list above does not name (Egyptian hieroglyph and shorthand format controls, Arabic
# number signs) is stripped and escaped too.
FORMAT = [c for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf"]
UNSAFE = re.compile(f"[{INVISIBLE}{_class(FORMAT)}]")


def _escape(ch: str) -> str:
    n = ord(ch)
    return f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}"


def terminal(value: Any) -> str:
    text = "" if value is None else str(value)
    return UNSAFE.sub(lambda m: _escape(m.group(0)), text)
