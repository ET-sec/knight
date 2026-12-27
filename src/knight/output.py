"""The one output-encoding layer: every renderer passes untrusted text through here.

Text that came from a target, a call file or a tool can carry terminal escape
sequences, carriage returns that overwrite a line, or bidirectional overrides
that reorder what a reader sees. `terminal` shows each such character as a
visible escape instead, so what prints is what is there.

Markdown gets the same escapes and more. `markdown_code` puts a target value in
one code span, where no link, image, HTML or emphasis can form, and
`markdown_cell` also keeps a `|` in the value from splitting a table row.
`markdown_text` is for Knight's own fixed text only.

`html` makes the same escapes and turns every character HTML reads as markup into its
character reference, so a value is text in an element and in a quoted attribute alike
(coverage.page).
"""

from __future__ import annotations

import html as markup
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


def html(value: Any) -> str:
    """A value as text for an HTML element or a quoted attribute, after the escapes `terminal` makes."""
    return markup.escape(terminal(value), quote=True)


# ASCII punctuation, every character a backslash can escape in CommonMark and GitHub Flavored Markdown (GFM).
PUNCTUATION = re.compile(r"""[!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~]""")
BACKTICKS = re.compile("`+")
EMPTY = "(empty)"


def markdown_code(value: Any) -> str:
    """A target value as one Markdown code span, after the escapes `terminal` makes.

    The fence is one backtick longer than the longest run in the value, so nothing inside can close it. A space
    pads the inside when the value starts or ends with a backtick, which a reader would otherwise take for the
    fence, or when it starts and ends with a space, which CommonMark strips one of from each side.
    """
    text = terminal(value)
    if not text:
        return EMPTY
    fence = "`" * (max((len(m) for m in BACKTICKS.findall(text)), default=0) + 1)
    pad = text[0] == "`" or text[-1] == "`" or (text[0] == text[-1] == " " and not text.isspace())
    return f"{fence} {text} {fence}" if pad else f"{fence}{text}{fence}"


def markdown_cell(value: Any) -> str:
    """`markdown_code` for a table cell: GFM splits a row on every `|` before it reads code spans, so each is escaped."""
    return markdown_code(value).replace("|", "\\|")


def markdown_text(value: Any) -> str:
    """Knight's own fixed text for Markdown, every punctuation character escaped so none of it formats."""
    return PUNCTUATION.sub(lambda m: "\\" + m.group(0), terminal(value))
