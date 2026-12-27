"""Whether the words a model quotes stand in the text it was given.

A model's remark about a piece of evidence counts only when it copies words that stand there, and this is the check. It is
code alone: no model, no file, no clock. The words are compared as they are. Nothing is folded, trimmed or taken as alike, so
a quote with another capital, another space or a letter that only looks the same is not found.

The caller gives the one text the remark is about, as the model was handed it, and nothing of Knight's own words with it. A
place shows that the words stood in that text, never that they are true or that they bear the remark out: a target may have
written them, and may have asked to be quoted. So a quoted remark moves no finding's status, place or number.
"""

from __future__ import annotations

from typing import Any, NamedTuple

# The fewest characters a quote may have, unless it is the whole text: a letter or a word stands in nearly any text.
FLOOR = 12
# The most, so a quote points at something.
CEILING = 200
# The fewest letters or digits among them, or all of a text that holds fewer, and one at the least: blanks and dots stand
# anywhere, and a target can plant them.
LETTERS = 8


class Place(NamedTuple):
    """Where a quote first stands, in characters, and how many times it stands there."""

    start: int
    length: int
    times: int


def _letters(text: str) -> int:
    return sum(map(str.isalnum, text))


def place(quote: Any, text: str) -> Place | None:
    """Where `quote` stands in `text`, or None when it does not, or when it is no text, is longer than CEILING, is shorter
    than FLOOR and not the whole text, or holds too few letters or digits (LETTERS)."""
    if type(quote) is not str or len(quote) > CEILING or (len(quote) < FLOOR and quote != text):
        return None
    if _letters(quote) < max(1, min(LETTERS, _letters(text))):
        return None
    start = text.find(quote)
    return None if start < 0 else Place(start, len(quote), text.count(quote))
