"""One knight-jwt-offline/1 line as a test builds it, by hand and by the form alone: never by containers/jwt_tool/knight_jwt.py.

The wrapper's own tests (tests/test_jwt_tool_folder.py) hold the wrapper to this same form, so a wrapper and a parser
that drift apart turn one of the two red. `LENGTH`, `FORMAT` and `KEYS` are written out here for that reason and are not read
from src/knight/parse.py. `SALT` is a fixed value: the wrapper takes a fresh one for each run.
"""

from __future__ import annotations

import json
from typing import Any

FORMAT = "knight-jwt-offline/1"
TRIED = ("HS256", "HS384", "HS512")  # the algorithms a key is tried under; a line of any other says found null
KEYS = ("format", "alg", "found", "word", "salt", "pad")
LENGTH = 512  # bytes, the line feed among them
SALT = "5a" * 32


def line(alg: Any = "HS256", word: Any = None, **over: Any) -> bytes:
    """The line for `alg` and the found `word` (None: not found, or nothing tried under an algorithm out of TRIED), padded with zeros to LENGTH bytes. `over` sets any key
    to any value after that, `salt` before the padding is counted, so a value in it keeps the length when it can."""
    row: dict[str, Any] = {"format": FORMAT, "alg": alg, "found": True if word is not None else False if alg in TRIED else None, "word": word, "salt": SALT, "pad": "", **over}
    if "pad" not in over:
        row["pad"] = "0" * max(0, LENGTH - 1 - len(dump(row)))
    return dump(row).encode() + b"\n"


def dump(row: dict[str, Any]) -> str:
    """The row as the wrapper writes it: ASCII, no spaces."""
    return json.dumps(row, separators=(",", ":"))
