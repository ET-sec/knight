"""The strict decode of one model pipe request frame's body (modelpipe.py), in a module of its own.

The parser sandbox's child imports the module that holds the parser it runs (sandbox.spec). This module imports
knight.parse alone, so the child imports no more than a registry parser's child does. Run from modelpipe.py, which
pulls in ctypes through daemons and confine, it was refused on macOS: ctypes asks for os.uname as it loads, the
sandbox profile denies that, and the child answered denied for every request, good or bad (the macOS triage of main
04694f2e, row 1).

The bounds are the shim's (modelshim.py), written here again since modelshim imports an HTTP server the child has no
use for; tests/test_modelpipe.py holds the two to the same values.
"""

from __future__ import annotations

from typing import Any

from knight import parse

ROLES = ("system", "user", "assistant")
MAX_MESSAGES = 64
MAX_CONTENT = 32 * 1024  # characters


def checked(messages: Any) -> list[dict[str, Any]]:
    """`messages` as role and content alone, or parse.ParseError: from 1 to MAX_MESSAGES of them, each role one of
    ROLES and each content text of at most MAX_CONTENT characters."""
    if type(messages) is not list or not 1 <= len(messages) <= MAX_MESSAGES:
        raise parse.ParseError(f"a model pipe request holds from 1 to {MAX_MESSAGES} messages")
    out = []
    for m in messages:
        if type(m) is not dict or set(m) != {"role", "content"}:
            raise parse.ParseError("a model pipe message holds role and content alone")
        if m["role"] not in ROLES:
            raise parse.ParseError(f"a model pipe message's role is one of {list(ROLES)}")
        if type(m["content"]) is not str or len(m["content"]) > MAX_CONTENT:
            raise parse.ParseError(f"a model pipe message's content is text of at most {MAX_CONTENT} characters")
        out.append({"role": m["role"], "content": m["content"]})
    return out


def decode_request(data: bytes) -> list[dict[str, Any]]:
    """A request frame's body as its messages, or parse.ParseError: strict UTF-8 and JSON, no repeated key, one key."""
    doc = parse.loads(parse.utf8(data, "a model pipe request"), "a model pipe request", unique_keys=True)
    if type(doc) is not dict or set(doc) != {"messages"}:
        raise parse.ParseError("a model pipe request holds messages alone")
    return checked(doc["messages"])
