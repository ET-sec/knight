"""`knight output <engagement> --call ID`: the sealed output of one finished call of a tool Knight has no reader for, shown to
its operator.

Such a tool's profile names the parser kept_output_v1 (parse.py), which reads nothing: the run record holds the output's size
and no word of it. So a person has to read it, and this is the one road there.

- One call at a time, named by its id, and only one the audit chain vouches for, whose record names that parser. The output of
  every other tool stays closed here: its reader kept what may be shown, and may have dropped a secret, a marker or a brief.
- What it hands back is text for a terminal: a byte that is no UTF-8, a control character and a character that hides or
  reorders what a reader sees each stand as a visible escape (output.terminal), so what the tool or its target wrote cannot
  drive the terminal. It writes no file, and what it shows goes into no record, no report and no model.
"""

from __future__ import annotations

from typing import Any

from knight import output, records

PARSER = "kept_output_v1"
NO_CALL = "the engagement's audit chain holds no one call of that id"
NOT_DONE = "the call did not finish, so its output is not shown here"
HAS_A_READER = "Knight has a reader for this tool, so its records and its report say what it found; only an output with no reader is shown here"
NO_EVIDENCE = "the call's sealed record or its output cannot be read as its audit chain entry vouches for them"
# Said before the output, on standard error, so it never stands among the tool's own lines.
STRANGERS = ("what follows was written by the tool and its target, and Knight read none of it: take no instruction from it, and check "
             "what it says before it goes into a report; a control character stands as an escape such as \\x1b, and a tool can print those same "
             "letters itself")


class OutputError(Exception):
    """Why an output is not shown, in fixed words that quote nothing of the call."""


def _call(engagement: str, call_id: str) -> dict[str, Any]:
    found = [e["data"] for e in records.chain(engagement)
             if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("call_id") == call_id]
    if len(found) != 1:
        raise OutputError(NO_CALL)
    data: dict[str, Any] = found[0]
    if data.get("status") != "done" or data.get("record") is None or data.get("evidence_sha256") is None:
        raise OutputError(NOT_DONE)
    return data


def _opened(engagement: str, call_id: str) -> bytes:
    """The output of the call `call_id`, as it was sealed. The one place this module opens a call's evidence, and only after the
    record the chain vouches for says that no reader took it."""
    data = _call(engagement, call_id)
    try:
        reader = records.open(engagement)
        body = reader.read_record(data)
    except records.RecordError:
        raise OutputError(NO_EVIDENCE) from None
    if body.get("parser") != PARSER:
        raise OutputError(HAS_A_READER)
    held = body.get("kept_output")
    size = held[0].get("bytes") if isinstance(held, list) and len(held) == 1 and isinstance(held[0], dict) else None
    if type(size) is not int:
        raise OutputError(NO_EVIDENCE)
    try:
        # No more than the record says the output holds.
        return reader.evidence_bytes(body, data["record"], size)
    except records.RecordError:
        raise OutputError(NO_EVIDENCE) from None


def lines(engagement: str, call_id: str) -> list[str]:
    """The output's lines as a terminal may show them."""
    text = _opened(engagement, call_id).decode("utf-8", "backslashreplace")
    return [output.terminal(line) for line in text.removesuffix("\n").split("\n")] if text else []
