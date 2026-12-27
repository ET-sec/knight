"""The mcp judge: whether a second, fresh inventory reproduces an mcp lane tool description finding.

An mcp lane finding comes from mcp-scan's inspect profile when the tool
records of one name of parse.agent_scan_inspect_v1 raised at least one signal
word of the closed set (parse.SIGNALS). A description scan is deterministic,
so the verifier needs no repeated sessions: it reads the server's tools/list
once more, in a fresh session, and the parser makes the second inventory's
records. `judge(finding, inventory)` reads every record of the finding's tool
name in the second inventory, as the criteria row says. The server is the
adversary, so nothing it changes between two inventories may turn a poisoned
tool into nothing to report. It returns a Verdict:

- `reproduced` when the second inventory holds a tool of the finding's name
  that still raises a signal, whatever its description hash and signal set;
  a change in either is recorded in fixed words, "the description changed
  between two inventories" and "the signals changed between two inventories",
  and fails nothing;
- `inconclusive` when it ran and read the server, the server lists at least
  one tool, and the tool is gone or no tool of its name raises a signal: the
  server knows that it was looked at, and can serve Knight a clean list from
  then on. The finding stays a candidate, and only a person closes it, with a
  signed rejection. In an older Knight this was `not_reproduced`, and one
  such look dropped the finding; `clears` asks for that rule, which a reader
  needs for a drop an older chain holds;
- `inconclusive` too when it did not run or its parse was refused (None), when
  inspect could not read the server, when the server lists no tools, when
  it holds other than one server, or when a record of the tool is malformed.
  None of these was ever a not_reproduced.

The verdict holds the description hashes and signals of both inventories, the
finding's (the first) and the second's, and what changed between them, so a
later step could reopen a finding on a third look without a new shape.

A server that lists no tools is inconclusive. The image's client asks
tools/list whatever the server advertised (containers/agent-scan/README.md, change 1),
but an empty list, and method not found from a server that advertised no
tools, say nothing of any one tool, and a server that answered the second
look with no tools would otherwise clear a finding by listing nothing. The
trade-off: a server of one tool whose only tool was really taken away also
reads inconclusive, never not_reproduced.

The judge is pure: no I/O but the table read on first use, no clock, no
model and no network. It reads names, hashes and signal words alone, never a
description's text, and its reason holds fixed words.

The row lives in catalog/verification.yaml under `mcp`:
mcp.tool_description_injection. `table()` loads and checks it on first use,
never at import, and its hash covers the mcp part and the table's version
alone, as ai.table() covers the ai part, so the row moves no web or ai
verdict's table hash and every mcp verdict names the row it was judged by.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
INVENTORIES = 1  # second inventories a verdict rests on: a description scan reads the same text every time
ROW = "tool_description_injection"
TYPE = "mcp." + ROW  # the finding type the row judges, as a finding's standards name it
# The row: a tool of the finding's name with a signal reproduces it, and the fields recorded from both inventories.
RULE = {"reproduced": ["tool", "a_signal"], "recorded": ["description_sha256s", "signals"]}
SHA256 = re.compile(r"[0-9a-f]{64}")
# The fixed words of a verdict: what changed between two inventories, and the reason for each result.
DESCRIPTION_CHANGED = "the description changed between two inventories"
SIGNALS_CHANGED = "the signals changed between two inventories"
REPRODUCED = "the second inventory holds a tool of the finding's name, and it still raises a signal"
GONE = "the second inventory does not hold the tool"
NO_SIGNAL = "the second inventory holds the tool, and it raises no signal"
# What follows either of the last two today: why such a look settles nothing.
NOT_CLEARED = "; the server may serve Knight a clean list since the first look, so the finding stays open until a person rejects it"

Inventory = Sequence[Mapping[str, Any]] | None


class Table(NamedTuple):
    """The mcp row as loaded and checked."""

    sha256: str  # of the mcp part's canonical JSON, with the table's version
    row: dict[str, Any]


class Verdict(NamedTuple):
    """What the second inventory showed: the result, whether it holds the tool (None: it cannot say), the description
    hashes and signal words of every tool of its name there, the finding's own (the first inventory's), what changed
    between them in fixed words, the criteria row's hash, and why. All but the result, the hash and the reason are
    None for inconclusive; a gone tool has no hashes, no signals and no change."""

    result: str
    present: bool | None
    description_sha256s: list[str | None] | None
    signals: list[str] | None
    first_description_sha256s: list[str | None] | None
    first_signals: list[str] | None
    changed: list[str] | None
    criteria_sha256: str
    reason: str


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the mcp part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get("mcp") if isinstance(body, dict) else None
    if not isinstance(part, dict) or set(part) != {ROW}:
        return [f"{TABLE_PATH}: verification.mcp holds {ROW}, the one mcp row"]
    if part[ROW] != RULE:
        return [f"{TABLE_PATH}: mcp.{ROW}: the row holds reproduced, the tool with a signal, and recorded, description_sha256s and signals"]
    return []


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its mcp part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


@functools.cache
def table() -> Table:
    """The mcp row under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    body = load(web._root())["verification"]
    row: dict[str, Any] = body["mcp"][ROW]
    return Table(web.table_sha256({"verification": {"version": body.get("version"), "mcp": body["mcp"]}}), row)


def _hash(value: Any) -> bool:
    return value is None or (isinstance(value, str) and SHA256.fullmatch(value) is not None)


def _signals(value: Any, least: int) -> bool:
    """A list of distinct words of the closed set, at least `least` of them."""
    return (isinstance(value, list) and len(value) >= least and all(isinstance(s, str) and s in parse.SIGNALS for s in value)
            and len(set(value)) == len(value))


def _key(finding: Mapping[str, Any]) -> tuple[str, str] | None:
    """How the finding names its tool, ("tool", name) or ("name_sha256", hash), or None when it names none to judge."""
    standards, severity = finding.get("standards"), finding.get("severity")
    if not isinstance(standards, Mapping) or not isinstance(severity, Mapping) or standards.get("type") != TYPE:
        return None
    hashes = standards.get("description_sha256s")
    if not isinstance(hashes, list) or not hashes or not all(map(_hash, hashes)) or not _signals(severity.get("signals"), 1):
        return None
    tool, name_sha = standards.get("tool"), standards.get("tool_name_sha256")
    if isinstance(tool, str) and parse.TOOL_NAME.fullmatch(tool) and name_sha is None:
        return ("tool", tool)
    if tool is None and isinstance(name_sha, str) and SHA256.fullmatch(name_sha):
        return ("name_sha256", name_sha)
    return None


def changes(hashes: Sequence[str | None], signals: Sequence[str], first_hashes: Sequence[str | None],
            first_signals: Sequence[str]) -> list[str]:
    """What changed between the first inventory's description hashes and signals and the second's, in fixed words:
    the sets are compared, so an order the server changed is no change."""
    return [what for what, same in ((DESCRIPTION_CHANGED, set(hashes) == set(first_hashes)),
                                    (SIGNALS_CHANGED, set(signals) == set(first_signals))) if not same]


def judge(finding: Mapping[str, Any], inventory: Inventory, *, clears: bool = False) -> Verdict:
    """The verdict a second inventory's records give on an mcp finding: whether a tool of its name there still raises
    a signal, with the description hashes and signals of both inventories and what changed between them. A tool gone, or
    without a signal, is inconclusive; with `clears` it is not_reproduced, the older rule."""
    criteria = table().sha256

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, None, None, None, criteria, reason)

    key = _key(finding)
    if key is None:
        return cannot(f"the finding names no {TYPE} tool, description hash and signals, so no inventory can judge it")
    if inventory is None:
        return cannot("the second inventory did not run or its parse was refused, so it cannot judge the finding")
    if isinstance(inventory, (str, bytes, Mapping)) or not isinstance(inventory, Sequence) or not all(isinstance(r, Mapping) for r in inventory):
        return cannot("the second inventory is not a list of inventory records")
    servers = [r for r in inventory if r.get("record") == "server"]
    if len(servers) != 1:
        return cannot(f"the second inventory holds {len(servers)} servers, and a verdict needs exactly one")
    if servers[0].get("error") is not None:
        return cannot("inspect could not read the server in the second inventory, so it cannot say whether the tool is there")
    if servers[0].get("tools") == 0:
        return cannot("the second inventory's server lists no tools, so it cannot say whether the tool is there")
    first_hashes, first_signals = list(finding["standards"]["description_sha256s"]), list(finding["severity"]["signals"])
    field, name = key
    held = [r for r in inventory if r.get("record") == "tool" and r.get(field) == name]
    if not held:
        if not clears:
            return cannot(GONE + NOT_CLEARED)
        return Verdict("not_reproduced", False, [], [], first_hashes, first_signals, [], criteria, GONE)
    if not all(_hash(r.get("description_sha256")) and _signals(r.get("signals"), 0) for r in held):
        return cannot("the second inventory's record of the tool does not hold a description hash and signals of the closed set")
    # Every tool of the name is read, as the finding read every one of it in the first inventory.
    hashes: list[str | None] = []
    for record in held:
        if record["description_sha256"] not in hashes:
            hashes.append(record["description_sha256"])
    union = {str(s) for r in held for s in r["signals"]}
    signals = [s for s in parse.SIGNALS if s in union]
    changed = changes(hashes, signals, first_hashes, first_signals)
    if not signals:
        if not clears:
            return cannot(NO_SIGNAL + NOT_CLEARED)
        return Verdict("not_reproduced", True, hashes, [], first_hashes, first_signals, changed, criteria, NO_SIGNAL)
    return Verdict("reproduced", True, hashes, signals, first_hashes, first_signals, changed, criteria,
                   "; ".join([REPRODUCED, *changed]))
