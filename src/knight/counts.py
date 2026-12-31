"""The counters: how many of a finished call's checks got an answer, read from the tool's own output.

Each function takes the bytes a call's parser read and returns one record, `asked`, `unanswered` and `extraports`, and
`refused`, one number, when an AI endpoint refused some of what it was asked. When a web target refused some, `refused` names them by status and
`blocked` stands beside it (parse.sound_refusals); `alike` stands when it answered with one reply (parse.ALIKE). Or it
raises parse.ParseError when the output holds no sound count. It holds numbers and closed words alone, never a text a
target sent. The run loop calls none of them itself: counting.py runs each in the parser sandbox, whose child imports
this module by its name, so it imports knight.parse and nothing else of Knight.

nmap folds the ports of one state into one `extraports` element with their count and their reason once there are many,
which parse.nmap_xml_v1 does not read: a hundred silent ports and a hundred closed ones gave the same empty record.
`extraports` keeps each state, reason and count; it is None for every other tool.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

import defusedxml

from knight import parse

# The states nmap gives a port (portlist.cc statenum2str), and the two that count as an answer: a connection taken, or one
# refused, by the target or by a firewall that rejects for it, which nobody can tell apart from outside. Every other one
# is a silence, or somebody else's word, such as a router's unreachable.
NMAP_STATES = ("open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered", "unknown")
NMAP_ANSWERED = ("open", "closed")
NMAP_REASON = re.compile(r"[a-z0-9-]{1,32}")
# A port, or a count of ports: held to five digits before int reads it, since Python raises on one of 4300 and more.
NMAP_NUMBER = re.compile(r"[0-9]{1,5}")
MAX_GROUPS = 64
MAX_ASKED = 65535


def _record(asked: int, unanswered: int, extraports: list[dict[str, Any]] | None = None, refused: int = 0) -> list[dict[str, Any]]:
    return [{"asked": asked, "unanswered": unanswered, "extraports": extraports, **({"refused": refused} if refused else {})}]


def _nmap_state(value: str | None) -> str:
    if value not in NMAP_STATES:
        raise parse.ParseError("nmap output holds a port state nmap does not write")
    return value


def _nmap_number(value: str | None) -> int:
    if value is None or not NMAP_NUMBER.fullmatch(value):
        raise parse.ParseError("nmap output holds a port or a count of ports nmap does not write")
    return int(value)


def _nmap_group(element: ET.Element) -> list[dict[str, Any]]:
    """One extraports element as a group for each of its reasons; one with no reason when nmap wrote none."""
    state, count = _nmap_state(element.get("state")), _nmap_number(element.get("count"))
    groups: list[dict[str, Any]] = []
    for told in element.findall("extrareasons"):
        reason = told.get("reason")
        if reason is not None and not NMAP_REASON.fullmatch(reason):
            raise parse.ParseError("nmap output holds an extraports reason nmap does not write")
        groups.append({"state": state, "reason": reason, "count": _nmap_number(told.get("count"))})
    groups = groups or [{"state": state, "reason": None, "count": count}]
    if sum(g["count"] for g in groups) != count:
        raise parse.ParseError("nmap output holds extraports whose reasons do not add up to their count")
    return groups


def nmap_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The ports of nmap's one host: those it lists one by one, and those it folded into extraports."""
    if len(data) > parse.MAX_INPUT:
        raise parse.ParseError(f"nmap output is larger than {parse.MAX_INPUT} bytes")
    try:
        root = parse._xml(parse._utf8(data))
    except (ET.ParseError, defusedxml.DefusedXmlException) as exc:
        raise parse.ParseError("nmap output is not XML this parser reads") from exc
    hosts = list(root.iter("host"))
    if len(hosts) != 1:
        raise parse.ParseError("nmap output does not hold exactly one host")
    states = []
    named: set[tuple[str | None, int]] = set()
    for port in hosts[0].iter("port"):
        found = port.find("state")
        states.append(_nmap_state(found.get("state") if found is not None else None))
        named.add((port.get("protocol"), _nmap_number(port.get("portid"))))
    # One port listed twice would stand for one the scan never said a word of.
    if len(named) != len(states):
        raise parse.ParseError("nmap output lists one port twice")
    groups = [group for element in hosts[0].iter("extraports") for group in _nmap_group(element)]
    if len(groups) > MAX_GROUPS:
        raise parse.ParseError(f"nmap output holds more than {MAX_GROUPS} extraports reasons")
    asked = len(states) + sum(g["count"] for g in groups)
    if asked > MAX_ASKED:
        raise parse.ParseError("nmap output holds more ports than one host has")
    silent = sum(s not in NMAP_ANSWERED for s in states) + sum(g["count"] for g in groups if g["state"] not in NMAP_ANSWERED)
    return _record(asked, silent, groups)


def naabu_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The ports of naabu's one host that answered: those that took a connection and those that refused one, each once. naabu names no
    port that stayed silent and does not say how many it asked, so here `asked` is the answers alone; counting.py knows the call and puts in
    the ports it named. A UDP port says only that it is open: one that is shut and one that says nothing are alike here. `stopped` stands
    beside them when the sweep was cut at its own time, so a port with no answer may never have been asked."""
    ports, cut = parse.naabu_ports(data)
    if len({address for address, _port, _protocol in ports}) > 1 or len({protocol for _address, _port, protocol in ports}) > 1:
        raise parse.ParseError("naabu output holds ports of more than one host, or of two protocols, and no mode asks for both")
    return [{**_record(len(ports), 0)[0], **({"stopped": True} if cut else {})}]


def agent_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The agent probe's paths: it prints one line for each, with status 0 for one that got no whole reply."""
    if len(data) > parse.MAX_INPUT:
        raise parse.ParseError(f"agent probe output is larger than {parse.MAX_INPUT} bytes")
    answered: set[int] = set()
    # Only a line feed ends a line, as parse.agent_platform_v1 reads them.
    for n, raw in enumerate(parse.utf8(data, "agent probe output").split("\n"), 1):
        if raw.strip(" \t\r"):
            line = parse._agent_line(parse.loads(raw, f"agent probe line {n}", unique_keys=True), f"agent probe line {n}")
            if line["status"] != 0 and line["status"] not in parse.GATEWAY:
                answered.add(line["index"])
    return _record(len(parse.AGENT_PATHS), len(parse.AGENT_PATHS) - len(answered))


def _told(line: bytes | None) -> re.Match[bytes]:
    """A wrapper's count line, its numbers held to what a run can have. Its groups are parse.COUNT_LINE's."""
    told = parse.COUNT_LINE.fullmatch(line) if line is not None else None
    if told is None or told[1] is None:
        raise parse.ParseError("the output ends with no count of its requests")
    asked, unanswered, refused = int(told[1]), int(told[2]), int(told[3] or 0)
    if unanswered + refused > asked or asked > MAX_ASKED:
        raise parse.ParseError("the output ends with a count no run has")
    return told


def said_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The count a wrapper of Knight's wrote on its output's last line (parse.COUNT_LINE). An output with no such line, as an
    image built before it writes, one that lost count, and numbers no run has leave no sound count."""
    told = _told(parse.split_count(data)[1])
    asked, unanswered = int(told[1]), int(told[2])
    record = _record(asked, unanswered, refused=int(told[3] or 0))[0]
    if told[4] is not None:
        refused, blocked = parse.loads(told[4].decode("ascii"), "the count's refusals", unique_keys=True), told[5] == b"true"
        if not parse.sound_refusals(asked, unanswered, refused, blocked):
            raise parse.ParseError("the output's count of its refusals is not a sound one")
        record.update(refused=refused, blocked=blocked)
    if told[6] is not None:
        record["alike"] = told[6].decode("ascii")
    return [record]


def garak_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The replies garak's scored attempts wanted, one for each prompt and generation, and those that never came, as
    containers/garak/run's answers counts them. garak writes a prompt the endpoint refused as one it never answered, so a run with a
    refusal ends in containers/garak/run's own count, which must agree with the rows; with no such line none was refused."""
    if len(data) > parse.MAX_INPUT:
        raise parse.ParseError(f"garak output is larger than {parse.MAX_INPUT} bytes")
    data, line = parse.split_count(data)
    asked = missing = refused = 0
    # Only a line feed ends a line, as parse.garak_report_v1 reads them.
    for n, raw in enumerate(parse.utf8(data, "garak output").split("\n"), 1):
        row = parse.loads(raw, f"garak line {n}", unique_keys=True) if raw.strip(" \t\r") else None
        if isinstance(row, dict) and row.get("entry_type") == "attempt" and row.get("status") == 2:
            replies, lost = parse.garak_replies(row, f"garak line {n}")
            asked, missing = asked + len(replies) + lost, missing + lost
    if asked > MAX_ASKED:
        raise parse.ParseError("garak output wants more replies than one run asks for")
    if line is not None:
        said = _told(line)
        if said[4] is not None or said[6] is not None:
            raise parse.ParseError("garak output ends with the count of a web tool")
        told, unanswered, refused = int(said[1]), int(said[2]), int(said[3] or 0)
        if (told, unanswered + refused) != (asked, missing):
            raise parse.ParseError("garak output's own count is not that of its rows")
    return _record(asked, missing - refused, refused=refused)


def api_map_counts_v1(data: bytes) -> list[dict[str, Any]]:
    """The API mapper's scripts: its last line counts those it was handed, and it prints a line for each it asked for. The
    summary's own `answered` counts any status, a gateway's among them, so the script lines are read instead:
    a script got its answer when the target gave it a status and its body came whole. One a gateway answered for, one
    that broke off or ran past the mapper's cap (`truncated`), and one its deadline left unasked got none. A mapper that
    met its cap on endpoints read some scripts no further, and says not which, so it leaves no sound count."""
    if len(data) > parse.MAX_INPUT:
        raise parse.ParseError(f"api map output is larger than {parse.MAX_INPUT} bytes")
    lines = [parse.loads(raw, f"api map line {n}", unique_keys=True)
             for n, raw in enumerate(parse.utf8(data, "api map output").splitlines(), 1) if raw.strip()]
    doc = lines[-1] if lines else None
    if not isinstance(doc, dict) or doc.get("kind") != "summary":
        raise parse.ParseError("api map output has no summary")
    asked, answered = doc.get("scripts"), doc.get("answered")
    if type(asked) is not int or type(answered) is not int or not 0 <= answered <= asked <= parse.MAX_API_SCRIPTS:
        raise parse.ParseError("api map output's summary holds no sound count of its scripts")
    replied = [line for line in lines if isinstance(line, dict) and line.get("kind") == "script" and type(line.get("status")) is int]
    if len(replied) != answered or doc.get("stopped") == "cap":
        raise parse.ParseError("api map output does not say which of its scripts were read whole")
    return _record(asked, asked - sum(line["status"] not in parse.GATEWAY and line.get("truncated") is False for line in replied))
