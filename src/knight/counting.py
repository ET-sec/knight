"""Runs a finished call's counter (counts.py) in the parser sandbox and gives what the run record keeps of it.

`requests` is the pair asked.py reads, or None when the output holds no sound count, and `extraports` what nmap folded
together; `count_failed`, true, stands beside a None that is Knight's own failure. A tool with no counter adds no key, so its record says nothing and asked.state calls it not known.

The counters are no entries of parsers.REGISTRY, as modelpipe's request decoder is none: no profile can name one, and
their record is no result field. Each runs over bytes its call's parser has taken already, in a child of its own where
the platform has a sandbox, and the parent holds what comes back to the counter's one shape.
"""

from __future__ import annotations

from typing import Any

from knight import counts, parse, parsers, profile, sandbox

# The counter for each parser, by the parser's name.
COUNTERS: dict[str, parsers.Parser] = {
    "nmap_xml_v1": parsers.Parser("nmap_counts_v1", "tool", counts.nmap_counts_v1, "requests", None, {}),
    "naabu_json_v1": parsers.Parser("naabu_counts_v1", "tool", counts.naabu_counts_v1, "requests", None, {}),
    "agent_platform_v1": parsers.Parser("agent_counts_v1", "tool", counts.agent_counts_v1, "requests", None, {}),
    "api_map_v1": parsers.Parser("api_map_counts_v1", "tool", counts.api_map_counts_v1, "requests", None, {}),
    "garak_report_v1": parsers.Parser("garak_counts_v1", "tool", counts.garak_counts_v1, "requests", None, {}),
    "pyrit_attack_v1": parsers.Parser("said_counts_v1", "tool", counts.said_counts_v1, "requests", None, {}),
    # ZAP's two wrappers and the crawler write their count themselves, as garak's and PyRIT's do. A parser comes here only in the commit that changes its image: before
    # it, every call of that image would keep None.
    "zap_json_v1": parsers.Parser("said_counts_v1", "tool", counts.said_counts_v1, "requests", None, {}),
    "scrapling_crawl_v1": parsers.Parser("said_counts_v1", "tool", counts.said_counts_v1, "requests", None, {}),
}


def _checked(name: str, records: object) -> dict[str, Any]:
    """The one record a counter returns, held to its shape whoever returned it, or parsers.FieldError."""
    record = records[0] if type(records) is list and len(records) == 1 else None
    # An AI endpoint's refusals are one number; a web target's are named by status, with `blocked` beside them.
    if type(record) is not dict or set(record) - {"refused", "blocked", "alike", "stopped"} != {"asked", "unanswered", "extraports"} or ("blocked" in record and "refused" not in record) \
            or record.get("stopped", True) is not True:
        raise parsers.FieldError(f"{name} did not return one count")
    asked, unanswered, groups = record["asked"], record["unanswered"], record["extraports"]
    if type(asked) is not int or type(unanswered) is not int or not 0 <= unanswered <= asked <= counts.MAX_ASKED:
        raise parsers.FieldError(f"{name} returned counts that are not two whole numbers in order")
    if "blocked" in record and not parse.sound_refusals(asked, unanswered, record["refused"], record["blocked"]):
        raise parsers.FieldError(f"{name} returned refusals that do not fit its counts")
    if "alike" in record and (type(record["alike"]) is not str or record["alike"] not in parse.ALIKE):
        raise parsers.FieldError(f"{name} returned a word for what was answered alike that Knight does not write")
    if "refused" in record and "blocked" not in record and (type(record["refused"]) is not int or not 1 <= record["refused"] <= asked - unanswered):
        raise parsers.FieldError(f"{name} returned a count of refusals no run has")
    if groups is not None:
        if type(groups) is not list or len(groups) > counts.MAX_GROUPS:
            raise parsers.FieldError(f"{name} returned extraports that are not a short list")
        for group in groups:
            if (type(group) is not dict or set(group) != {"state", "reason", "count"} or group["state"] not in counts.NMAP_STATES
                    or not (group["reason"] is None or (type(group["reason"]) is str and counts.NMAP_REASON.fullmatch(group["reason"])))
                    or type(group["count"]) is not int or not 0 <= group["count"] <= counts.MAX_ASKED):
                raise parsers.FieldError(f"{name} returned an extraports group out of its shape")
    return record


class _Count(sandbox.Session):
    """The parser sandbox's session for one counter, in the child where a backend exists."""

    def finish(self) -> list[dict[str, Any]]:
        name = self.entry.name
        if self._child is None:
            return [_checked(name, self.entry.function(bytes(self._held)))]
        answer = sandbox.decode(self._child.answer())
        if answer["kind"] == "ok":
            return [_checked(name, answer["records"])]
        if answer["kind"] == "parse":
            raise parse.ParseError(f"{name} found no sound count")
        if answer["kind"] == "field":
            raise parsers.FieldError(f"{name} returned records that are not plain JSON values")
        if answer["kind"] == "denied":
            raise sandbox.SandboxViolation(f"the {name} counter tried something its sandbox denies")
        raise sandbox.SandboxError(f"the {name} counter failed in its sandbox")


def _read(entry: parsers.Parser, data: bytes) -> dict[str, Any]:
    session = _Count.open(entry)
    try:
        for start in range(0, len(data), sandbox.CHUNK):
            session.feed(data[start:start + sandbox.CHUNK])
        return session.finish()[0]
    finally:
        session.close()


def due(prof: profile.Profile, values: dict[str, Any]) -> int | None:
    """How many ports an nmap call's profile asks for, from the floor its estimate gives the call's mode: a number, or the
    name of the input that lists them. None for a profile whose estimate says nothing of the mode. The ports a call leaves out
    come off a list and off a sweep of every port; off nmap's own short lists they do not, since nmap takes the next port of its table
    for each (services.cc gettoppts)."""
    floors = (prof.data.get("estimate") or {}).get("requests_at_least") or {}
    floor = floors.get(values.get(prof.data.get("mode_input", "port_profile")))
    left_out = set(values.get("exclude_ports") or [])
    if isinstance(floor, str):
        return len(set(values[floor]) - left_out)
    return floor - len(left_out) if floor == counts.MAX_ASKED else floor


def swept(prof: profile.Profile, values: dict[str, Any]) -> int | None:
    """How many ports a naabu call asks for, or None where Knight cannot say. naabu takes the ports left out off its own short lists too, unlike
    nmap, and Knight holds no copy of those lists, so it does not know how many of them were on one. It numbers the ports from 0
    and gives part k of N each one whose number leaves k - 1 (shard.go inShard)."""
    if values.get("exclude_ports") and values.get("port_profile") not in ("all", "listed"):
        return None
    ports, part = due(prof, values), values.get("slice")
    if ports is None or part is None:
        return ports
    k, total = map(int, part.split("/"))
    return (ports - k + total) // total


def counted(parser: str, data: bytes, prof: profile.Profile, values: dict[str, Any]) -> dict[str, Any]:
    """What the run record of a call whose output `parser` read keeps of its count; {} for a tool with no counter.

    A naabu sweep adds no key where Knight cannot say how many ports it asked for (swept).
    An output with no sound count, and an nmap scan that says of fewer or more ports than its call asked for, give None:
    nobody can say what the rest did. So does a counter that fails or runs out of time in its sandbox:
    what the parser read stands, the call reads as inconclusive, and `count_failed` says that Knight's counter failed and
    not the output. A counter that tries what its sandbox denies, or breaks its shape, raises, as a parser that does, so the run loop files the call as it files that parser's."""
    entry = COUNTERS.get(parser)
    sweep = swept(prof, values) if parser == "naabu_json_v1" else None
    if entry is None or (parser == "naabu_json_v1" and sweep is None):
        return {}
    try:
        record = _read(entry, data)
    except (sandbox.SandboxViolation, parsers.FieldError):
        raise
    except sandbox.SandboxError:
        return {"requests": None, "count_failed": True}
    except parse.ParseError:
        return {"requests": None}
    if sweep is not None:
        # naabu names the ports that answered, and the rest of those the call asked for did not. More answers than ports are another call's.
        cut = {"stopped": True} if "stopped" in record else {}
        return {"requests": {"asked": sweep, "unanswered": sweep - record["asked"], **cut} if record["asked"] <= sweep else None}
    sound = parser != "nmap_xml_v1" or record["asked"] == due(prof, values)
    pair = {key: record[key] for key in ("asked", "unanswered", "refused", "blocked", "alike") if key in record} if sound else None
    return {"requests": pair, **({"extraports": record["extraports"]} if record["extraports"] is not None else {})}
