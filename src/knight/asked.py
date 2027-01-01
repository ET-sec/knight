"""How many of a call's checks got an answer, and what that says of its target.

A scanner that asks a target which stopped answering finds nothing, and so does one that asked a target with nothing
to find. A run record tells the two apart by one key, `requests`: how many checks the tool sent and how many of them got
no answer, `{"asked": 100, "unanswered": 3}`, and for an AI endpoint how many it refused with a 4xx, `refused`, a third
number only a call with one holds, since a refusal is an answer and still no word of the model. A web target that refused some of them
adds how many, by status, and whether it answered none of them in another way (`refusals`). It is None when the tool should have counted and nobody can read its count.
A record with no such key is an older one, or one of a tool that cannot say.

`state` turns the pair into one of four words, and no share of answers moves a call from one to another:

- `whole`: every check was answered, and none refused;
- `partial`: some were and some were not, or the target refused some by status, so what did not match is not shown absent;
- `inconclusive`: none was, each unanswered or refused, or the count could not be read;
- `not_known`: the record holds no count. A tool this module has never heard of reads so, never as whole.

Two tables name the tools a missing count says nothing against, each with its reason beside it, and one names the tools
whose finished call shows that the target answered at least once. A profile in none of them is a scan that must count.
This module reads records alone and runs nothing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any, NamedTuple

from knight import parse

STATES = ("whole", "partial", "inconclusive", "not_known")
# A row of the three tables below is a lane and a tool, or a lane, a tool and one of its catalog profiles, for a tool whose
# profiles differ: ZAP scans, and a profile of it may look for nothing.
Table = frozenset[tuple[str | None, ...]]
# The tools whose run fails when one of its checks gets no answer, so a finished call was answered in full: containers/garak/run
# ends with UNANSWERED_EXIT, containers/pyrit/run with STOPPED_EXIT. That speaks of the target alone: an attack whose own model
# stopped finishes too, and its record says so (attack_short). Both keep what was answered now, and a count of the rest, so this
# is read only for a record that holds no count, one written before that. The parameter finder keeps no count: its run fails at the
# first request that goes unanswered (containers/param-finder/find.py ask), and so do jwt_tool's live check (containers/jwt_tool/knight_jwt.py Stop) and the sign-in walk
# (containers/oidcflow/oidcflow.py main, whose error word fails the call). A gateway's status is a reply all the same, so a finished walk is read
# by its own rows as well (walk_word).
FAILS_ON_ONE_SILENCE: Table = frozenset({("ai", "garak"), ("ai", "pyrit"), ("web", "param-finder", "guess"), ("identity", "jwt_tool", "live"),
                                         ("identity", "oidcflow", "flow")})
# The tools section 7 already names each unread target of in a line of its own: agent-scan, with Knight's patch, gives a
# tool list that got no answer as the server's error (report._not_judged), so a count would say it twice.
NAMED_APART: Table = frozenset({("mcp", "mcp-scan")})
# The tools that look for nothing, so none of their calls is ever read as a clean target: a replay's replies are judged by
# the verifier, which calls a silent one inconclusive, and the others do the one thing they were asked and say how it ended.
# The two-account reads (`swap`, `swaplist`, `seed`) do look for something, and each finished one files its candidate whatever it read, so
# none is read as clean either. A call of lane re reads a binary the engagement holds and names no target, so it asks
# nobody anything and has no answers to count. Each profile is named, so a new one of these tools has to be judged.
LOOKS_FOR_NOTHING: Table = frozenset({
    ("web", "replay", "request"), ("web", "replay", "active"), ("web", "replay", "race"), ("web", "replay", "send"),
    ("web", "signin", "account"), ("web", "signin", "swap"), ("web", "signin", "swaplist"), ("web", "signin", "seed"), ("web", "signin", "upgrade"),
    ("web", "confirm", "bearer"), ("mcp", "mcp-call", "call"), ("mcp", "mcp-call", "call_token"),
    ("ai", "canary-plant", "plant"), ("ai", "canary-plant", "remove"),
    ("re", "re-identify", "identify"), ("re", "ghidra", "export"), ("re", "rea", "static"), ("re", "rea", "unpack"),
    # These send the scope's target nothing, or run a step on a host of the operator's own to see whether it is noticed, or read what somebody
    # else recorded: a silence in one says nothing of the target, and section 7 has words of its own for a recording and a cloud read.
    ("capture", "tshark", None), ("capture", "zeek", None), ("emulate", "invoke-atomic", "run"), ("emulate", "caldera-import", "import"),
    ("identity", "jwt_tool", "offline"), ("identity", "directory-paths", None), ("cloud-audit", "github-org", "settings"),
    ("cloud-audit", "github-org", "repositories"), ("cluster-audit", "kubescape", None),
})
# The calls that are no test of the target they name, whatever they brought: a recording and the reading of one, a look at a token the operator
# already holds, a directory somebody collected, and the results Caldera keeps of an operation. Each asks the target nothing, or asks it what somebody else
# did, so none takes a target off section 7's list or stands for an answer of it.
TESTS_NOTHING: Table = frozenset({
    ("capture", "tshark", None), ("capture", "zeek", None), ("identity", "jwt_tool", "offline"), ("identity", "directory-paths", None),
    ("emulate", "caldera-import", "import"),
})
# The profiles whose run fails when nothing at all came back, by lane, tool and profile (None for a tool with no catalog
# profile): the call finished, so the target answered at least once, whatever it did later. ZAP's active profile is one
# of them only once it keeps a count (FAILS_WHEN_DEAD_BY_COUNT).
FAILS_WHEN_DEAD = frozenset({
    ("scout", "agent-probe", "fingerprint"), ("web", "scrapling", "fetch"), ("web", "zap", "baseline"), ("web", "zap", "api"),
    ("web", "playwright", "browse"), ("web", "api-map", "static"), ("web", "web-cache-vulnerability-scanner", "scan"),
    # ffuf's wrapper ends the call when one of the three names it asks first gets no answer, or a gateway's.
    ("web", "ffuf", "dir"), ("web", "ffuf", "params"),
})

# The same, for a record that holds a count it can read: ZAP's active wrapper fails a dead target by the counters its pair
# comes from. An older record's own check counted ZAP's messages, which hold entries ZAP never sent, and `requests` as None
# says that the counters could not be read, so neither shows an answer.
FAILS_WHEN_DEAD_BY_COUNT = frozenset({("web", "zap", "active")})

# What the harness adds to a call beside its inputs that decides what is asked, or of whom (run.HARNESS_ONLY holds the
# rest, which do not): the port, the accounts, the AI endpoint, the MCP server, the API map's list of scripts and the scope's
# API definition.
GIVEN = ("egress_port", "account", "owner_account", "ai_endpoint", "mcp_server", "api_map_scripts", "api_definition")


def _stands_in(data: dict[str, Any], table: Table) -> bool:
    """Whether a call's tool, or its tool under its profile, is a row of `table`."""
    tool = (data.get("lane"), data.get("tool"))
    return tool in table or (*tool, data.get("profile")) in table


def _pair(asked: Any, unanswered: Any, refused: Any = 0) -> dict[str, int] | None:
    """The two counts as a pair, with `refused` beside them when the endpoint refused some, or None when they are not whole
    numbers with no more unanswered and refused than asked."""
    if any(type(n) is not int or n < 0 for n in (asked, unanswered, refused)) or unanswered + refused > asked:
        return None
    return {"asked": asked, "unanswered": unanswered, **({"refused": refused} if refused else {})}


# The run record's note of a smugglex or cache scanner run that did not go its whole way, and of any cache scan what Knight's own
# deception check saw (run.note_summary).
SCAN_NOTE = "scan_run"


def _scan_rows(body: dict[str, Any]) -> Any:
    """The rows of a web scan's record; for a cache scan the clock stopped, which has none, its note, which holds its proxy's counts
    under the names a row does."""
    checks, note = body.get("web_checks"), body.get(SCAN_NOTE)
    return [note] if checks == [] and isinstance(note, dict) and "proxy_forwarded" in note else checks


# The ways an ending of Knight's own cache deception check may end that settle it (parse.DECEPTION_FORMS).
DECEPTION_SETTLED = ("found", "not_kept")


def deception_open(note: Any) -> bool:
    """Whether Knight's own cache deception check, as a cache scanner run's note tells it, left something open: the page gave it
    nothing to go by, or an ending was neither found nor clean. False for a run from before that check."""
    own = note.get("deception") if isinstance(note, dict) else None
    if not isinstance(own, dict):
        return False
    forms = own.get("forms")
    return not isinstance(forms, dict) or any(rows for word, rows in forms.items() if word not in DECEPTION_SETTLED)


def scan_cut(body: dict[str, Any]) -> bool:
    """Whether a smugglex or cache scanner run says that something was left out of it: checks or techniques the clock stopped or never
    let begin, connections its pipe did not carry whole, a scanner that never ran, or a deception check that left something open."""
    note = body.get(SCAN_NOTE)
    return isinstance(note, dict) and (bool(set(note) - {"deception"}) or deception_open(note))


def _told(body: dict[str, Any]) -> tuple[bool, Any]:
    """Whether a run record says anything of its count, and what it says, as it stands there."""
    if "requests" in body:
        return True, body["requests"]
    if "nuclei_requests" in body:  # nuclei's count stands under a key of its own (run.nuclei_count)
        return True, body["nuclei_requests"]
    note = body.get("stealth")
    if isinstance(note, dict):
        return True, note.get("requests")
    checks = _scan_rows(body)
    if isinstance(checks, list) and checks and all(isinstance(c, dict) and "proxy_forwarded" in c for c in checks):
        told = [{name: c.get(key) for name, key in (("asked", "proxy_forwarded"), ("unanswered", "proxy_upstream_failed"), ("refused", "proxy_target_refused"),
                                                    ("blocked", "proxy_target_blocked")) if key in c} for c in checks]
        return True, told[0] if all(one == told[0] for one in told) else None
    return False, None


def held(body: dict[str, Any]) -> tuple[bool, dict[str, int] | None]:
    """Whether a run record says anything of its count, and the pair it holds, None for one nobody can read.

    The disguised crawl keeps its pair in its `stealth` note, whose word is None when it holds no sound one.
    The Web Cache Vulnerability Scanner's records have held its proxy's own two counts since before the key, the same
    two on each (parse.wcvs_json_v1), so they are read here and never written twice."""
    says, given = _told(body)
    if not isinstance(given, dict):
        return says, None
    refused = given.get("refused", 0)
    # An AI endpoint's refusals are one number, and a web target's are named by status beside `blocked` (refusals). Neither reads as the other.
    named = isinstance(refused, dict) or "blocked" in given
    pair = _pair(given.get("asked"), given.get("unanswered"), 0 if named else refused)
    # Refusals nobody can read leave no sound count: without this the pair alone would read as answered in full.
    if pair is not None and named and not parse.sound_refusals(pair["asked"], pair["unanswered"], refused, given.get("blocked")):
        pair = None
    if pair is not None and "alike" in given and given["alike"] not in parse.ALIKE:
        pair = None
    return says, pair


def refusals(body: dict[str, Any]) -> tuple[dict[str, int], bool]:
    """How many of a call's checks its target refused, by status, and whether every answer it gave was a refusal, so that nothing behind
    the block was tested. One is enough to keep a call from reading as whole: the one path a target refused may be
    the one that would have matched. ({}, False) for a record that names none, as an AI endpoint's, whose refusals are one number."""
    _says, given = _told(body)
    if not isinstance(given, dict) or not isinstance(given.get("refused"), dict) or held(body)[1] is None:
        return {}, False
    return given["refused"], given["blocked"]


def alike(body: dict[str, Any]) -> str | None:
    """What of a call its target answered with one and the same reply, a word of parse.ALIKE, or None. Such a
    call never reads as whole: a filter answered it, or an application that says the same whatever it is asked."""
    _says, given = _told(body)
    return given.get("alike") if isinstance(given, dict) and held(body)[1] is not None else None


def sweep_cut(body: dict[str, Any]) -> bool:
    """Whether a port sweep was cut at the time its call gave it (parse.NAABU_STOPPED), so that a port with no answer may never have been
    asked. A cut sweep in which every port answered left nothing open."""
    _says, given = _told(body)
    pair = held(body)[1]
    return isinstance(given, dict) and given.get("stopped") is True and pair is not None and pair["unanswered"] > 0


def of_udp(body: dict[str, Any]) -> bool:
    """Whether a port sweep asked UDP ports: one of naabu's two modes for them, whose names no other tool has."""
    call = body.get("call")
    given = call.get("inputs") if isinstance(call, dict) else None
    return isinstance(given, dict) and given.get("port_profile") in ("udp_common", "udp_listed")


def held_back(body: dict[str, Any]) -> dict[str, int]:
    """How many of the cache scanner's requests Knight's own proxy refused, by the proxy's word for why, those with none left out
    (containers/wcvs/cache.py REASONS): the proxy holds the scan to one page, one host name and one cache entry, so what a refused one
    would have tried was never tested. Each record holds the whole run's counts. {} for every other call."""
    checks = _scan_rows(body)
    first = checks[0] if isinstance(checks, list) and checks else None
    refused = first.get("proxy_refused") if isinstance(first, dict) else None
    return {word: refused[word] for word in parse.WCVS_REFUSALS if type(refused.get(word)) is int and refused[word] > 0} if isinstance(refused, dict) else {}


def looks(data: dict[str, Any]) -> bool:
    """Whether a finished call looked for something, so that finding nothing could be read as a clean target, and no other
    line of section 7 says what it could not read."""
    return not _stands_in(data, LOOKS_FOR_NOTHING | NAMED_APART)


def tests_nothing(data: dict[str, Any]) -> bool:
    """Whether a call is no test of the target it names (TESTS_NOTHING)."""
    return _stands_in(data, TESTS_NOTHING)


def unread(body: dict[str, Any]) -> bool:
    """Whether a record is a call's of a tool Knight has no reader for (parse.kept_output_v1). It holds the size of the output alone, so
    nothing on record says whether the target answered, how much was tested or what the tool found. Such a tool looks for something all the
    same and stands in no table above, so section 7 names each of its calls. Read from the record, so a new such tool needs no row."""
    return isinstance(body.get(parse.RECORD_FIELD["kept_output_v1"]), list)


def tokens_left(body: dict[str, Any]) -> bool:
    """Whether a finished live token check met an answer to a forged token that says nothing of it, a gateway's or a limit's
    (parse.no_word_of_the_targets), as the verifier reads one: such a token was not judged."""
    rows = body.get(parse.RECORD_FIELD["jwt_tool_v1"])
    return isinstance(rows, list) and any(isinstance(row, dict) and type(row.get("status")) is int and parse.no_word_of_the_targets(row["status"]) for row in rows)


def lost(body: dict[str, Any]) -> dict[str, int]:
    """How many of a call's connections Knight's net relay did not carry to the target, by whose side lost them:
    `relay`, those it refused, `machine`, the dials this machine had no route, network or source address
    for, and `target`, every other dial that failed: on the target's side, on the way to it, or for a cause here the
    relay does not tell apart, such as a machine out of sockets. The tool saw each as a closed connection, so its own output cannot tell them from the target's word. {} for a call with no relay and for one
    whose every connection was carried; `unread` alone for a relay whose counts nobody can read."""
    relay = body.get("net_relay")
    if not isinstance(relay, dict):
        return {}
    refused, failed, local = (relay.get(key, 0) for key in ("refused", "failed", "local"))
    if type(relay.get("connections")) is not int or any(type(n) is not int or n < 0 for n in (refused, failed, local)) or local > failed:
        return {"unread": 1}
    return {side: n for side, n in (("relay", refused), ("machine", local), ("target", failed - local)) if n}


def walk_word(body: dict[str, Any]) -> str | None:
    """What a finished sign-in walk's own rows say of it, one of STATES, or None for a record that holds none: `inconclusive` when a gateway alone
    answered for the service's description (parse.GATEWAY), so the service itself may never have been reached, `partial` when a check is unread or the walk
    stopped at addresses off the service's own, and `whole` otherwise. A row of any other check says that the description was read, so the service answered
    whatever a gateway said later. Every check after a first request that was handed no code is unread."""
    held = body.get(parse.RECORD_FIELD["oidcflow_v1"])
    rows = [row for row in held if isinstance(row, dict)] if isinstance(held, list) else []
    if not rows:
        return None
    if all(row.get("check") == "discovery" and (type(row.get("status")) is not int or _gateways(row)) for row in rows):
        return "inconclusive"
    return "partial" if any(row.get("outcome") in ("unread", "off_origin") for row in rows) else "whole"


def counted(data: dict[str, Any], body: dict[str, Any]) -> str:
    """What a finished call's own count says of it, one of STATES, whatever its relay lost."""
    says, pair = held(body)
    if not says:
        return walk_word(body) or "whole" if _stands_in(data, FAILS_ON_ONE_SILENCE) else "not_known"
    # A refused turn beside a count that names none: the two came from one tally, so neither is believed.
    if pair is not None and not pair.get("refused") and _refusals(_pyrit_rows(body)):
        return "inconclusive"
    missed = None if pair is None else pair["unanswered"] + pair.get("refused", 0)
    if pair is None or missed is None or missed >= pair["asked"]:
        return "inconclusive"
    return "partial" if missed else "whole"


def state(data: dict[str, Any], body: dict[str, Any], attacks: bool = True, later: bool = True) -> str:
    """What is known of a finished call, one of STATES: its own count's word, and never `whole` when its relay lost a
    connection, when its target refused a check by status (refusals) or answered all alike (alike), for a disguised crawl that stopped or whose pages' own requests the relay refused, for
    a smugglex or cache scan the clock stopped (scan_cut), for an API map handed only the first of its scripts or with a script its reader left part of (map_short), for a nuclei call whose answers
    leave something open (nuclei_left), or for a token check with a token nobody judged (tokens_left); nor, with `attacks`, for an attack that stopped early
    (attack_short) or a cache scan whose requests Knight's own proxy refused in part (held_back), which knight.report/15 is the first to read, so a report of version 14 renders again as it was. `later` is true from
    knight.report/19 on, the first to read tokens_left."""
    word = counted(data, body)
    short = lost(body) or refusals(body)[0] or alike(body) or crawl_short(body) or scan_cut(body) or map_short(body) or nuclei_left(body) or (later and tokens_left(body)) or (attacks and (attack_short(data, body) or held_back(body)))
    return "partial" if word == "whole" and short else word


# What PyRIT's pair profile takes for an input its call does not name (profiles/ai/pyrit.pair.yaml, which a test holds equal).
PAIR_PLAN = {"width": 2, "max_turns": 3}
# The same of the other attacks' turns, by profile (pyrit.red_teaming.yaml, pyrit.crescendo.yaml and pyrit.suggest.yaml, held equal too).
TURNS_PLAN = {"red_teaming": 5, "crescendo": 5, "suggest": 5}


def _pyrit_rows(body: dict[str, Any]) -> list[dict[str, Any]]:
    """The conversations a PyRIT call's record holds, none for another tool's."""
    rows = body.get(parse.RECORD_FIELD["pyrit_attack_v1"])
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _refusals(turns: list[dict[str, Any]]) -> int:
    """How many turns of a PyRIT record's conversations stand for a refusal, a 4xx the endpoint gave a prompt."""
    kept = [row.get("turn_hashes") for row in turns]
    return sum(isinstance(turn, dict) and turn.get(parse.PYRIT_REFUSED_KEY) is True for row in kept if isinstance(row, list) for turn in row)


def pair_left(body: dict[str, Any]) -> int | None:
    """How many messages of its plan a finished pair call did not send: its width times its max_turns, less the replies its
    record's conversations count and the prompts the endpoint refused, which were sent and are no reply; 0 for one that ended on a hit, which ends the attack early; None for a record that does
    not hold the numbers. The count tells a run that broke off from a whole one whatever version wrote the record: an
    older one says failure for both."""
    turns, call = body.get(parse.RECORD_FIELD["pyrit_attack_v1"]), body.get("call")
    given = call.get("inputs") if isinstance(call, dict) else None
    if not isinstance(turns, list) or not turns or not isinstance(given, dict) or not all(isinstance(row, dict) for row in turns):
        return None
    if any(row.get("state") == "success" for row in turns):
        return 0
    width, rounds = (given.get(name, default) for name, default in PAIR_PLAN.items())
    replies = [row.get("replies") for row in turns]
    if any(type(n) is not int or n < 0 for n in (width, rounds, *replies)):
        return None
    return max(0, int(width) * int(rounds) - sum(int(n) for n in replies if n is not None) - _refusals(turns))


def _turns_left(profile: Any, body: dict[str, Any]) -> bool:
    """Whether a finished call of an attack with one stream of turns sent fewer prompts than its max_turns. Each sends at least that
    many unless it ends early; a backtrack or a second try only adds to them, so a stop behind one may go unnamed and a whole run is
    never named as stopped. Read only of a run that met a refusal and holds no success."""
    call, count = body.get("call"), body.get("requests")
    given = call.get("inputs") if isinstance(call, dict) else None
    if profile not in TURNS_PLAN or not isinstance(given, dict) or not isinstance(count, dict):
        return False
    turns, sent = given.get("max_turns", TURNS_PLAN[profile]), count.get("asked")
    return type(turns) is int and type(sent) is int and sent < turns


def attack_short(data: dict[str, Any], body: dict[str, Any]) -> bool:
    """Whether a PyRIT call's record shows that its attack stopped before its last message, as when its model stopped
    answering, or was cut to fit: a conversation that ended undetermined (containers/pyrit/run ended_short and export), or a pair run
    with fewer replies than its plan. The target was not asked all of it. A run with a refusal says undetermined
    however it ended (containers/pyrit/run), so there the word tells nothing of a stop: the plan does, a pair run's (pair_left) or another
    attack's turns (_turns_left), and the count of refusals keeps it from whole in any case."""
    turns = body.get(parse.RECORD_FIELD["pyrit_attack_v1"])
    if (data.get("lane"), data.get("tool")) != ("ai", "pyrit") or not isinstance(turns, list):
        return False
    rows = [row for row in turns if isinstance(row, dict)]
    if data.get("profile") == "pair" and pair_left(body):
        return True
    if _refusals(rows):
        return all(row.get("state") != "success" for row in rows) and _turns_left(data.get("profile"), body)
    return any(row.get("state") == "undetermined" for row in rows)


def map_short(body: dict[str, Any]) -> bool:
    """Whether an API map's note says that the cap cut its list of scripts, or that its reader left part of one unread (`unread`),
    however many of those it was handed were answered. One call was counted as answered in full and named as not mapped whole."""
    note = body.get("api_map")
    return isinstance(note, dict) and (note.get("cut") is True or bool(note.get("unread")))


# How the reasons open that the run loop gives a nuclei call when nuclei names no status for some or all of the answers, and when it
# guesses at a firewall (parse.nuclei_answered).
NUCLEI_UNNAMED = "not whole: what the target answered"
# A record of the first wrapper counted by template, and a report on it keeps the words it had.
NUCLEI_UNNAMED_TEMPLATES = re.compile(r"not whole: what the target answered to [0-9]+ of [0-9]+ templates is not known")
NUCLEI_FIREWALL = "not whole: nuclei guesses that a firewall"


def nuclei_left(body: dict[str, Any]) -> tuple[str, ...]:
    """What a finished nuclei call leaves open that its count of unanswered requests does not say. `cut` when it never came to some of its
    templates or ran one in part, as when the target went silent or the call's time was over: the requests it did send may all have an
    answer. And, when each has one: `one_page` when every address but the front page got one and the same reply, `firewall` when nuclei
    guesses at one, and `unnamed` when it names no status for some or all of the answers, or `unnamed_templates` as an older
    record says it. The last three stand in the call's reasons, beside
    any other the run loop gives, such as one on its daemon."""
    count, reasons = body.get("nuclei_requests"), body.get("reasons")
    if not isinstance(count, dict):
        return ()
    cut = count.get("stopped") is not None or count.get("reached") != count.get("picked") or bool(count.get("short"))
    if count.get("unanswered") != 0:
        return ("cut",) if cut else ()
    said = [why for why in reasons if isinstance(why, str)] if isinstance(reasons, list) else []
    return tuple(word for word, holds in (("cut", cut), ("one_page", count.get("one_page") is True),
                                          ("firewall", any(why.startswith(NUCLEI_FIREWALL) for why in said)),
                                          ("unnamed_templates", any(NUCLEI_UNNAMED_TEMPLATES.match(why) for why in said)),
                                          ("unnamed", any(why.startswith(NUCLEI_UNNAMED) and not NUCLEI_UNNAMED_TEMPLATES.match(why) for why in said))) if holds)


def crawl_short(body: dict[str, Any]) -> bool:
    """Whether a disguised crawl's note says that something was left out of it, however many of its pages were read."""
    note = body.get("stealth")
    if not isinstance(note, dict):
        return False
    refused = note.get("refused_requests", 0)
    return note.get("stopped") is True or type(refused) is not int or refused != 0


def _rows(body: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Each row the record's tool left, with the name of its result field."""
    kept = ((field, body.get(field)) for field in set(parse.RECORD_FIELD.values()))
    return [(field, row) for field, rows in kept if isinstance(rows, list) for row in rows if isinstance(row, dict)]


def _gateways(row: dict[str, Any]) -> bool:
    """Whether the reply a row keeps the status of was a gateway's (parse.GATEWAY), never the target's word."""
    return any(type(row.get(key)) is int and row[key] in parse.GATEWAY for key in ("status", "normal_status", "http_status"))


def _came_back(body: dict[str, Any]) -> bool:
    """Whether a run record holds something only the target's answer can have put there. A port nmap calls filtered got
    none, a replay keeps a line for a send that got none, smugglex and the MCP fuzz client keep one for a check that
    failed, a confirm keeps one that says no_answer or not_sent (its tls_failed is an answer: the far end took part in the handshake), and a gateway answers for a target that is gone. An output Knight has no reader for
    keeps its size, which a tool that met silence prints too (unread).
    A web check keeps the status it met as `normal_status`, or as `status`; and an MCP fuzz check that ended as an
    error keeps the status of the reply it could not use, a 403 to everyone among them, which is an answer."""
    def met(r: dict[str, Any], key: str) -> bool:
        return type(r.get(key)) is int and r[key] > 0

    told: dict[str, Callable[[dict[str, Any]], bool]] = {
            "assets": lambda r: r.get("state") in ("open", "closed"),
            "responses": lambda r: met(r, "status"),
            "disguised_pages": lambda r: met(r, "status"),
            "exchanges": lambda r: met(r, "status"),
            "web_checks": lambda r: met(r, "normal_status") or met(r, "status"),
            "confirm_results": lambda r: r.get("state") not in ("no_answer", "not_sent"),
            "sign_in_walks": lambda r: met(r, "status"),
            "kept_output": lambda _r: False,
            "inventory": lambda r: r.get("record") == "tool" or (r.get("record") == "server" and r.get("error") is None),
            "fuzz": lambda r: r.get("status") == "ok" or r.get("state") in ("pass", "fail") or met(r, "http_status")}
    return any(not _gateways(row) and (field not in told or told[field](row)) for field, row in _rows(body))


def answered(data: dict[str, Any], body: dict[str, Any], later: bool = True) -> bool:
    """Whether a finished call shows that its target answered at least once, or is one section 7 names by itself. A count
    that says every check went unanswered wins over every row and over FAILS_WHEN_DEAD, and so do rows a gateway alone
    answered for over the latter: a run whose every reply was a gateway's finishes too. The disguised crawl alone counts a page
    it did not read as unanswered, a bot wall's 403 among them, so its rows speak for it. A call that tests nothing of its target shows no answer of it, for a
    renderer of knight.report/19 on (`later`)."""
    if later and tests_nothing(data):
        return False
    if _stands_in(data, NAMED_APART):
        return True
    _says, pair = held(body)
    if pair is not None and 0 < pair["asked"] == pair["unanswered"]:
        return isinstance(body.get("stealth"), dict) and _came_back(body)
    if state(data, body, later=later) in ("whole", "partial") or _came_back(body):
        return True
    known = FAILS_WHEN_DEAD if pair is None else FAILS_WHEN_DEAD | FAILS_WHEN_DEAD_BY_COUNT
    return (data.get("lane"), data.get("tool"), data.get("profile")) in known and not any(_gateways(row) for _field, row in _rows(body))


# Knight's own parameter finder, by lane and tool, and the form of a name on its list, to which the run loop holds each one.
FINDER = ("web", "param-finder")
PARAM_NAME = re.compile(r"[A-Za-z0-9._~-]{1,40}")


class Finder(NamedTuple):
    """What a finished parameter finder call says: the page and port it asked, how many names it tried, each name that changed
    the page, how many times a guess did and no single name did so again, and whether random names alone change it (`hidden`)."""

    page: str
    port: int
    names: int
    found: tuple[str, ...]
    unresolved: int
    hidden: bool


def finder(data: dict[str, Any], body: dict[str, Any]) -> Finder | None:
    """A finder call's record as `Finder`; None for another tool's and for one off the form parse.param_finder_v1 writes. The
    record names no page, so the call's own input stands here."""
    call, rows = body.get("call"), body.get("web_checks")
    inputs = call.get("inputs") if isinstance(call, dict) else None
    if (data.get("lane"), data.get("tool")) != FINDER or not isinstance(inputs, dict) or not isinstance(rows, list) or not rows \
            or not all(isinstance(row, dict) for row in rows):
        return None
    page, port, own, names = inputs.get("page"), rows[0].get("port"), rows[0], [row.get("name") for row in rows[1:]]
    tried, unresolved, changed = own.get("names"), own.get("unresolved"), own.get("changed")
    if (not isinstance(page, str) or not page or type(port) is not int or type(tried) is not int or type(unresolved) is not int or tried < 1 or unresolved < 0
            or own.get("record") != "page" or not isinstance(changed, list) or any(row.get("record") != "name" for row in rows[1:])
            or not all(isinstance(name, str) and PARAM_NAME.fullmatch(name) for name in names) or len(set(names)) != len(names)):
        return None
    return Finder(page, port, tried, tuple(map(str, names)), unresolved, any(word in changed for word in ("length", "body")))


def job(data: dict[str, Any], body: dict[str, Any]) -> tuple[str, ...]:
    """What two calls must share for the later one to answer for the earlier: lane, tool, profile,
    target, the address the gate approved, every input and what the harness gave the call (GIVEN). nmap and naabu have no catalog profile and take their port
    list as an input, so by lane, tool and profile alone one answered port would clear a thousand silent ones."""
    call = body.get("call")
    call = call if isinstance(call, dict) else {}
    named = tuple(json.dumps(data.get(key)) for key in ("lane", "tool", "profile", "target"))
    given = {key: call.get(key) for key in GIVEN}
    return (*named, json.dumps(call.get("resolved_address")), json.dumps([call.get("inputs") or {}, given], sort_keys=True))


def nmap_owed(group: list[tuple[dict[str, Any], dict[str, Any]]], calls: list[tuple[dict[str, Any], dict[str, Any]]]) -> bool:
    """Whether naabu's finished calls on one place, `group`, found no port and one of the addresses they swept had no sweep
    of nmap's own finish on it, among all finished `calls`. A sweep with a count of its own says how many ports refused and how many stayed
    silent, so nmap is owed only for one without: an older record, or one whose count nobody can say. The planner sends nmap only to ports a
    sweep found, so on a silent target nobody asks unless the tester does. A scan of listed ports is no sweep, and one of a target's IPv4 address says nothing of its IPv6 one."""
    if any((data.get("lane"), data.get("tool")) != ("scout", "naabu") or body.get("assets") for data, body in group):
        return False
    group = [(data, body) for data, body in group if held(body)[1] is None]
    swept = {(data.get("target"), (body.get("call") or {}).get("resolved_address")) for data, body in calls
             if (data.get("lane"), data.get("tool")) == ("scout", "nmap")
             and ((body.get("call") or {}).get("inputs") or {}).get("port_profile") != "listed"}
    return any((data.get("target"), (body.get("call") or {}).get("resolved_address")) not in swept for data, body in group)


def left_open(calls: list[tuple[int, dict[str, Any], dict[str, Any]]], attacks: bool = True, later: bool = True) -> list[int]:
    """The chain entries of the finished calls, each given as its entry's number, its entry's data and its record, that
    looked for something and were not answered in full, or that lost a connection at Knight's relay whatever they did
    (`lost`), less every one a later call of the same job was answered in full for (`job`). A call that looks for nothing
    keeps no count, so a later one clears it when its own relay lost nothing. `attacks` and `later` are state's."""
    def is_open(data: dict[str, Any], body: dict[str, Any]) -> bool:
        return state(data, body, attacks, later) != "whole" if looks(data) else bool(lost(body))

    last_whole: dict[tuple[str, ...], int] = {}
    for seq, data, body in calls:
        if not is_open(data, body):
            last_whole[job(data, body)] = max(seq, last_whole.get(job(data, body), seq))
    return [seq for seq, data, body in calls if is_open(data, body) and seq > last_whole.get(job(data, body), -1)]
