"""The coverage map: every place of an engagement with one closed word for what was tested there.

`make` takes the full report model `report.build` made at one chain head and the verified scope it was built under, and
returns the map: each scope target, and under it each place Knight met, a place being one port of one address, or the
address itself for calls that name no port. `page` gives it as one HyperText Markup Language (HTML) file with an inline
picture, `ledger` as JavaScript Object Notation (JSON). It runs nothing, signs nothing and writes nothing to the chain.

Nothing is counted twice, and the map judges nothing the report has judged:

- Each call entry at the head, and each started call with no outcome, stands at one place: its target, the address it was
  approved for and the port its record names (`_port`). A refused call keeps no record the reader opens, so it stands at
  the address itself. A call on a binary names no target and stands at no place.
- Each gap is a fact line of section 7, "Not tested and why", found from the chain entries the line's claim names, in the
  line's own words. The map counts no answer: what a count says of its call is `asked.py`'s word, which section 7 prints.
- A finding is a mark beside a place's word and never the word, at the place of the first call that saw it.

The word of a place, one of WORDS, comes from its calls (`_word`, `_place_word`). `tested` wants a call that looks for a
weakness (SEEKS) answered in full there, every other call there finished, and no line of section 7 on any.
Calls that only find out what is there leave an address `scanned`, or `scanned_in_part` with something left open, and
a port `found_not_tested`; `tested_in_part` wants a call that looks for a weakness and ran (`_in_part`). What the scope signs
is on the map from the start: a target, each address it lists for a name (`resolved`), and each AI endpoint, MCP server and
API definition (SIGNED). A scope target's word is folded from its places (`_folded`), and it is never `tested` while an
address (report.address_counts) or an endpoint signed there was not called, or the planner's line names it, though section 7 may be silent.

The client's version keeps back what the sanitized report keeps back: addresses, ports, what stands at
them, how many addresses a target holds, how much a test asked and where each finding is. So it holds one box for each scope
target (`_kept_back`). Its values are `report.sanitize`'s own work: each is a line of parts, those lines join the full model
as one more section, and what comes back is what prints (`sanitize`). So each handle is the report's, and a name the scope
excludes is a number alone. No planning module imports this one.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
from collections.abc import Iterable
from typing import Any

from knight import asked, audit, decision, findings, graph, output, profile, records, report, sarif
from knight.naming import GraphError

SCHEMA = "knight.coverage/1"
# Each word with what the page calls it and what it means.
WORDS = {
    "tested": ("tested", "A call that looks for a weakness was answered in full here, and nothing that was asked here was left open."),
    "scanned": ("scanned, not tested", "Calls that only find out what is there, such as a port scan or a crawl, were answered in full here. None looked for a weakness."),
    "tested_in_part": ("tested in part", "A call that looks for a weakness ran here, something answered, and something was left open: checks with "
                                         "no answer or no count, a call that was refused, failed or stopped, or a place nobody tested."),
    "scanned_in_part": ("scanned in part", "Calls that only find out what is there got an answer here, and something was left open. No call that "
                                           "looks for a weakness ran."),
    "no_answer": ("no answer", "Calls finished here, and none shows that anything answered."),
    "not_finished": ("not finished", "Calls were tried here, and none of them finished."),
    "found_not_tested": ("found, not tested", "Knight met this place, and no call that looks for a weakness named it."),
    "not_tried": ("not tried", "The scope holds it, and no call was made to it."),
}
# The words of a place where something answered.
ANSWERED = {"tested", "scanned", "tested_in_part", "scanned_in_part"}
NOT_PROVED = ("The words speak of the tests that ran, which each place names. A test Knight did not run is not in the word, and a place "
              "tested in full can still hold a weakness no test here looks for. A port no scan saw open is not on the map. "
              "This file is not signed and no audit chain entry records it: the signed report of the same entry is the record.")
KEPT_BACK = ("This is the client's version. Like the client's report it leaves out addresses, ports, what stands at them, how many addresses "
             "a target holds, how much each test asked and where each finding is. The full map holds them. It does give each tool's calls on "
             "a target and the numbers of their entries.")
TESTERS_OWN = "What the tester wrote of areas they did not test is in the report's section 7 alone."
# Section 7's lines that speak of a scope target and not of the calls their claim happens to rest on, and those that speak
# of neither, by sarif.COVERAGE's rule names.
OF_A_TARGET = ("target_not_finished", "target_unanswered", "called_in_part")
PLANNERS = "planner_skipped"
OF_NO_CALL = ("osint_unfinished", PLANNERS)
# The tools that look for a weakness, by lane, tool and, where its profiles differ, catalog profile, as asked.py's tables name
# one. A tool in no row only finds out what is there, or does the one thing it was asked, so a new one never makes a place read
# as tested before somebody has judged it.
SEEKS: asked.Table = frozenset({
    ("identity", "jwt_tool", "live"), ("identity", "oidcflow", "flow"), ("infra", "nuclei", "default-logins"), ("infra", "nuclei", "file-read"), ("infra", "nuclei", "kev-verify"),
    ("ai", "garak"), ("ai", "pyrit"), ("mcp", "mcp-fuzz"), ("mcp", "mcp-scan", "inspect"), ("web", "smugglex", "scan"),
    ("web", "playwright", "variant"),
    ("web", "web-cache-vulnerability-scanner", "scan"), ("web", "zap", "active"), ("web", "zap", "api"), ("web", "zap", "baseline"),
})
# What a scope signs at one port of a target: its list there, the field a call names its entry in, the words before its id and
# the id's kind.
SIGNED = (("ai_endpoints", "ai_endpoint", "AI endpoint ", report.AI_ENDPOINT_KIND), ("mcp_servers", "mcp_server", "MCP server ", report.MCP_SERVER_KIND),
          ("api_definitions", "api_definition", "API definition ", "name"))
# The graph's kinds of node that say what stands at a port, in the page's words. A web app's scheme is one of graph.SCHEMES.
STANDS = {"web_app": "web application", "ai_endpoint": "AI endpoint", "mcp_server": "MCP server", "agent_platform": "agent platform"}

Label = tuple[report.Part, ...]
# A name, an address, a port and its protocol. Every call that names a port speaks to it over TCP.
Place = tuple[str, str | None, int | None, str]
TCP = "tcp"


class CoverageError(Exception):
    """A coverage map cannot be made from this model as asked."""


@dataclasses.dataclass(frozen=True)
class Test:
    """One tool under one profile at one place: its calls' chain entries, the section 7 lines on them, by number, and how many
    checks its finished calls say they asked, None when none left a count or in the client's version."""

    label: int
    word: str
    entries: tuple[int, ...]
    gaps: tuple[int, ...]
    asked: int | None


@dataclasses.dataclass(frozen=True)
class Box:
    """One place. `name`, `address`, `service` and each of `untried`, what the scope signs there that no test named, are numbers
    of the map's labels. In the client's version it is a target's places as one (`joined`)."""

    name: int
    address: int | None
    port: int | None
    protocol: str
    stands: tuple[str, ...]
    service: int | None
    word: str
    tests: tuple[Test, ...]
    verified: int
    not_shown_fixed: int
    candidates: int
    untried: tuple[int, ...] = ()
    joined: bool = False
    # Whether a call that looks for a weakness ran here (`_sought`).
    sought: bool = False


@dataclasses.dataclass(frozen=True)
class Target:
    """One entry of the scope, or, with no name, the calls to names the scope does not hold."""

    name: int | None
    word: str
    called: tuple[int, int] | None
    gaps: tuple[int, ...]
    boxes: tuple[Box, ...]


@dataclasses.dataclass(frozen=True)
class Map:
    engagement: str
    head: dict[str, Any]
    head_time: str
    scope_sha256: str
    renderer: str
    tier: str
    calls: int
    labels: tuple[Label, ...]
    targets: tuple[Target, ...]
    gaps: tuple[tuple[str, int], ...]
    elsewhere: tuple[int, ...]
    excluded: tuple[int, ...]
    # Verified findings, findings called fixed and not shown fixed, and candidates, over the whole engagement.
    findings: tuple[int, int, int]


@dataclasses.dataclass(frozen=True)
class _Call:
    """One call entry, or one started call with no outcome (`body` None and `status` started)."""

    seq: int
    data: dict[str, Any]
    body: dict[str, Any] | None

    @property
    def done(self) -> bool:
        return self.body is not None and self.data.get("status") == "done"


class _Labels:
    """Every value the map prints, as lines of parts, so that `sanitize` can hand them all to the report's own."""

    def __init__(self) -> None:
        self.held: list[Label] = []

    def add(self, *parts: report.Part) -> int:
        self.held.append(tuple(parts))
        return len(self.held) - 1


def _canonical(name: Any) -> str:
    """A name or address as the gate writes it, or as given when it is neither."""
    try:
        return records.canonical_target(str(name))
    except records.RecordError:
        return str(name)


def _port(body: dict[str, Any] | None) -> int | None:
    """The one port a call names: its `port` input, or the port the run loop opened for it; None for a scan of many ports."""
    call = (body or {}).get("call")
    call = call if isinstance(call, dict) else {}
    inputs = call.get("inputs")
    for port in ((inputs if isinstance(inputs, dict) else {}).get("port"), call.get("egress_port")):
        if type(port) is int:
            return port
    return None


def _looks(data: dict[str, Any]) -> bool:
    """Whether a call looks for something. asked.looks leaves out a tool section 7 names apart, which looks all the same."""
    return asked.looks(data) or (data.get("lane"), data.get("tool")) in asked.NAMED_APART


def _seeks(data: dict[str, Any]) -> bool:
    """Whether a call looks for a weakness (SEEKS)."""
    return asked._stands_in(data, SEEKS)


def _sought(calls: list[_Call]) -> bool:
    """Whether a call that looks for a weakness ran, however it ended. A refused one never did."""
    return any(_seeks(c.data) and c.data.get("status") != "refused" for c in calls)


def _in_part(sought: bool) -> str:
    """The word where something answered and something was left open: tested only where a call that looks for a weakness ran."""
    return "tested_in_part" if sought else "scanned_in_part"


def _word(calls: list[_Call], gaps: dict[int, list[int]]) -> str:
    """The word of one place, or of one test there, from its calls and section 7's lines on them."""
    looked = [c for c in calls if _looks(c.data)]
    done = [c for c in looked if c.done]
    if not done:
        return "not_finished" if looked or any(not c.done for c in calls) else "found_not_tested"
    if not any(asked.answered(c.data, c.body or {}) for c in done):
        return "no_answer"
    # The line of a call that tests nothing of its target says what that call left open, and nothing of the place's other calls.
    if not all(c.done and not gaps.get(c.seq) for c in calls if not asked.tests_nothing(c.data)):
        return _in_part(_sought(calls))
    return "tested" if any(_seeks(c.data) and asked.answered(c.data, c.body or {}) for c in done) else "scanned"


def _place_word(port: int | None, calls: list[_Call], gaps: dict[int, list[int]], met: bool, untried: bool) -> str:
    """The word of one place: `_word`'s, but for a port only tools that find out what is there named, which is found and not
    tested, and for one where the scope signs something no test named (`untried`). `met` says a scan or a call found it there."""
    if not calls and not met:
        return "not_tried"
    word = _word(calls, gaps)
    if port is not None and word in ("scanned", "scanned_in_part") and not any(_seeks(c.data) for c in calls):
        return "found_not_tested"
    return "tested_in_part" if untried and word == "tested" else word


def _tried(calls: list[_Call]) -> bool:
    """Whether a place's word says something of its target's tests: not where every call that stands there tests nothing of it (asked.TESTS_NOTHING)."""
    return not calls or not all(asked.tests_nothing(c.data) for c in calls)


def _folded(calls: list[_Call], words: list[str], whole: bool) -> str:
    """The word of a scope target from all its calls and its places' words. `whole` is False when an address signed there was
    not called or a line of section 7 speaks of the target itself. A call that is no test of the target (asked.TESTS_NOTHING) is not among them."""
    beside = any(asked.tests_nothing(c.data) for c in calls)
    calls = [c for c in calls if not asked.tests_nothing(c.data)]
    done = [c for c in calls if c.done]
    if not done:
        return "not_finished" if calls else "found_not_tested" if beside else "not_tried"
    if not any(asked.answered(c.data, c.body or {}) for c in done):
        return "no_answer"
    if not whole or not set(words) <= {"tested", "scanned"}:
        return _in_part(_sought(calls))
    return "tested" if "tested" in words else "scanned"


def _size(entry: str) -> int:
    """How many addresses a scope entry covers: 1 for a name or an address."""
    try:
        return ipaddress.ip_network(entry, strict=False).num_addresses
    except ValueError:
        return 1


def _rule(line: report.Line) -> str:
    """The name sarif.COVERAGE gives a section 7 line by the words it opens with; `not_tested` for one it does not name."""
    first = line.parts[0] if line.parts and isinstance(line.parts[0], str) else ""
    return next((rule for prefix, rule, _kind, _places in sarif.COVERAGE if first.startswith(prefix)), "not_tested")


def _refuse(model: report.Model, verified_scope: dict[str, Any]) -> None:
    """Refuse a model or a scope `make` cannot use, as sarif.document does, and one of a renderer that says nothing of answers."""
    if model.sanitized:
        raise CoverageError("the map is made from the full model; sanitize makes the client's version of it")
    if not isinstance(verified_scope, dict) or (verified_scope.get("authorization") or {}).get("signature_verified") is not True:
        raise CoverageError("the scope's signature was not verified")
    if verified_scope.get("engagement") != model.engagement or decision.scope_sha256(verified_scope) != model.scope_sha256:
        raise CoverageError("the scope is not the one the report model was built under")
    if model.renderer in report.NO_COUNTS:
        raise CoverageError(f"a model of {model.renderer} says nothing of checks that got no answer, so no map is made from it")


def _read(model: report.Model) -> tuple[list[_Call], list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """The calls, the graph's nodes, the findings and the ids whose verdict settles nothing today, all at the model's head."""
    seq = model.head["seq"]
    older: list[str] = []
    try:
        head, entries = records.counted(model.engagement, seq)
        vouched = records.open(model.engagement).vouched_records(seq, statuses=records.STATUSES)[1]
        bodies = {entry["seq"]: body for entry, _data, body in vouched}
        found = findings.collect_complete(model.engagement, seq, public_key=model.public_key, older=older, without=report.left_out(model.renderer))
        nodes = graph.build(model.engagement, upto=seq, lanes=())["nodes"]
    except (records.RecordError, findings.FindingError, GraphError, audit.AuditError) as exc:
        raise CoverageError(str(exc)) from exc
    if head != model.head:
        raise CoverageError(f"the audit chain changed under the map at entry {seq}")
    calls = [_Call(e["seq"], e["data"], bodies.get(e["seq"])) for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)]
    calls += [_Call(e["seq"], e["data"], None) for e in audit.no_outcome_starts(entries) if isinstance(e.get("data"), dict) and not audit.is_lookup(e)]
    return sorted(calls, key=lambda c: c.seq), nodes, found, older


def _places(calls: list[_Call], nodes: list[dict[str, Any]]) -> tuple[dict[Place, list[_Call]], dict[Place, list[dict[str, Any]]]]:
    """Each place with its calls, and with the graph's nodes that say what stands there. A call with no approved address
    joins its target's one known address when there is just one."""
    met: dict[Place, dict[str, Any]] = {(node["host"].removeprefix("host:"), node["address"], node["port"], node["protocol"]): node for node in nodes
                                        if node["kind"] == "service" and str(node["state"]).startswith("open")}
    stands: dict[Place, list[dict[str, Any]]] = {place: [node] for place, node in met.items()}
    for node in nodes:
        if node["kind"] in STANDS:
            stands.setdefault((node["host"].removeprefix("host:"), node["address"], node["port"], TCP), []).append(node)
    # A call on a binary or on a recorded cluster file names no target, so it stands at no place.
    raw = [(c, _canonical(c.data.get("target")), c.data.get("resolved_address") or c.data.get("address")) for c in calls
           if not _of_a_file(c.data)]
    known: dict[str, set[str]] = {}
    for name, address in [(name, _canonical(address)) for _c, name, address in raw if address] + [(p[0], str(p[1])) for p in stands]:
        known.setdefault(name, set()).add(address)
    held: dict[Place, list[_Call]] = {place: [] for place in stands}
    for c, name, given in raw:
        only = next(iter(known[name])) if len(known.get(name, ())) == 1 else None
        held.setdefault((name, _canonical(given) if given else only, _port(c.body), TCP), []).append(c)
    return held, stands


def _signed_places(sc: dict[str, Any], held: dict[Place, list[_Call]]) -> dict[Place, list[Label]]:
    """What the scope signs at a port and no test named, by place; `held` gains a place for each signed port nothing stood at."""
    untried: dict[Place, list[Label]] = {}
    for listed, field, words, kind in SIGNED:
        for entry in sc.get(listed) or []:
            name, port = _canonical(entry["target"]), entry["port"]
            there = [place for place in held if place[0] == name and place[2:] == (port, TCP)]
            if not there:
                known = {place[1] for place in held if place[0] == name and place[1] is not None}
                there = [(name, next(iter(known)) if len(known) == 1 else None, port, TCP)]
                held[there[0]] = []
            if not any(_seeks(c.data) and ((c.body or {}).get("call") or {}).get(field) == entry["id"] for place in there for c in held[place]):
                for place in there:
                    untried.setdefault(place, []).append((words, report._v(entry["id"], kind)))
    return untried


def _tests(calls: list[_Call], gaps: dict[int, list[int]], labels: _Labels) -> tuple[Test, ...]:
    """One row for each lane, tool and profile among a place's calls, in the order they first ran."""
    rows: dict[tuple[str, ...], list[_Call]] = {}
    for c in calls:
        rows.setdefault(tuple(str(c.data.get(key)) for key in ("lane", "tool", "profile")), []).append(c)
    def count(group: list[_Call]) -> int | None:
        pairs = [pair for c in group if c.done and (pair := asked.held(c.body or {})[1]) is not None]
        return sum(pair["asked"] for pair in pairs) if pairs else None

    # report._where writes "target ", the target, ", lane ", then the lane, tool and profile, each of the kind its catalog row gives.
    return tuple(Test(labels.add(*report._where(group[0].data)[3:]), _word(group, gaps), tuple(c.seq for c in group),
                      tuple(sorted({n for c in group for n in gaps.get(c.seq, ())})), count(group)) for group in rows.values())


def _marks(model: report.Model, found: list[dict[str, Any]], older: list[str], at: dict[int, Place]) -> dict[Place | None, list[int]]:
    """How many verified findings, findings called fixed and not shown fixed, and candidates each place holds, counted as
    the report's sections 4 and 6 count them. A finding stands where the first call that saw it does. One of a recorded cluster file stands at no
    place, as its call does, so it counts under None, in the engagement's own numbers alone; the map holds the line that says the file was read."""
    verified = set(sarif.listed(model))
    out: dict[Place | None, list[int]] = {}
    for f in found:
        kind = (0 if f["id"] in verified else 1 if f["status"] == "fixed" and f["id"] in older else
                2 if f["status"] == "candidate" and not report._unconfirmed_probe(f) else None)
        if kind is None:
            continue
        if f.get("lane") == profile.CLUSTER_LANE:
            out.setdefault(None, [0, 0, 0])[kind] += 1
            continue
        seqs = sorted(s["chain_seq"] for s in f["sources"] if s.get("chain_seq") in at)
        if not seqs:
            raise CoverageError(f"finding {f['id']} names no call at audit chain entry {model.head['seq']}")
        out.setdefault(at[seqs[0]], [0, 0, 0])[kind] += 1
    return out


def _of_a_file(data: dict[str, Any]) -> bool:
    """Whether a call read a file, a binary or a recorded cluster file, and so has no target and stands at no place."""
    return isinstance(data.get("artifact"), str) or data.get("target") is None and data.get("lane") == profile.CLUSTER_LANE


def make(model: report.Model, verified_scope: dict[str, Any]) -> Map:
    """The full map of `model`, the report model built under `verified_scope`, at the model's head."""
    _refuse(model, verified_scope)
    calls, nodes, found, older = _read(model)
    labels, ids = _Labels(), report.claim_ids(model)
    # A call on a file stands at no place (_places), so a line that cites no other call goes to `elsewhere`.
    seqs = {c.seq for c in calls if not _of_a_file(c.data)}
    gaps: list[tuple[str, int]] = []
    of_call: dict[int, list[int]] = {}
    of_target: dict[str, list[int]] = {}
    elsewhere: list[int] = []
    entries = [e for e in verified_scope.get("targets") or [] if isinstance(e, str)]
    (seven,) = [s for s in model.sections if s.number == 7]
    for line in seven.lines:
        if line.style != "fact" or line.claim is None or line.sanitized_only:
            continue
        n, rule = len(gaps), _rule(line)
        gaps.append((ids[line.claim], labels.add(*line.parts)))
        cited = [seq for seq, _hash in line.claim.entries if seq in seqs]
        value = next((p for p in line.parts if isinstance(p, report.Value)), None)
        first = value.text if value is not None else ""
        planned = [e for e in dict.fromkeys(entries) if e == first or report._covers(e, first)] if rule == PLANNERS else []
        if value is not None and value.kind == report.ARTIFACT_KIND:
            # A line that opens on a binary is of no target and no place.
            elsewhere.append(n)
        elif rule in OF_A_TARGET or planned:
            for entry in planned or [first]:
                of_target.setdefault(entry, []).append(n)
        elif rule in OF_NO_CALL or not cited:
            elsewhere.append(n)
        else:
            for seq in cited:
                of_call.setdefault(seq, []).append(n)
    held, stands = _places(calls, nodes)
    marks = _marks(model, found, older, {c.seq: place for place, there in held.items() for c in there})
    untried = _signed_places(verified_scope, held)

    def boxed(place: Place) -> Box:
        name, address, port, protocol = place
        service = next((node.get("service") for node in stands.get(place, []) if node["kind"] == "service"), None)
        kinds = dict.fromkeys(STANDS[node["kind"]] + (f" ({node['scheme']})" if node["kind"] == "web_app" else "")
                              for node in stands.get(place, []) if node["kind"] in STANDS)
        there, left = held[place], untried.get(place, [])
        return Box(labels.add(report._v(name, "host")), None if address is None else labels.add(report._v(address, "address")), port, protocol, tuple(kinds),
                   labels.add(report._v(service, "text")) if service else None, _place_word(port, there, of_call, place in stands, bool(left)),
                   _tests(there, of_call, labels), *marks.get(place, [0, 0, 0]), untried=tuple(labels.add(*parts) for parts in left),
                   sought=_sought(there))

    boxes = {place: boxed(place) for place in sorted(held, key=lambda p: (p[0], p[1] or "", p[2] or 0, p[3]))}
    owner = {place: min((e for e in entries if report._covers(e, place[0])), key=_size, default=None) for place in boxes}
    targets = []
    for entry in dict.fromkeys(entries):
        mine = [place for place in boxes if report._covers(entry, place[0])]
        called = report.address_counts(verified_scope, entry, [report.called_at(c.data) for p in mine for c in held[p]])
        whole = called is None or called[0] >= called[1]
        targets.append(Target(labels.add(report._v(entry, "host")), _folded([c for p in mine for c in held[p]], [boxes[p].word for p in mine if _tried(held[p])],
                                                                                         whole and entry not in of_target),
                              called, tuple(of_target.get(entry, ())),
                              tuple(boxes[place] for place in mine if owner[place] == entry)))
    apart = [place for place in boxes if owner[place] is None]
    if apart:
        targets.append(Target(None, _folded([c for p in apart for c in held[p]], [boxes[p].word for p in apart if _tried(held[p])], True), None, (),
                              tuple(boxes[place] for place in apart)))
    excluded = tuple(labels.add(report._v(e, "host")) for e in verified_scope.get("excluded") or [] if isinstance(e, str))
    totals = [sum(three[kind] for three in marks.values()) for kind in range(3)]
    # The calls that stand at a place, as the page counts them: a call on a binary stands at none.
    return Map(model.engagement, dict(model.head), model.head_time, model.scope_sha256, model.renderer, "full", sum(len(there) for there in held.values()),
               tuple(labels.held), tuple(targets), tuple(gaps), tuple(elsewhere), excluded, (totals[0], totals[1], totals[2]))


def _joined(made: Map, t: Target, boxes: list[Box]) -> Box:
    """Boxes of one name as one, with no word of an address, a port, what stands there, what a test asked or a finding."""
    rows: dict[str | None, list[Test]] = {}
    for test in (test for b in boxes for test in b.tests):
        rows.setdefault(_said(made, test.label), []).append(test)

    def one(words: set[str], sought: bool) -> str:
        if len(words) == 1 or not words & ANSWERED:
            return next(word for word in WORDS if word in words)
        return _in_part(sought)

    # The calls of one row are of one tool, so its words alone say whether it looks for a weakness.
    tests = tuple(Test(group[0].label, one(said := {test.word for test in group}, bool(said & {"tested", "tested_in_part"})),
                       tuple(sorted(seq for test in group for seq in test.entries)),
                       tuple(sorted({n for test in group for n in test.gaps})), None) for group in rows.values())
    word = t.word if t.name is not None else one({b.word for b in boxes}, any(b.sought for b in boxes))
    return Box(boxes[0].name, None, None, TCP, (), None, word, tests, 0, 0, 0, joined=True)


def _kept_back(made: Map) -> Map:
    """`made` without what the client's report keeps back: one box for each scope target, and for each name the scope does not
    hold, and no label of a value that is left out."""
    targets = []
    for t in made.targets:
        named: dict[str | None, list[Box]] = {}
        for b in t.boxes:
            named.setdefault(None if t.name is not None else _said(made, b.name), []).append(b)
        targets.append(dataclasses.replace(t, called=None, boxes=tuple(_joined(made, t, boxes) for boxes in named.values())))
    shown = {t.name for t in targets} | {label for _claim, label in made.gaps} | set(made.excluded)
    shown |= {n for t in targets for b in t.boxes for n in (*([b.name] if t.name is None else []), *(test.label for test in b.tests))}
    return dataclasses.replace(made, targets=tuple(targets), labels=tuple(parts if n in shown else () for n, parts in enumerate(made.labels)))


def sanitize(made: Map, model: report.Model) -> Map:
    """The client's version of `made`, the full map of `model`: what the client's report keeps back is left out (`_kept_back`),
    and every value left is as `report.sanitize` prints it."""
    if made.tier != "full" or made.head != model.head or made.engagement != model.engagement:
        raise CoverageError("the client's version is made from the full map and the model it was made from")
    made = _kept_back(made)
    # A gap whose line the client's report words in its own way, right after the full tier's, is said in those words.
    (seven,) = [s.lines for s in model.sections if s.number == 7]
    facts = [n for n, line in enumerate(seven) if line.style == "fact" and line.claim is not None and not line.sanitized_only]
    said = {label: seven[at + 1].parts for (_claim, label), at in zip(made.gaps, facts, strict=True) if seven[at].full_only}
    lines = tuple(report.Line("text", said.get(n, parts), None, n in made.excluded) for n, parts in enumerate(made.labels))
    joined = dataclasses.replace(model, sections=(*model.sections, report.Section(0, "Coverage map", lines)))
    clean = report.sanitize(joined, model.engagement).sections[-1].lines
    return dataclasses.replace(made, tier="sanitized", labels=tuple(line.parts for line in clean))


# --- the ledger ------------------------------------------------------------------------


def _said(made: Map, label: int | None) -> str | None:
    """A label as plain text, each control character shown as a visible escape."""
    if label is None:
        return None
    return "".join(p if isinstance(p, str) else output.terminal(p.text) or output.EMPTY for p in made.labels[label])


def _box_doc(made: Map, b: Box, t: Target) -> dict[str, Any]:
    if b.joined:
        return {"name": _name(made, b, t), "word": b.word,
                "tests": [{"test": _said(made, one.label), "word": one.word, "calls": len(one.entries), "entries": list(one.entries), "gaps": list(one.gaps)}
                          for one in b.tests]}
    return {"name": _said(made, b.name), "address": _said(made, b.address), "port": b.port, "protocol": b.protocol, "stands": list(b.stands), "service": _said(made, b.service),
            "word": b.word, "findings": {"verified": b.verified, "not_shown_fixed": b.not_shown_fixed, "candidates": b.candidates},
            "signed_not_tested": [_said(made, n) for n in b.untried],
            "tests": [{"test": _said(made, one.label), "word": one.word, "calls": len(one.entries), "entries": list(one.entries), "gaps": list(one.gaps),
                       "asked": one.asked} for one in b.tests]}


def _name(made: Map, b: Box, t: Target) -> str | None:
    """The name a box stands under: its target's own for a target's places as one."""
    return _said(made, t.name if b.joined and t.name is not None else b.name)


def document(made: Map) -> dict[str, Any]:
    """The map as plain data, of the schema SCHEMA. A gap is named by its place in `gaps`."""
    names = [name for n in made.excluded if (name := _said(made, n))]
    return {
        "schema": SCHEMA, "engagement": made.engagement, "head": made.head, "head_time": made.head_time, "scope_sha256": made.scope_sha256,
        "renderer": made.renderer, "tier": made.tier, "calls": made.calls,
        "words": {word: meaning for word, (_shown, meaning) in WORDS.items()},
        "targets": [{"name": _said(made, t.name), "in_scope": t.name is not None, "word": t.word,
                     "addresses": None if t.called is None else {"called": t.called[0], "of": t.called[1]},
                     "gaps": list(t.gaps), "places": [_box_doc(made, b, t) for b in t.boxes]} for t in made.targets],
        "findings": dict(zip(("verified", "not_shown_fixed", "candidates"), made.findings, strict=True)),
        "gaps": [{"claim": claim, "says": _said(made, label)} for claim, label in made.gaps],
        "elsewhere": list(made.elsewhere),
        "out_of_scope": {"count": len(made.excluded), "names": names},
        "not_proved": NOT_PROVED,
    }


def ledger(made: Map) -> bytes:
    """`document` as JSON, the same bytes for the same map."""
    return (json.dumps(document(made), indent=2, ensure_ascii=True) + "\n").encode()


def counted(made: Map) -> str:
    """The map in one line: how many scope targets, and how many of each word."""
    words = [t.word for t in made.targets if t.name is not None]
    each = ", ".join(f"{words.count(word)} {shown}" for word, (shown, _meaning) in WORDS.items() if word in words)
    return f"{len(words)} {'target' if len(words) == 1 else 'targets'}: {each or 'none'}"


# --- the page --------------------------------------------------------------------------

# The color of each word's mark, on a white page. Each has a shape and its word beside it, so no color says anything alone.
COLORS = {"tested": "#0aac23", "scanned": "#2a78d6", "tested_in_part": "#fbb315", "scanned_in_part": "#2a78d6", "no_answer": "#f18a59", "not_finished": "#f18a59",
          "found_not_tested": "#767676", "not_tried": "#767676"}
FINDING_COLOR = "#dc3c3d"
COLUMNS, WIDE, HIGH, GAP, HEAD = 4, 262, 96, 12, 44
STYLE = ("body{font:15px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;color:#0b0b0b;background:#fff;margin:24px auto;max-width:1110px;padding:0 16px}"
         "h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px}p{max-width:75ch}svg{width:100%;height:auto;display:block}"
         "svg text{font:13px system-ui,-apple-system,'Segoe UI',sans-serif;fill:#0b0b0b}svg .name{font-weight:600;font-size:15px}svg .small{fill:#52514e;font-size:12px}"
         "table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:6px 10px 6px 0;border-bottom:1px solid #e7e7e7;"
         "overflow-wrap:anywhere}dt{font-weight:600}dd{margin:0 0 6px}.key svg{display:inline-block;width:14px;height:14px;vertical-align:-2px;margin-right:6px}"
         "@media print{body{margin:0}}")


def _mark(word: str, x: int, y: int) -> str:
    """The shape of a word, 12 units wide with its middle at x, y: full circle, circle with a dot, half full circle,
    dashed circle with a dot, empty circle, cross, dashed square, line."""
    color = COLORS[word]
    ring = f'<circle cx="{x}" cy="{y}" r="5" fill="none" stroke="{color}" stroke-width="2"/>'
    return {
        "tested": f'<circle cx="{x}" cy="{y}" r="6" fill="{color}"/>',
        "scanned": f'{ring}<circle cx="{x}" cy="{y}" r="2" fill="{color}"/>',
        "tested_in_part": f'{ring}<path d="M{x} {y - 5}a5 5 0 0 0 0 10z" fill="{color}"/>',
        "scanned_in_part": f'<circle cx="{x}" cy="{y}" r="5" fill="none" stroke="{color}" stroke-width="2" stroke-dasharray="3 2"/>'
                           f'<circle cx="{x}" cy="{y}" r="2" fill="{color}"/>',
        "no_answer": ring,
        "not_finished": f'<path d="M{x - 5} {y - 5}l10 10m0 -10l-10 10" stroke="{color}" stroke-width="2.5" fill="none"/>',
        "found_not_tested": f'<rect x="{x - 5}" y="{y - 5}" width="10" height="10" fill="none" stroke="{color}" stroke-width="2" stroke-dasharray="3 2"/>',
        "not_tried": f'<path d="M{x - 6} {y}h12" stroke="{color}" stroke-width="2.5" fill="none"/>',
    }[word]


def _cut(text: str, most: int) -> str:
    """Text for the picture, cut to `most` characters; the table under it holds it whole."""
    return text if len(text) <= most else text[: most - 3] + "..."


def _where(b: Box) -> str:
    """A place in words: its port, the address itself, or, in the client's version, all of a target's places."""
    if b.joined:
        return "all its places"
    return "the address itself" if b.port is None else f"port {b.port}" + ("" if b.protocol == TCP else f"/{b.protocol}")


def _met(made: Map, b: Box) -> str:
    """What stands at a place: its service's name as the scan gave it, the graph's kinds, and what the scope signs there that no
    test named."""
    return ", ".join([*([f"service {_said(made, b.service)}"] if b.service is not None else []), *b.stands,
                      *(f"{_said(made, n)}: signed, and no test named it" for n in b.untried)])


def _spot(made: Map, b: Box, t: Target) -> str:
    """Where a box stands, in one line."""
    if b.joined:
        return f"{_name(made, b, t)}, {_where(b)}"
    return f"{_said(made, b.name)}, {_said(made, b.address) or 'address not on record'}, {_where(b)}"


def _findings_said(three: tuple[int, int, int]) -> str:
    counts = zip(three, ("verified", "not shown fixed", "not confirmed"), strict=True)
    said = [f"{n} {word}" for n, word in counts if n]
    return "findings: " + ", ".join(said) if said else ""


def _marks_of(b: Box) -> str:
    return _findings_said((b.verified, b.not_shown_fixed, b.candidates))


def _drawn(made: Map, b: Box, x: int, y: int, t: Target) -> str:
    """One place on the picture: where it is, what stands there, its word and its findings. It also says its name when the band
    is for the names the scope does not hold."""
    h, shown = output.html, WORDS[b.word][0]
    dash = ' stroke-dasharray="5 4"' if b.word in ("found_not_tested", "not_tried") else ""
    # Each tool by its catalog name, so a box says what ran and a port scan alone never passes for more.
    tools = dict.fromkeys(output.terminal(p.text) for test in b.tests for p in made.labels[test.label][2:3] if isinstance(p, report.Value))
    ran = _cut(f"{shown}: {', '.join(tools)}" if tools else shown, 34)
    marks = _marks_of(b)
    at = ", ".join([*([str(_said(made, b.name))] if t.name is None else []), *([] if b.joined else [_said(made, b.address) or "address not on record"]),
                    *([_met(made, b)] if _met(made, b) else [])])
    full = f"{_spot(made, b, t)}: {shown}" + (f"; {marks}" if marks else "")
    lines = [f'<g><title>{h(full)}</title><rect x="{x}" y="{y}" width="{WIDE}" height="{HIGH}" rx="4" fill="#fff" stroke="#c2c2c2"{dash}/>',
             f'<rect x="{x}" y="{y}" width="5" height="{HIGH}" fill="{COLORS[b.word]}"/>',
             f'<text x="{x + 16}" y="{y + 22}" class="name">{h(_where(b))}</text>',
             f'<text x="{x + 16}" y="{y + 39}" class="small">{h(_cut(at, 40))}</text>',
             _mark(b.word, x + 22, y + 58), f'<text x="{x + 36}" y="{y + 63}">{h(ran)}</text>']
    if marks:
        lines.append(f'<circle cx="{x + 22}" cy="{y + 80}" r="4" fill="{FINDING_COLOR if b.verified else "#767676"}"/>'
                     f'<text x="{x + 36}" y="{y + 84}" class="small">{h(marks)}</text>')
    return "".join(lines) + "</g>"


def _title(made: Map, t: Target) -> str:
    return _said(made, t.name) or "Names the scope does not hold"


def _range_said(t: Target) -> str:
    return f", calls named {t.called[0]} of {t.called[1]} addresses" if t.called else ""


def _picture(made: Map) -> str:
    """The inline picture: a band for each scope target, its places in rows of COLUMNS in a fixed order, so the same map gives
    the same bytes."""
    h, y, out = output.html, 0, []
    for t in made.targets:
        out.append(f'{_mark(t.word, 8, y + 20)}<text x="24" y="{y + 25}" class="name">{h(_cut(_title(made, t), 60))}: {h(WORDS[t.word][0])}{h(_range_said(t))}</text>')
        for n, b in enumerate(t.boxes):
            out.append(_drawn(made, b, 1 + (n % COLUMNS) * (WIDE + GAP), y + HEAD + (n // COLUMNS) * (HIGH + GAP), t))
        y += HEAD + -(-len(t.boxes) // COLUMNS) * (HIGH + GAP) + GAP
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {COLUMNS * (WIDE + GAP)} {max(y, 1)}" role="img" '
            f'aria-label="Coverage map; the table below holds the same rows">{"".join(out)}</svg>')


def _table(head: Iterable[str], rows: Iterable[Iterable[str]]) -> str:
    """A table of cells already made of escaped text."""
    return ("<table><tr>" + "".join(f"<th>{cell}</th>" for cell in head) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows) + "</table>")


def _rows(made: Map) -> Iterable[list[str]]:
    """The table's rows: one for each test at each place, and one for a place or a target with none."""
    h = output.html

    def named(gaps: tuple[int, ...]) -> str:
        return ", ".join(h(made.gaps[n][0]) for n in gaps)

    for t in made.targets:
        name = h(_title(made, t)) + h(_range_said(t))
        if not t.boxes or t.gaps:
            yield [name, "", "", h(WORDS[t.word][0]), "", named(t.gaps)]
        for b in t.boxes:
            place = h(_spot(made, b, t)) + (f"<br>{h(_met(made, b))}" if _met(made, b) else "")
            marks = f"<br>{h(_marks_of(b))}" if _marks_of(b) else ""
            for n, test in enumerate(b.tests):
                entries = ", ".join(str(seq) for seq in test.entries)
                yield [name, place + (marks if n == 0 else ""), h(_said(made, test.label)) + (f", {test.asked} asked" if test.asked is not None else ""),
                       h(WORDS[test.word][0]), h(entries), named(test.gaps)]
            if not b.tests:
                yield [name, place + marks, "no test", h(WORDS[b.word][0]), "", ""]


def page(made: Map) -> bytes:
    """The map as one HTML file: no script, no link and nothing from outside. Every value a target, a record or the scope
    could have written goes through output.html."""
    h = output.html
    key = "".join(f'<dt><svg viewBox="0 0 14 14">{_mark(word, 7, 7)}</svg>{h(shown)}</dt><dd>{h(meaning)}</dd>' for word, (shown, meaning) in WORDS.items())
    names = [name for n in made.excluded if (name := _said(made, n))]
    out_of_scope = f"The scope excludes {len(made.excluded)} {'entry' if len(made.excluded) == 1 else 'entries'}" + (f": {', '.join(names)}" if names else "") + "."
    design, sha = report.by_design(made.renderer)
    body = [
        f"<h1>Coverage map, engagement {h(made.engagement)}</h1>",
        f"<p>{h(counted(made))}. {made.calls} calls, each at one place. Pinned at audit chain entry {h(made.head['seq'])} of {h(made.head_time)}, "
        f"{h(made.tier)} tier, read with {h(made.renderer)}. {h(_findings_said(made.findings).capitalize() or 'No finding')}.</p>",
        *([f"<p>{h(KEPT_BACK)}</p>"] if made.tier == "sanitized" else []),
        _picture(made),
        f'<h2>The words</h2><dl class="key">{key}</dl><p>{h(NOT_PROVED)}</p><p>{h(out_of_scope)}</p>',
        "<h2>Every place and every test</h2>",
        "<p>An entry is a call's number in the audit chain. A claim is the line's id in the report rendered at the same entry.</p>",
        _table(("Scope target", "Place", "Test", "Word", "Entries", "Section 7 claims"), _rows(made)),
        "<h2>What was left open, in the report's words</h2>",
        _table(("Claim", "Section 7 says"), ([h(claim), h(_said(made, label))] for claim, label in made.gaps)) if made.gaps else "<p>Section 7 names no gap.</p>",
        f"<p>{h(TESTERS_OWN)}</p>",
        "<h2>Not tested by design</h2>",
        _table(("Area", "Why"), ([h(area), h(reason)] for area, reason in design)),
        f"<p>From Knight's fixed table with SHA-256 {h(sha)}. Scope SHA-256 {h(made.scope_sha256)}. Chain entry hash {h(made.head['hash'])}.</p>",
    ]
    return ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>Coverage map, {h(made.engagement)}</title>'
            f"<style>{STYLE}</style></head><body>\n" + "\n".join(body) + "\n</body></html>\n").encode()
