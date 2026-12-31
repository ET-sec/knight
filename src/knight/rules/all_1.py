"""Rule set all-1: one set for the whole engagement, so nobody picks a set by hand for each kind of target.

It plans every job the older sets plan, each from the older set's own code, called here and kept whole: web-1's scans and
crawl, web-2's two-account reads, web-3's step skips, the fingerprint probe, mcp-1's inspect, ai-1's garak calls and ai-2's
steering rule. What the signed scope lists decides which of them has work. To them it adds the tools no older set names,
one row each in ROWS:

- nuclei's detect set on each web port nmap named, beside the crawl and the fingerprint probe;
- ZAP's baseline on each origin a finished crawl gave pages for, and the static API map when that crawl listed a script of
  the origin's own, since the mapper reads the crawl's script list and the run loop refuses a map whose list is empty;
- the four mcp-fuzz checks that need no token on each listed tool server a finished mcp-scan inspected. The audience check
  spends a token the operator adds for each call, so no row names it.

Two modules hold the rest. rules/ports.py plans the sweep of every TCP port and nmap's scripts that only look. rules/listed.py
plans the attacks that wait for a signature, ZAP's active and API scans, and at a staging target smugglex, the cache scanner
and the parameter finder; it reads the scope's staging marks and API definitions, which _rank hands it. The same lists let
the set leave out a job of a kind of work the client's letter does not list, since one job the gate refuses stops the whole plan.

The attacks of rules/listed.py rank after every quicker job, since outside the practice lab the first of them uses knight-net up and
what stands behind it on that network waits for the next run. The slow jobs come last (SLOW): the look scripts and the sweep of every port wait until no quicker job of the same target that
starts by itself is left, and then rank after every other job of the plan, the sweeps last of all. A loop takes a plan's jobs from
the top until its signed budget is full, so an hour's sweep of one target would otherwise stand in front of every crawl of the
next. A note names each target whose slow job waits. A job that waits for a signature holds nothing back, nor does a job of another
target, nor one a call tried and did not finish, whether the target broke it, Knight stopped it at its time limit or the run loop
refused it: a target that answers slowly cannot keep its own high ports from being swept. That list (graph.unfinished) only lets
slow jobs go. It caps no job and drops none.

A new profile is one row, and a cost for each of its modes in config/knight.toml. A row says after what it comes, the inputs
its call fixes and how many of its jobs go in one plan. Every row is planned the same way: once for each port that has what
the row comes after, not again once a call of the same profile finished there, whoever ran it and with whatever budget, nor
once it failed FAILURE_CAP times for a cause the target produced (caps.COUNTED), which a note says. No row here is of class
exploit or capture. The attacks the older rules propose stay proposals: the gate decides for each whether it needs a
signature, as it did when the older sets planned it.

What a target writes picks no job of ROWS: a row reads a port, a scheme, that a crawl gave pages and whether one script path is of
the origin's own, and no text of a page reaches a job, its key or a note. A page can add no job beside the API map of its
own origin. The name nmap gave a service picks among nmap's nine look sets, and nothing else (rules/ports.py).

The scope may list a tool server or an AI endpoint over http or https, and every tool that asks one takes the scheme from the
scope, so all-1 plans for both; the older reader in rules/agents.py is frozen and passes an https tool server over, and any AI
endpoint that names a scheme, so it is handed a spelling it takes (_servers). A web-3 plan notes each target with no signed-in map; all-1 asks web-3 only about a target that has one, since a
loop counts every note as a gap. Pure: no clock, no files, no network.
"""

from __future__ import annotations

import re
from typing import Any, NamedTuple

from knight import naming
from knight.rules import agents, ai_1, caps, listed, mcp_1, ports, steer, web_1, web_2, web_3
from knight.rules.common import JobRule, Score

FAILURE_CAP = agents.FAILURE_CAP

# What a row comes after: a TCP port nmap found HTTP or HTTPS on, an origin a crawl gave pages for, one whose crawl listed
# a script of its own, or a listed tool server mcp-scan inspected.
WEB_PORT, CRAWLED, SCRIPTED, INSPECTED = "web_port", "crawled", "scripted", "inspected"


class Row(NamedTuple):
    """One profile the set plans: its rule's name, what it comes after, the call's lane, tool and catalog profile, the
    inputs its call fixes beside the port (and beside the scheme, where `mode` is None), the mode the profile runs, or None
    when the origin's scheme is the mode, the most of its jobs one plan holds for a target, and the reason a plan prints."""

    rule: str
    after: str
    lane: str
    tool: str
    profile: str
    inputs: tuple[tuple[str, str | int], ...]
    mode: str | None
    most: int
    why: str


def _fuzz(check: str) -> Row:
    """The row of one mcp-fuzz check, whose profile, mode and `run` input share its name."""
    return Row(f"mcp.fuzz-{check}", INSPECTED, "mcp", "mcp-fuzz", check, (("run", check),), check, agents.MAX_MCP_JOBS,
               f"mcp-scan has inspected the listed tool server and no {check} check of it has finished")


ROWS = (
    Row("infra.nuclei-detect", WEB_PORT, "infra", "nuclei", "detect", (), None, web_1.MAX_CRAWLS, "nmap found a web port and no nuclei detect run on it has finished"),
    Row("web.zap-baseline", CRAWLED, "web", "zap", "baseline", (("threshold", "DEFAULT"),), None, web_1.MAX_CRAWLS, "a crawl of the origin has finished and no ZAP baseline of it has"),
    Row("web.api-map-static", SCRIPTED, "web", "api-map", "static", (), None, web_1.MAX_CRAWLS, "a crawl of the origin listed its scripts and no static API map of it has finished"),
    _fuzz("definitions"),
    _fuzz("protocol"),
    _fuzz("origin"),
    _fuzz("authorization"),
)
ROW_TOOLS = frozenset((r.lane, r.tool) for r in ROWS) | frozenset(("web", a.tool) for a in listed.ATTACKS)
PORT_TOOLS = frozenset({("scout", "naabu"), ("scout", "nmap"), ("scout", "nmap-scripts")})
SWEEP_RULES = frozenset({"scout.first-look", "scout.wider-ports"})
# The slow rules in the order their jobs rank, after every other job, and what a plan says of one that waits.
SLOW = {ports.LOOK_RULE: "nmap's look scripts wait", ports.EVERY_RULE: "the sweep of every port waits"}
# The node that holds the jobs a call tried and never finished (plan.UNFINISHED).
UNFINISHED = "unfinished"
# What whoever signs an attack on a target outside the practice lab has to know of the network it runs on (run.SPENT_OFF_LAB).
SPENT = ("outside the practice lab each attack uses knight-net up, and the next call there stops the run: "
         "sign one, run it, make knight-net new, then sign the next")
# At most this many jobs of ports.py, of the attacks or of the API scans for one target in one plan. A question is asked again until
# someone signs it, so the number leaves room for every question of several origins: none may wait behind one nobody signs.
MAX_ASKED = 256

# A script path the run loop hands the static API mapper (run.API_MAP_SCRIPT) and the longest one (parse.MAX_FIELD).
_CHARS = r"(?:[A-Za-z0-9._~!$&'()*+;=:@-]|%[0-9A-Fa-f]{2})"
SCRIPT_PATH = re.compile(rf"/(?!/)(?:{_CHARS}*/)*{_CHARS}+(?:\?(?:{_CHARS}|[/?])*)?")
SCRIPT_MAX = 256


def _own_script(page: Any, source: Any) -> bool:
    """Whether a page's script source is a path of the page's own origin the run loop would hand the mapper.

    The run loop resolves the source as a browser does (run._api_map_script). A rule may import no URL reader, so this
    resolves the plain forms alone, a path of the origin or a name beside the page, and counts no other: it may miss a script
    and never counts one the run loop drops."""
    if not isinstance(page, str) or not isinstance(source, str) or not page.startswith("/"):
        return False
    name, _, query = source.partition("?")
    if ":" in name:
        return False  # it may name a scheme, and so another place
    folder = page.partition("?")[0].partition("#")[0].rpartition("/")[0]
    parts: list[str] = []
    for part in (name if name.startswith("/") else f"{folder}/{name}").split("/")[1:]:
        if part == "..":
            parts = parts[:-1]
        elif part != ".":
            parts.append(part)
    path = "/" + "/".join(parts) + (f"?{query}" if query else "")
    # A browser reads a last part such as ;x as no name at all, and strips a lone ; away, so what stands before it has to be a name.
    return name.rpartition("/")[2].partition(";")[0] not in ("", ".", "..") and len(path) <= SCRIPT_MAX and SCRIPT_PATH.fullmatch(path) is not None


def _servers(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The nodes with the scope's lists as the frozen reader (agents.listed) takes them: each https entry of mcp_servers spelt http,
    and each ai_endpoints entry without the scheme it names, a key that reader does not know and passes the whole entry over for.
    No job names the scheme: the harness reads it from the signed scope's own entry. An entry that names any other scheme is left
    as it is, for the reader to pass over with its note."""
    def server(entry: Any) -> Any:
        return {**entry, "scheme": agents.MCP_SCHEME} if isinstance(entry, dict) and entry.get("scheme") == "https" else entry

    def endpoint(entry: Any) -> Any:
        named = isinstance(entry, dict) and isinstance(entry.get("scheme"), str) and entry["scheme"] in naming.SCHEMES
        return {k: v for k, v in entry.items() if k != "scheme"} if named else entry

    def lists(n: Any) -> Any:
        if not isinstance(n, dict) or n.get("kind") != agents.SCOPE_LISTS:
            return n
        spelt = (("mcp_servers", server), ("ai_endpoints", endpoint))
        return {**n, **{field: [say(e) for e in n[field]] for field, say in spelt if isinstance(n.get(field), list)}}

    return [lists(n) for n in nodes]


Place = tuple[str | None, int]


def _places(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]]) -> tuple[dict[str, set[Place]], list[dict[str, str]]]:
    """Where each kind of row has work on the target, as (scheme, port) pairs, the scheme None for a tool server, and a note
    for each origin crawled at two addresses whose crawls did not all list a script: the run loop reads the scripts of the
    newest address alone and the graph says no address is the newest, so a map planned there could be refused every time."""
    host = f"host:{target}"
    ports = {(scheme, n["port"]) for n in nodes if isinstance(n, dict) and n.get("kind") == "service" and n.get("host") == host and n.get("protocol") == "tcp"
             and n.get("state") == "open" and agents._port(n.get("port")) is not None and (scheme := web_1._http_scheme(n)) is not None}
    apps = {n["id"]: (n["scheme"], n["port"]) for n in nodes if isinstance(n, dict) and n.get("kind") == "web_app" and n.get("host") == host
            and n.get("scheme") in naming.SCHEMES and agents._port(n.get("port")) is not None}
    scripted = {n["web_app"] for n in nodes if isinstance(n, dict) and n.get("kind") == "page" and n.get("web_app") in apps and isinstance(n.get("scripts"), list)
                and any(_own_script(n.get("path"), s) for s in n["scripts"])}
    some, short = {apps[a] for a in scripted}, {where for a, where in apps.items() if a not in scripted}
    notes = [{"entry": target, "why": f"the crawls of {scheme} port {port} listed no script at one of its addresses, so no rule plans its static API map; crawl it again to plan one"}
             for scheme, port in sorted(some & short)]
    entries, _ = agents.listed(nodes, "mcp_servers", target)
    seen = {agents._port(inputs.get("port")) for inputs in agents._done(done, agents.INSPECT_LANE, agents.INSPECT_TOOL, target)}
    return {WEB_PORT: ports, CRAWLED: set(apps.values()), SCRIPTED: some - short, INSPECTED: {(None, e["port"]) for e in entries if e["port"] in seen}}, notes


def _place(row: Row, inputs: dict[str, Any]) -> Place | None:
    """Where a call of the row's profile with these inputs ran."""
    if row.mode is None:
        return naming.origin(inputs)
    port = agents._port(inputs.get("port"))
    return None if port is None else (None, port)


def cap_key(job: dict[str, Any]) -> tuple[Any, ...]:
    """Which failed jobs count together: for a tool of ROWS or of listed.py its catalog profile and origin too, so one check of a
    tool server that keeps failing stops no other check of it, and the definition and methods of an API scan; for a sweep its
    width, its slice and whether it left ports out, for the look scripts their set and for a service scan its ports; for every other job agents.cap_key."""
    where = (job.get("lane"), job.get("tool"))
    inputs = job.get("inputs") if isinstance(job.get("inputs"), dict) else {}
    if where in PORT_TOOLS:
        return (*agents.cap_key(job), job.get("profile"), *(v if isinstance(v := inputs.get(k), str) else None for k in ("port_profile", "script_set", "slice")),
                bool(inputs.get("exclude_ports")), tuple(p) if isinstance(p := inputs.get("ports"), list) and where[1] == "nmap" else None)
    if where not in ROW_TOOLS:
        return agents.cap_key(job)
    if job.get("lane") == "web":
        inputs = {**listed.DEFAULTS, **inputs}
    return (*agents.cap_key({**job, "inputs": inputs}), job.get("profile"), naming.origin(inputs), *(v if isinstance(v := inputs.get(k), str) else None for k in ("definition", "methods", "policy")))


def _ports_at_cap(job: dict[str, Any], n: int, causes: list[str], cap: int) -> str:
    """The note for a job of ports.py at its cap; the causes are caps.COUNTED words, and the mode is Knight's own."""
    return f"{job['lane']}/{job['tool']} {job['mode']} failed {n} times ({', '.join(causes)}), at the cap of {cap} this rule set sets, so no rule plans it again; run it by hand to retry"


def _at_cap(job: dict[str, Any], n: int, causes: list[str], cap: int) -> str:
    """The note for a row's job at its cap; the causes are caps.COUNTED words."""
    return (f"{job['lane']}/{job['tool']} {job['profile']} on port {job['inputs']['port']} failed {n} times ({', '.join(causes)}), at the cap of {cap} this rule set "
            "sets, so no rule plans it again; run it by hand to retry")


def _row_jobs(row: Row, target: str, places: set[Place], done: list[dict[str, Any]], failed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """One row's jobs on the target, lowest port first, and its notes."""
    fixed = dict(row.inputs)
    ran = {_place(row, j["inputs"]) for j in done if isinstance(j, dict) and (j.get("lane"), j.get("tool"), j.get("profile"), j.get("target")) == (row.lane, row.tool, row.profile, target)
           and isinstance(j.get("inputs"), dict) and all(j["inputs"].get(k, v) == v for k, v in fixed.items())}
    jobs = [
        {
            "rule": row.rule,
            "lane": row.lane,
            "tool": row.tool,
            "profile": row.profile,
            "mode": row.mode or scheme,
            "inputs": {**({"scheme": scheme} if row.mode is None else {}), "port": port, **fixed},
            "suffix": f"/{row.profile}/{port}",
            "why": f"port {port}: {row.why}",
        }
        for scheme, port in sorted(places - ran, key=lambda p: (p[1], p[0] or ""))
    ]
    kept, notes = caps.capped(jobs, target, failed, FAILURE_CAP, cap_key, say=_at_cap)
    if len(kept) > row.most:
        notes.append({"entry": target, "why": f"{len(kept) - row.most} more {row.lane}/{row.tool} {row.profile} calls wait for the next plan"})
    return kept[: row.most], notes


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set all-1 for one target: each older set's jobs, then the rows', the ports' and the ones that wait for a signature, and of
    all of them those of a kind of work the scope allows.

    web-1 reads a sweep of every port as no sweep, so its two narrower ones are dropped once every port was tried, and where a person
    left ports out of one. Its service scans stop at ports.MAX_NAMED ports, and its scans stop at the failure cap, which web-1 has
    for a crawl alone, so one whose output is refused each time does not keep the target's slow jobs waiting. Every other older job
    is planned as its own set plans it."""
    failed = list(failed)
    servers = _servers(nodes)
    mapped = any(isinstance(n, dict) and n.get("kind") == "workflow_map" and n.get("host") == f"host:{target}" for n in nodes)
    older, said = web_2._rule_jobs(target, done, nodes, failed)
    if ports.swept_whole(target, done) or ports.spared(target, done):
        older = [j for j in older if j["rule"] not in SWEEP_RULES]
    older, full = ports.named(target, older, done)
    scans, capped = caps.capped([j for j in older if j["lane"] == "scout"], target, failed, FAILURE_CAP, cap_key, say=_ports_at_cap)
    parts = [
        (scans + [j for j in older if j["lane"] != "scout"], said + full + capped),
        agents.fingerprint(target, done, nodes, failed),
        mcp_1._inspect_jobs(target, done, servers, failed),
        ai_1._garak_jobs(target, done, servers, failed),
        steer.jobs(target, done, servers, failed),
        *([web_3._rule_jobs(target, done, nodes, failed)] if mapped else []),
    ]
    places, notes = _places(target, done, servers)
    parts += [([], notes), *(_row_jobs(row, target, places[row.after], done, failed) for row in ROWS)]
    for (asked, more), say in ((ports.look_scripts(target, done, nodes), _ports_at_cap), (ports.every_port(target, done), _ports_at_cap),
                               (listed.attacks(target, done, nodes, places[CRAWLED]), _at_cap), (listed.definitions(target, done, nodes), _at_cap)):
        kept, capped = caps.capped(asked, target, failed, FAILURE_CAP, cap_key, say=say)
        if len(kept) > MAX_ASKED:
            more = [*more, {"entry": target, "why": f"{len(kept) - MAX_ASKED} more jobs of {', '.join(sorted({j['rule'] for j in kept[MAX_ASKED:]}))} wait for the next plan"}]
        parts.append((kept[:MAX_ASKED], more + capped))
    kept, left = listed.allowed(target, [job for jobs, _ in parts for job in jobs], nodes)
    if not target.endswith(web_3.LAB_SUFFIX) and any(j["rule"] in listed.RULES for j in kept):
        left = [*left, {"entry": target, "why": SPENT}]
    return kept, [note for _, more in parts for note in more] + left


def _in_turn(ranked: dict[str, Any], tried_jobs: list[dict[str, Any]]) -> dict[str, Any]:
    """The ranking with each target's slow jobs left out while a quicker job of it that starts by itself and no call has tried is
    left, with a note, then the attacks of listed.py ranked after every quicker job, and the slow jobs that stay after those, in the order of SLOW. A quick job a call tried and
    did not finish, for whatever cause, stays in the plan and holds nothing back."""
    tried = {cap_key(j) for j in tried_jobs if isinstance(j, dict)}
    order = {rule: 1 for rule in listed.RULES} | {rule: n for n, rule in enumerate(SLOW, start=2)}
    busy = {row["target"] for row in ranked["candidates"] if listed.starts(row) and row["rule"] not in SLOW and cap_key(row) not in tried}
    kept = [row for row in ranked["candidates"] if row["rule"] not in SLOW or row["target"] not in busy]
    rows = [{**row, "rank": n} for n, row in enumerate(sorted(kept, key=lambda r: order.get(r["rule"], 0)), start=1)]
    waits = {(row["target"], SLOW[row["rule"]]) for row in ranked["candidates"] if row["rule"] in SLOW and row["target"] in busy}
    skipped = [*ranked["skipped"], *({"entry": target, "why": f"{words} until the quicker jobs of this target are done; plan again then"} for target, words in waits)]
    return {**ranked, "candidates": rows, "skipped": sorted(skipped, key=lambda s: (s["entry"], s["why"])), "selected": rows[0]["key"] if rows else None}


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """all-1's ranking: web-2's, which carries the test accounts, its job rule handed the scope's signed lists too, and the slow
    jobs held back (_in_turn)."""
    unfinished = [j for n in nodes if isinstance(n, dict) and n.get("kind") == UNFINISHED for j in n["jobs"]]
    return _in_turn(web_2._rank(sc, done, w, [*nodes, listed.node(sc)], proposals, failed, hashes, jobs=jobs, score=score), [*failed, *unfinished])
