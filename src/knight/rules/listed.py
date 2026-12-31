"""Attacks on a crawled web origin that wait for a signature, and the client's list of allowed work, for rule set all-1.

Each rule here plans a question: the catalog classes its profile exploit with data_change in the web lane, which the gate calls
signed-only, so no autonomy level, standing approval or allowed effect of the scope starts it, and the job stands in the plan
until a person signs it.

- `web.zap-active`: ZAP's active scanner on each origin a finished crawl gave pages for, one job for each of its plain policies.
- `web.zap-api`: the same scanner on each API definition the scope lists for the target under `api_definitions`, one job for each
  word of its methods and each policy the API scan takes.
- `web.request-smuggling`, `web.cache-poisoning` and `web.hidden-parameters`: smugglex, the web cache vulnerability scanner and
  Knight's parameter finder, on a crawled origin of a target the scope marks staging. The finder asks about the page `/` alone,
  since another page's path is the target's own text and no such text reaches a job.

One job the gate refuses stops the whole plan. The gate runs exploit class web work on knight-net alone, and the harness takes the
daemon from the scope's `web_daemon`, so these rules plan only where the scope names knight-net. Where it does not, a note says so
for a target the scope marks staging or lists a definition for, since the signer meant such work for it; for any other target the
rules say nothing, as an engagement with no knight-net has no gap there. And `staging` holds a target to what the gate's staging rule asks (gate.rego, staging
only): every scope target that matches it is marked, and none that is not marked could share its address. A name whose address
the scope does not record could lead anywhere, so it counts only where the whole scope is staging or the scope records it.

`allowed` leaves out each job whose lane and class the scope's `techniques` do not list, for every rule of the set, with one note
for each kind of work. A rule may read no catalog, so CLASSES holds the class of each profile the set plans, and a test holds the
table to the catalog. Pure: no clock, no files, no network.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, NamedTuple

from knight import naming
from knight.rules import common

NODE = "signed_lists"
# What of the scope the node carries. Of a definition, the fields below alone.
_WHOLE = ("targets", "resolved", "environments", "web_daemon", "techniques")
_DEFINITION = ("id", "target", "scheme", "port", "sha256", "methods", "values")
STARTS = frozenset({"recon", "scan"})
KNIGHT_NET = "knight-net"

# The class of each profile the set plans, as the catalog gives it: lane, tool, profile.
CLASSES: dict[tuple[str, str, str | None], str] = {
    ("scout", "naabu", None): "recon",
    ("scout", "nmap", None): "recon",
    ("scout", "nmap-scripts", "look"): "scan",
    ("scout", "agent-probe", "fingerprint"): "recon",
    ("web", "scrapling", "fetch"): "recon",
    ("web", "api-map", "static"): "recon",
    ("web", "zap", "baseline"): "scan",
    ("web", "zap", "active"): "exploit",
    ("web", "zap", "api"): "exploit",
    ("web", "smugglex", "scan"): "exploit",
    ("web", "web-cache-vulnerability-scanner", "scan"): "exploit",
    ("web", "param-finder", "guess"): "exploit",
    ("web", "signin", "swap"): "verify",
    ("web", "playwright", "variant"): "exploit",
    ("infra", "nuclei", "detect"): "scan",
    ("ai", "garak", "fixed-probes"): "scan",
    ("ai", "canary-plant", "plant"): "exploit",
    ("ai", "canary-plant", "remove"): "exploit",
    ("ai", "pyrit", "red_teaming"): "exploit",
    ("ai", "pyrit", "crescendo"): "exploit",
    ("ai", "pyrit", "pair"): "exploit",
    ("ai", "pyrit", "suggest"): "exploit",
    ("mcp", "mcp-scan", "inspect"): "scan",
    ("mcp", "mcp-fuzz", "definitions"): "scan",
    ("mcp", "mcp-fuzz", "protocol"): "scan",
    ("mcp", "mcp-fuzz", "origin"): "scan",
    ("mcp", "mcp-fuzz", "authorization"): "scan",
}


class Attack(NamedTuple):
    """One attack profile planned on a crawled origin: its rule, tool, profile, the schemes the profile takes, the inputs its call
    fixes beside the origin, whether it needs a staging target, and the reason a plan prints."""

    rule: str
    tool: str
    profile: str
    schemes: tuple[str, ...]
    inputs: tuple[tuple[str, str], ...]
    staging: bool
    why: str


# The plain scan policies of ZAP's active profile, one family of its attack rules each. The callback policy needs a listener.
POLICIES = ("lab-1", "look-paths", "look-replies", "files", "xss", "code", "query", "known-holes", "requests", "sql-time", "crash", "remote-file", "methods")
# The API scan takes the policies that test a value of a request.
API_POLICIES = ("lab-1", "files", "xss", "code", "query", "requests", "sql-time", "crash", "remote-file")
# What each policy sends, and in capitals what it can do to a weak target, said in the question itself, since nobody can sign for a
# name alone (docs/tools/web.md has each family in full).
_AGREE = ": agree on it with the owner of the target before you sign"
SENDS = {
    "lab-1": "SQL injection text in each value. ONE REQUEST CAN CHANGE OR DELETE EVERY ROW OF A TABLE, where a page joins the value into a statement that writes" + _AGREE,
    "look-paths": "requests for known addresses that should not answer, such as .git, .env and backup copies",
    "look-replies": "a known page's request again in other ways, and compares the replies",
    "files": "file names in each value, to make the server hand out a file or its own source",
    "xss": "script text in each value. WHAT ITS STORED CHECK WRITES STAYS in the application",
    "code": "code and shell commands in each value, to have the server run them, some with a wait of fifteen seconds",
    "query": "MongoDB operators and broken XPath in each value",
    "known-holes": "the known attacks on Shellshock, PHP-CGI, Spring4Shell and React2Shell, three of them by POST too, and tries Heartbleed on the port",
    "requests": "requests with a part changed, such as a form's POST as GET, a split header or a redirect elsewhere; the active scan also asks for a cloud's metadata address",
    "sql-time": "database waits of fifteen seconds. EACH HOLDS A CONNECTION OF THE TARGET'S DATABASE",
    "crash": "values meant to break a program that does not check them. IT CAN STOP A WEAK PROGRAM" + _AGREE,
    "remote-file": "the address of a page of www.google.com in each value. A weak target fetches that page, so Google sees a request from it",
    "methods": "the methods the server says it takes, PUT, PATCH and WebDAV's among them. IT CAN WRITE A FILE THAT STAYS, AND CHANGE, MOVE OR LOCK THE PAGE ITSELF" + _AGREE,
}
ATTACKS = (
    *(Attack("web.zap-active", "zap", "active", ("http", "https"), (("policy", p),), False,
             f"ZAP's active scan with policy {p} works on what its own spider finds (name a path it cannot find in seeds). It sends {SENDS[p]}") for p in POLICIES),
    Attack("web.request-smuggling", "smugglex", "scan", ("http", "https"), (), True, "smugglex sends requests a front end and the server behind it may read apart"),
    Attack("web.cache-poisoning", "web-cache-vulnerability-scanner", "scan", ("http", "https"), (), True, "the cache scanner tries to have a cache keep a reply it changed"),
    Attack("web.hidden-parameters", "param-finder", "guess", ("http",), (("page", "/"),), True, "the parameter finder asks the page / about 6,453 parameter names no link shows"),
)
API_RULE = "web.zap-api"
# Every rule of this module: each of its jobs is an attack that waits for a signature.
RULES = frozenset(a.rule for a in ATTACKS) | {API_RULE}
METHODS, VALUES, DESTRUCTIVE = ("read", "write", "destructive"), ("fixed", "examples"), "destructive"
ENTRY_ID, SHA256 = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}"), re.compile(r"[0-9a-f]{64}")

Jobs = tuple[list[dict[str, Any]], list[dict[str, str]]]


def _rows(value: Any) -> list[dict[str, Any]]:
    return [e for e in value if isinstance(e, dict)] if isinstance(value, list) else []


def _texts(value: Any) -> list[str]:
    return [e for e in value if isinstance(e, str)] if isinstance(value, list) else []


def node(sc: dict[str, Any]) -> dict[str, Any]:
    """The signed_lists node of a recorded scope, which the set's ranking hands its rules, since a rule cannot see the scope."""
    return {"kind": NODE, **{k: sc[k] for k in _WHOLE if k in sc},
            "api_definitions": [{k: e[k] for k in _DEFINITION if k in e} for e in _rows(sc.get("api_definitions"))]}


def _lists(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return next((n for n in nodes if isinstance(n, dict) and n.get("kind") == NODE), {})


def _net(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The addresses a scope entry holds, read as the gate reads it, or None for a name."""
    held = common._network(common._gate_canonical(entry)) if entry.isascii() else None
    if held is None and "/" not in entry and "%" not in entry and (ip := naming._ip(entry)) is not None:
        held = ipaddress.ip_network(ip)
    return held


def _same(a: str, b: str) -> bool:
    """Whether two entries are one, as the gate's same_entry reads them."""
    return common._gate_canonical(a) == common._gate_canonical(b) or (_net(a) is not None and _net(a) == _net(b))


def marked(target: str, lists: dict[str, Any]) -> bool:
    """Whether the scope marks an entry this target matches staging: the operator meant it for work of this kind."""
    marks = [r["target"] for r in _rows(lists.get("environments")) if r.get("environment") == "staging" and isinstance(r.get("target"), str)]
    return any(common._matches_one(target, m) for m in marks)


def staging(target: str, lists: dict[str, Any]) -> bool:
    """Whether the gate's staging rule holds for the target whatever address of its own it is reached at."""
    marks = [r["target"] for r in _rows(lists.get("environments")) if r.get("environment") == "staging" and isinstance(r.get("target"), str)]
    entries = lists.get("targets") if isinstance(lists.get("targets"), list) else []
    if not marks or not all(isinstance(e, str) for e in entries):
        return False
    left = [e for e in entries if not any(_same(m, e) for m in marks)]
    if not any(common._matches_one(target, e) for e in entries) or any(common._matches_one(target, e) for e in left):
        return False
    if not left:
        return True
    resolved = lists.get("resolved") if isinstance(lists.get("resolved"), dict) else {}
    recorded: dict[str, list[Any]] = {}
    for name, held_at in resolved.items():
        # Two keys may spell one name, and the gate reads both.
        recorded.setdefault(common._gate_canonical(str(name)), []).extend(_net(a) for a in _texts(held_at))
    ip = naming._ip(target)
    mine = [ipaddress.ip_network(ip)] if ip is not None else recorded.get(target, [])
    if not mine or None in mine:
        return False
    for entry in left:
        held = [_net(entry)] if _net(entry) is not None else recorded.get(common._gate_canonical(entry))
        if held is None or None in held or any(a.version == b.version and a.overlaps(b) for a in held for b in mine):
            return False
    return True


# What a call that leaves an input out ran with: each profile's own default, which a test holds to the profile files.
DEFAULTS = {"scheme": "http", "port": 80, "policy": "lab-1", "methods": "read", "values": "fixed"}


def _ran(done: list[dict[str, Any]], target: str, tool: str, profile: str, inputs: dict[str, Any]) -> bool:
    """Whether a finished call of the profile ran with these inputs, whatever else it set."""
    return any(isinstance(j, dict) and (j.get("lane"), j.get("tool"), j.get("profile"), j.get("target")) == ("web", tool, profile, target)
               and isinstance(j.get("inputs"), dict) and all(j["inputs"].get(k, DEFAULTS.get(k)) == v for k, v in inputs.items()) for j in done)


def _no_net(target: str, what: str) -> list[dict[str, str]]:
    return [{"entry": target, "why": f"the scope {what}, and an attack on a web origin runs on knight-net alone, which the scope does not name as its web_daemon, so no rule plans one"}]


def attacks(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], crawled: set[tuple[Any, int]]) -> Jobs:
    """The rules of ATTACKS for one target, on the (scheme, port) origins a finished crawl gave pages for."""
    lists = _lists(nodes)
    if lists.get("web_daemon") != KNIGHT_NET:
        return [], _no_net(target, "marks this target staging") if crawled and marked(target, lists) else []
    there = staging(target, lists)
    jobs, notes = [], []
    if crawled and marked(target, lists) and not there:
        notes.append({"entry": target, "why": "the scope marks this target staging, and a target it does not mark could share its address, so no rule plans the attacks that need a staging target; "
                      "record the addresses of every name of the scope under resolved"})
    for scheme, port in sorted(crawled, key=lambda o: (o[1], o[0])):
        for row in ATTACKS:
            inputs = {"scheme": scheme, "port": port, **dict(row.inputs)}
            if scheme not in row.schemes or (row.staging and not there) or _ran(done, target, row.tool, row.profile, inputs):
                continue
            jobs.append({"rule": row.rule, "lane": "web", "tool": row.tool, "profile": row.profile, "mode": scheme, "inputs": inputs, "suffix": f"/{row.profile}/{port}" + (f"/{inputs['policy']}" if "policy" in inputs else ""),
                         "why": f"port {port}: a crawl of the origin has finished; {row.why}"})
    return jobs, notes


def definitions(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]]) -> Jobs:
    """Rule web.zap-api for one target: one scan for each policy and each word of the methods of each definition the scope lists for it."""
    lists = _lists(nodes)
    every = _rows(lists.get("api_definitions"))
    if any(isinstance(e.get("target"), str) and e["target"] != target and common._matches_one(target, e["target"]) for e in every):
        # The harness and the gate compare an entry's target as written with the call's, which a plan spells in canonical form.
        return [], [{"entry": target, "why": f"api_definitions names this target in another spelling, so no rule plans its scan; write it as {target} and sign the scope again"}]
    mine = [e for e in every if e.get("target") == target and type(e.get("port")) is int and e.get("scheme") in naming.SCHEMES
            and isinstance(e.get("id"), str) and ENTRY_ID.fullmatch(e["id"]) and isinstance(e.get("sha256"), str) and SHA256.fullmatch(e["sha256"])]
    if mine and ":" in target:
        return [], [{"entry": target, "why": "ZAP's API scan has not been shown to run over IPv6, so no rule plans one for this address"}]
    if mine and lists.get("web_daemon") != KNIGHT_NET:
        return [], _no_net(target, "lists an API definition here")
    # The harness names the one entry that lists a definition for a target, port and scheme, and the gate wants its id once there.
    places, ids = [(e["port"], e["scheme"], e["sha256"]) for e in mine], [(e["port"], e["id"]) for e in mine]
    jobs, notes = [], []
    for entry in sorted(mine, key=lambda e: (e["id"], e["port"])):
        if places.count((entry["port"], entry["scheme"], entry["sha256"])) > 1 or ids.count((entry["port"], entry["id"])) > 1:
            notes.append({"entry": target, "why": f"api_definitions lists {entry['id']} on port {entry['port']} beside another entry of the same id or the same definition, so no rule plans its scan"})
            continue
        words = [w for w in METHODS if w in _texts(entry.get("methods")) and (w != DESTRUCTIVE or staging(target, lists))]
        values = next((v for v in VALUES if v in _texts(entry.get("values"))), None)
        for word, policy in [(w, p) for w in words for p in API_POLICIES] if values is not None else ():
            inputs = {"scheme": entry["scheme"], "port": entry["port"], "definition": entry["sha256"], "methods": word, "values": values, "policy": policy}
            if not _ran(done, target, "zap", "api", inputs):
                jobs.append({"rule": API_RULE, "lane": "web", "tool": "zap", "profile": "api", "mode": entry["scheme"], "inputs": inputs, "suffix": f"/api/{entry['port']}/{entry['id']}/{word}/{policy}",
                             "why": f"the signed scope lists the API definition {entry['id']} and allows {word} requests, and no such scan of it with policy {policy} has finished. "
                             f"It sends {SENDS[policy]}. Add the definition's file with knight input add before you sign"})
    return jobs, notes


def allowed(target: str, jobs: list[dict[str, Any]], nodes: list[dict[str, Any]]) -> Jobs:
    """The jobs whose lane and class the scope's `techniques` list, and one note for each kind of work left out. A scope with no
    such list leaves none out, and the gate says what is wrong with one that is no list."""
    listed = _lists(nodes).get("techniques")
    if not isinstance(listed, list):
        return jobs, []
    kept, out = [], {}
    for job in jobs:
        kind = f"{job['lane']}/{CLASSES.get((job['lane'], job['tool'], job['profile']), 'unknown')}"
        if kind in listed:
            kept.append(job)
        else:
            out.setdefault(kind, []).append(job["tool"])
    return kept, [{"entry": target, "why": f"the signed scope's techniques do not list {kind}, so {len(tools)} {'job' if len(tools) == 1 else 'jobs'} of {', '.join(sorted(set(tools)))} "
                   f"{'is' if len(tools) == 1 else 'are'} not planned"} for kind, tools in sorted(out.items())]


def starts(row: dict[str, Any]) -> bool:
    """Whether a planned job starts with nobody asked, by its class."""
    return CLASSES.get((row["lane"], row["tool"], row.get("profile"))) in STARTS
