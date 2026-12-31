"""The attack graph: what Knight knows about an engagement, built only from parsed tool output.

The engagement's audit chain is the index. The chain is read once and
verified, and every finished call in it names its run record and that
record's SHA-256. The graph reads exactly the records the chain vouches for:
a record the chain does not name is never read, and a record whose bytes no
longer match its hash, whose shape is wrong, or whose evidence file no longer
matches its hash stops the build. Editing or planting a run record alone
therefore cannot add, change or hide a fact. Someone who can also rewrite or
truncate the chain can, until the chain head is anchored outside the machine
(docs/threat-model.md 4.7, Gap).

Node IDs are made only from the call's target as the gate approved it, in the
gate's canonical form (ASCII only), a canonical IP address (no IPv6 zone), the
port number and a protocol from a fixed set, never from free text a target
supplied, so no target can shape an ID. The advisor's view (advisor.py) names
hosts and services only as `target#N` and `service#N` references, mapped back
to targets by code the model never sees. Product, version and other
tool-reported strings are attributes: already cleaned and capped by the
parser, never parsed again here.

Facts merge in chain order, so a later observation of the same service on the
same address replaces the earlier one, and every host, service and edge keeps
the evidence hash of every observation behind it. Two hashes come out:
`sha256` covers the facts and their evidence hashes, and is what the
selector records as one of its inputs; `facts_sha256` leaves the evidence
hashes out, so the same facts give the same hash even when two scans differ
only in timestamps.

A finished crawl adds a web app node for the origin it crawled (scheme, the
call's target, the approved address and the port, all from the call, never
from a page) and one page node per path it fetched. A page's ID is the hash
of its path, so a path a target chose shapes no ID either. Page fields
(status, content type, title, redirect, the Server and X-Powered-By headers,
forms with their input names, query parameter names and script paths) are
attributes the crawl parser already typed, cleaned, capped and kept on the
origin; the build checks their shape again and refuses a record that breaks
it, so no control character and no field past its cap reaches the planner.
The web app lists the technologies its pages' headers name, as `inferred`,
since a header is the target's word. A web app keeps at most MAX_APP_PAGES
pages, the first seen in chain order, and counts the rest, so crawling one
origin again and again cannot grow the graph without bound. Two spellings of
one path that RFC 3986 section 6.2.2 calls equal (an escaped unreserved
character, or an escape in lower-case hexadecimal) are one page; case, a
trailing slash, dot segments and query order are left alone.

A finished call of the ai, mcp or scout lane adds one node the same way, from
the record field only that lane's tool writes (CHANNELS): a garak call's
probes an ai endpoint, an mcp-scan inspect call's inventory an MCP server, and
an agent-probe fingerprint call's platforms one agent platform each. Each ID
is the call's target, the approved address and the port, and for a platform
the scheme the run record says the call used and the platform's id from
Knight's own table (parse.AGENT_PLATFORMS). The build checks every record
against its parser's declaration again, then each kept field's shape, and
refuses a record of another lane or tool, of another target, or read from an
address or port the gate did not approve, in fixed words that quote nothing
the record holds. A node keeps counts and closed words alone: a probe's name
in garak's own shape and its counts, a server's tool count, signal words and
error word, a platform's version as a dotted number and its auth value. No
tool name, description, reply, prompt or hash of any of them is kept. An ai
endpoint keeps at most MAX_ENDPOINT_PROBES probes and counts the rest. These
nodes come after every other, so a chain of scans and crawls alone gives the
graph it gave before they were read.

Two more channels of the ai lane hold facts about an ai endpoint rather than
what it exposes, so no edge names them; they come after every node above, so
a chain with no PyRIT or canary record gives the graph it gave before they
were read. A finished PyRIT call's `pyrit_turns` adds one run row to the
pyrit_runs node of the endpoint it was sent to, whose `endpoint` is that ai
endpoint's ID: the call's id, the attack word, the objective id the call's
input names (an id the operator signed), the turns the call asked for (its
max_turns, or its profile's default), the outcome word and the replies of
its result conversation, and `planted` and `unsure` over every conversation
of the call; records with no one result conversation are refused. A finished canary-plant call's `canary_documents` adds one plant
row to the canary_plants node of its endpoint, or marks one removed: the plant
call's id, the marker's SHA-256 and `planted` or `removed`. A plant call that
started and did not finish done adds a row of the word `failed`, read from its
call entry's `plants` field alone, since it may have written its document; its
marker hash is null when no record held one. A remove the tool answered `gone`
(a 404 or a 410) marks its row `gone` and leaves the plant in place, since it
does not show the document was taken out (report.Plant). A row
keeps closed words, whole numbers, booleans, call ids, the objective id and a
marker hash alone. A marker hash may be kept: the marker is Knight's own value,
made and planted by the harness, never a target's text, and the hash is only
compared for equality. A run is `planted` only when one of its reply marker
hashes equals the marker hash of a plant in place at that endpoint when the
run started, the endpoint being the target, port and endpoint id whatever
address the name resolved to, in chain order: the plant's call entry comes before the run's
start entry, and no call entry of a remove answered `removed` for that
document does. A remove later
leaves an earlier run `planted`, since a run's facts are fixed when it ran and
a rule must know that a hit happened. A run that is not `planted` is
`unsure` when a reply held any marker of the canary's shape, since such a
marker ends the attack and the judge then cannot say whether it hit. Records of another lane or tool, target,
address or port, endpoint, op or objective are refused as above; the objective's
text is in the signed scope, which the graph does not read, so the build holds
every conversation of a record to one objective hash and the call to an
objective id, and leaves the hash against the text to the run loop
(parse.pyrit_check). A pyrit_runs node keeps at most MAX_ENDPOINT_RUNS runs,
the first in chain order, and counts the rest. A canary_plants node keeps its
first MAX_ENDPOINT_PLANTS plants in chain order and every later plant still in
place, whatever the bound, so a rule sees each plant it must take out; it
counts the later plants a remove took out. Every plant counts as in place for
the runs after it until a remove takes it out.

A finished api-map call's `api_endpoints`, static or browser, add candidates the same way, after every node above, so a chain with
no API map record gives the graph it gave before they were read. One `api_endpoint` node stands for one method and
path template at one origin: the call's target, the approved address, the port and the scheme, read from the call's
inputs as a crawl's are. The template is text a target's script held, so the node's ID holds the hash of the method
word and the template, and the build holds the template to the parser's own pattern and cap again, as the scrub
leaves it (loot.VALID). A node keeps the method word or null, the template, the places it was seen (a script's path,
digest and offset, or the page an api-map browser call had open, the first MAX_ENDPOINT_SOURCES, the rest counted),
the sorted ways it was seen (`via`: static, browser or both), the most its records said of each basis
key (observed over inferred), a browser candidate's header names (the first parse.MAX_HEADER_NAMES, the rest counted)
and body words, and fixed words. One `api_map` node for each origin counts the candidates past
MAX_ORIGIN_API_ENDPOINTS, the first kept in chain order. A candidate was read out of a script, or tried by the app in
a browser and answered by the mapper itself, and never sent to the server by Knight, so no edge names either kind, no
rule set reads either and the advisor is shown neither: a candidate is a record, never an action.

A finished signed-in workflow map's `workflows` (the playwright tool's workflow profile, parse.workflow_v1) add a map the same way, after the API candidates. One `workflow_map` node stands for one map: its origin, read from
the call's inputs as a crawl's is, the account the call signed in as (the call's own top-level `account`, a scope
account id, never a word of the record), the hash of the call's done job, which holds the operator's signed step
list, the steps in order with their type and whether each ran and reached the origin, and marker_seen of the final
step. One `workflow_step` node stands for one step, method and path template the map's requests made: the step's
index and type, the method word or null, the template (held to the parser's pattern and cap again, as the scrub
leaves it: loot.VALID), whether any of them changed state, the statuses and body words seen, whether the relay
answered any of them, and the `api_endpoint` node of the same origin, method and template when an API map holds one
(decision N6's join, by template). A request with no step, a null template or one the browser blocked before it left
makes no node and is counted on its map. The role a step was made as is the signed scope's word for the map's
account, which the graph does not read: account_role gives it from the scope a rule set is handed. The same map
mapped again as the same account replaces its steps, as a later scan replaces a service's facts. No edge names either
kind: a map says what the operator's own steps sent, signed in, and a rule set reads it to plan.

A finished call of lane re whose record holds Ghidra's export of a binary (`re_functions`) adds places worth reading,
after every node above, and only when the caller hands `kb`, the knowledge base's sink imports, each with the ids of
the entries that list it (kb.by_sink); without it the graph is the one it was. One `sink_candidate` node stands for a
function of the binary that calls such an import, at most MAX_SINK_CANDIDATES for one binary: first the functions that
match the most entries, then those with the most call sites of such imports, then the lowest address. It holds the
binary's SHA-256, the address, the entries' ids, the count of those call sites and its rank, and no name of a function
or an import and no other text of the export; its ID is a hash of the binary's hash and the address. One `sink_stage`
node for each binary that has an export counts the functions the export holds, the places kept and those past the bound,
and the functions, the import names and the callers the export itself left out, so nobody reads a short list as a clean
file, or a missing edge as a call that is not there. A `flows_to` edge joins two kept places of
one binary where the first calls the second. No host, service or vantage names a binary, so no other edge does, and
the advisor is shown neither kind. The last export of a binary in chain order is the one read.

Each `artifact_added` or `artifact_derived` entry adds an `artifact` node, after every node above: the artifact's
SHA-256, how it entered the engagement, who wrote it and, for a derived one, the artifact it was made from, so rule set
re-1 knows which of the scope's artifacts Knight holds and what each is held to. A job of lane re names its artifact in place of a target.

Jobs that failed are listed too, by job, with how many times each failed and
why, under `failed` with its own hash `failed_sha256`, so the selector can stop
proposing a job that keeps failing. `build` lists the web lane's failed jobs
by default, as `knight graph` shows them; `knight plan` asks for every lane for
a knight-plan/2 plan, and a failed call entry that names no run record is
refused, since knight run writes one for every call.

`unfinished` lists the jobs a call tried and never finished, whatever ended it, for the one rule set that asks: a job
Knight stopped at its time limit is no failure of the target's and stands in no list above. It is no part of `build`, so
no graph and no plan of another set holds it.

The graph also lists the jobs already done: the lane, tool, canonical target
and inputs of every finished call the chain vouches for, whether or not it
found anything. The selector reads this list so a scan that found nothing is
not proposed again. `done_sha256` covers it, apart from the facts hashes.
Neither covers record files, run IDs or $KNIGHT_HOME, so both are the same
on any machine (docs/how-knight-decides.md, "The selector").
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl

from knight import accountsource, artifacts, loot, parse, parsers, profile, records
# The spelling of a target, an address and an origin, and the error a refusal raises, live in naming.py so the planner's
# rules can read them without this module; every name stays importable from here.
from knight.naming import SCHEMES, GraphError, _ip, canonical_target, origin
from knight.naming import WEB_DEFAULTS as WEB_DEFAULTS  # read as graph.WEB_DEFAULTS; nothing here uses it

VANTAGE = "vantage"
NAME = re.compile(r"[a-z0-9_-]{1,64}")
PROTOCOLS = ("tcp", "udp", "sctp")
SERVICE_FIELDS = ("state", "reason", "service", "service_method", "product", "version", "conf", "fingerprint_unmatched", "basis")
PAGE_TEXT = ("content_type", "title", "location", "server", "powered_by")
FORM_METHODS = ("get", "post", "put", "patch", "delete", "other")
# Technologies one web app lists: header values are the target's word, so they are bounded like every list here.
MAX_TECHNOLOGIES = 16
# Pages one web app keeps across all its crawls: one crawl's own cap (parse.MAX_PAGES).
MAX_APP_PAGES = 500
# The failures a failed call's record names (its `failure` field, run.FAILURES) that count against its job; a rule
# set's failure cap counts the same set (rules/caps.py COUNTED). secrets_capped joins the tool's own exit and a parser
# refusal: the target floods the scrub, so a crawl that keeps drawing it must stop rather than be planned again.
COUNTED_FAILURES = ("tool_exit", "parser", "secrets_capped")
# What counts besides against a call on a binary. Such a call has no network, so nothing but the file decides how long the
# tool works and how much it prints: a call Knight ended at its own time limit, one whose output passed its cap, and one
# whose output was no whole member. Without them a file that hangs its tool is planned again at every plan. For a host
# they stay Knight's own, since a slow network gives them too.
ARTIFACT_COUNTED_FAILURES = (*COUNTED_FAILURES, "knight_timeout", "output_cap", "output_manifest")
ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
TECH_HEADERS = {"server": "server", "powered_by": "x-powered-by"}
# The run record fields a finished call of the ai, mcp and scout lanes holds, and the web lane's static API mapper last:
# the one lane and tool whose calls write each, and the parser whose declaration the build checks each record against
# again. The order is the order their nodes come in, so a new field goes last.
CHANNELS = {
    "probes": ("ai", "garak", "garak_report_v1"),
    "inventory": ("mcp", "mcp-scan", "agent_scan_inspect_v1"),
    "platforms": ("scout", "agent-probe", "agent_platform_v1"),
    "pyrit_turns": ("ai", "pyrit", "pyrit_attack_v1"),
    "canary_documents": ("ai", "canary-plant", "canary_plant_v1"),
    "api_endpoints": ("web", "api-map", "api_map_v1"),
    "workflows": ("web", "playwright", "workflow_v1"),
}
# Probes one ai endpoint keeps across all its calls, the first seen in chain order; the rest are counted.
MAX_ENDPOINT_PROBES = 64
# PyRIT runs and canary plants one ai endpoint keeps, the first in chain order; the rest are counted.
MAX_ENDPOINT_RUNS = 64
MAX_ENDPOINT_PLANTS = 64
# The node kinds that hold facts about an ai endpoint, which no edge names.
FACT_KINDS = ("pyrit_runs", "canary_plants")
# The node kinds of the API mapper: an origin's map and its candidates. A candidate was read out of a script or answered
# in the browser by the mapper itself, and never sent to the server by Knight, so no edge names either kind.
CANDIDATE_KINDS = ("api_map", "api_endpoint")
# The most functions of one binary the graph names as places worth reading (_sinks), the rest counted.
MAX_SINK_CANDIDATES = 64
# Candidates one origin keeps across all its maps, the first in chain order; the rest are counted on its api_map node.
MAX_ORIGIN_API_ENDPOINTS = 1024
# The node kinds of a signed-in workflow map: one map and its steps. A map's requests are what the
# operator's own signed steps sent, so no edge names either kind; a rule set reads them to plan.
WORKFLOW_KINDS = ("workflow_map", "workflow_step")
# The catalog profiles of the playwright tool whose `workflows` the graph reads: the map alone. Any other
# profile that writes them is refused until it is named here.
WORKFLOW_PROFILES = ("workflow",)
# The step nodes one map keeps, the first in record order; the rest are counted on its map node.
MAX_WORKFLOW_STEP_NODES = 512
# A scope account's role word (config/schemas/scope.schema.json, accounts[].role).
ROLE = re.compile(r"[a-z][a-z0-9_-]{0,31}")
# The places one candidate keeps (script path, script digest, offset, or the page a browser had open), the first in
# chain order; the rest are counted.
MAX_ENDPOINT_SOURCES = 8
# The basis words a candidate can hold, from the least said to the most: a node seen several ways keeps the most.
BASIS_RANK = ("inferred", "derived", "observed")
# The words of a plant row beside planted and removed, the tool's own (parse.CANARY_PLANT_STATES): a plant call that
# started and then failed, which may have left its document, and a plant whose remove the target answered gone.
PLANT_FAILED, PLANT_GONE = "failed", "gone"
# The id knight run gives a call (run.py), the one shape a run row names.
CALL_ID = re.compile(r"[0-9a-f]{32}")
# The counts garak_report_v1 keeps for a probe that an ai endpoint keeps: no detector, hit hash, prompt or reply hash.
PROBE_COUNTS = ("attempts", "replies", "hits", "canary_markers")
# The auth values agent_platform_v1 writes (parse.AGENT_AUTH).
AUTH_VALUES = parse.AGENT_AUTH


def _address(value: Any, name: str) -> str:
    ip = _ip(value) if isinstance(value, str) else None
    if ip is None:
        raise GraphError(f"record {name} holds an address that is not an IP address")
    return ip


def _asset(asset: Any, name: str) -> tuple[str, int, str]:
    if not isinstance(asset, dict):
        raise GraphError(f"record {name} holds an asset that is not a mapping")
    port, protocol = asset.get("port"), asset.get("protocol")
    if type(port) is not int or not 0 <= port <= 65535 or protocol not in PROTOCOLS:
        raise GraphError(f"record {name} holds an asset without a valid port and protocol")
    return _address(asset.get("address"), name), port, protocol


class _NullUnread(GraphError):
    """A call's null input that the call's profile, as this checkout holds it, does not read; `why` is the profile's error."""

    def __init__(self, message: str, why: str) -> None:
        super().__init__(message)
        self.why = why


# The skipped note for a failed call passed over for a null input its profile does not read; the profile's error follows.
UNREAD = "a failed call whose null input its profile does not read today is not counted: "


def _entry_profile(data: dict[str, Any], call: dict[str, Any], name: str) -> str | None:
    """The catalog profile a call's own chain entry names, or None when it names none.

    knight run writes the call's profile on its chain entry (run._record_call), None for a tool with no catalog
    profiles. An entry written before it did has no profile key: its job names no profile, and
    reads as the tool's own profile file would read it. The record's call must name the same profile as its entry.
    """
    if "profile" not in data:
        return None
    prof = data["profile"]
    if prof is not None and not (isinstance(prof, str) and NAME.fullmatch(prof)):
        raise GraphError(f"audit chain entry for record {name} names a catalog profile that is not a plain name")
    if (prof or None) != (call.get("profile") or None):
        raise GraphError(f"record {name} names a catalog profile its audit chain entry does not")
    return prof or None


# The job kinds whose call's accounts are part of the job. The sign-in tool's swap, whose inputs name one object and its
# marker but not who reads it, so two readers of one listed object would otherwise be one job and the second never
# planned. And playwright's signed-in workflow map and its variant,
# whose inputs name a flow and not who walks it: one account's finished variant must not stop another's, and rule set
# web-3 reads the map's account from its job. And the swap's list. No plan recorded before each came holds one. Every other job keeps the shape plans recorded, since
# `knight plan --check` compares the jobs done it rebuilds with a plan's (plan.py).
ACCOUNT_JOBS = (("web", "signin", "swap"), ("web", "signin", "swaplist"), ("web", "playwright", "workflow"), ("web", "playwright", "variant"))
ACCOUNT_FIELDS = ("account", "owner_account")  # decision.ACCOUNT_FIELDS, the call's own words


def _account_job(job: Any) -> bool:
    return isinstance(job, dict) and (job.get("lane"), job.get("tool"), job.get("profile")) in ACCOUNT_JOBS


def names_accounts(jobs: Any) -> bool:
    """Whether a list of jobs done or failed, as a plan recorded it, names an account on any job of ACCOUNT_JOBS: a plan
    recorded since those jobs named their accounts (that change). One that names none was recorded before, or holds
    no such job, and reads the same either way."""
    return isinstance(jobs, list) and any(_account_job(j) and any(f in j for f in ACCOUNT_FIELDS) for j in jobs)


def without_accounts(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`jobs` in the shape a Knight before that change built them: each job of ACCOUNT_JOBS without its accounts, so two
    readers' jobs are one, in the place of the first, and a failed job's failures and causes are added up as one job's
    were. Every other job is as it is (a plan is checked in the shape it was recorded in)."""
    out: dict[str, dict[str, Any]] = {}
    for job in jobs:
        bare = {k: v for k, v in job.items() if not (_account_job(job) and k in ACCOUNT_FIELDS)}
        key = _hash({k: v for k, v in bare.items() if k not in ("failures", "causes")})
        if key not in out:
            out[key] = bare
        elif "failures" in bare:
            old = out[key]
            out[key] = {**old, "failures": old["failures"] + bare["failures"], "causes": sorted({*old["causes"], *bare["causes"]})}
    return list(out.values())


def _artifact_name(value: Any, where: str) -> str:
    """`value` when it is an artifact's name, a SHA-256 in lower case hexadecimal; GraphError naming `where` otherwise."""
    if not isinstance(value, str) or not artifacts.SHA256.fullmatch(value):
        raise GraphError(f"{where} names no artifact by its SHA-256")
    return value


def _artifact_node(entry: dict[str, Any], held: dict[str, dict[str, Any]]) -> None:
    """The node for the artifact an artifact_added or artifact_derived entry names: its hash, how it entered the
    engagement and who wrote it, each the stricter word where entries differ, as artifacts.proofs joins them. A derived
    one holds its `parent` too, the artifact it was made from, or None when its entries name no parent or two, so a rule
    can judge the whole line back to the added root as the gate does. It holds no name, no path and nothing of the
    bytes, and no edge names it, since nothing exposes or reaches an artifact."""
    where = f"audit chain entry {entry.get('seq')}"
    data = entry["data"] if isinstance(entry.get("data"), dict) else {}
    sha256, author = _artifact_name(data.get("sha256"), where), data.get("author")
    if author not in artifacts.AUTHORS:
        raise GraphError(f"{where} names no author for artifact {sha256}")
    said: dict[str, Any] = {"kind": "added", "author": author}
    if entry["kind"] == artifacts.DERIVED:
        named = data.get("parent")
        said = {"kind": "derived", "author": author, "parent": _artifact_name(named, f"{where}, as the parent of {sha256},") if named is not None else None}
    old = held.get(sha256)
    # The proof's own join, never a second copy of it, so the graph and the gate's question cannot come to differ.
    joined = artifacts._joined({"kind": old["entered"], "author": old["author"], **({"parent": old["parent"]} if "parent" in old else {})} if old else None, said)
    held[sha256] = {"id": f"artifact:{sha256}", "kind": "artifact", "sha256": sha256, "entered": joined["kind"], "author": joined["author"],
                    **({"parent": joined["parent"]} if "parent" in joined else {}), "evidence": [sha256]}


def _done_job(call: dict[str, Any], name: str, prof: str | None) -> dict[str, Any]:
    """The job a finished call did: lane, tool, the catalog profile its chain entry names (`prof`, only when it names
    one), canonical target, or the artifact a job of lane re read, and inputs, nothing a target wrote. Two calls of
    different profiles are two jobs. A job of ACCOUNT_JOBS adds the account ids its call names, so two readers of one
    object are two jobs."""
    lane, tool, inputs = call.get("lane"), call.get("tool"), call.get("inputs") or {}
    if not isinstance(lane, str) or not NAME.fullmatch(lane) or not isinstance(tool, str) or not NAME.fullmatch(tool):
        raise GraphError(f"record {name} names a lane or tool that is not a plain name")
    if isinstance(inputs, dict) and any(v is None for v in inputs.values()):
        # A null the profile reads as a value, such as a null port list read as an empty one, is listed as the run read it.
        try:
            values = profile.load(lane, tool, catalog_profile=prof).values(inputs)
        except profile.ProfileError as exc:
            raise _NullUnread(f"record {name} holds a null input its profile does not read: {exc}", str(exc)) from exc
        inputs = {k: values[k] if v is None else v for k, v in inputs.items()}
    # Profiles type their inputs: a crawl's port and page budget are whole numbers, a port profile is text.
    # A port list is a list of whole numbers, and a step list (profile.STEPS_TYPES: a browse job's or a signed-in
    # workflow's) a list of objects of text alone, the operator's signed steps.
    if not isinstance(inputs, dict) or not all(isinstance(k, str) and _plain_input(v) for k, v in inputs.items()):
        raise GraphError(f"record {name} holds inputs that are not plain text, whole numbers or lists of them")
    # Only a job whose call named a catalog profile carries one, so every other job keeps the shape plans recorded.
    # A job of lane re read an artifact, so it names that in place of a target.
    if lane == profile.CLUSTER_LANE:
        subject = {"cluster_file": _artifact_name(call.get("cluster_file"), name)}
    else:
        subject = {"artifact": _artifact_name(call.get("artifact"), name)} if lane == profile.ARTIFACT_LANE else {"target": canonical_target(call["target"])}
    job = {"lane": lane, "tool": tool, **({"profile": prof} if prof else {}), **subject, "inputs": dict(sorted(inputs.items()))}
    if (lane, tool, prof) in ACCOUNT_JOBS:
        for field in ACCOUNT_FIELDS:
            value = call.get(field)
            if value is None:
                continue
            if not isinstance(value, str) or not NAME.fullmatch(value):
                raise GraphError(f"record {name} names an account that is not a plain id")
            job[field] = value
    return job


def _about(job: dict[str, Any]) -> str:
    """What a job was about, to sort by: its target, or the artifact or the recorded cluster file it read."""
    return str(next(job[key] for key in ("target", "artifact", "cluster_file") if key in job))


# The two-account read's list, whose finished objects are each the job a swap of that object would do.
LIST_JOB = ("web", "signin", "swaplist")


def _refused_unshown(row: dict[str, Any], name: str) -> bool:
    """Whether one object's answer in a list call's record leaves the object to be read again: in every round the owner got the
    object, a request with no session did not and the other account was refused, by a status or by a page without the marker,
    and the record's checks do not show both accounts signed in (accountsource.signed_in). It reads what the record holds and
    gives no verdict. Every object of a list names a marker, so a read that says nothing of one is out of form."""
    rounds, who = row.get("rounds"), accountsource.WHO
    if "rounds" not in row or "error" not in row or "seed_status" in row or not (rounds is None or isinstance(rounds, list) and all(
            isinstance(r, dict) and sorted(r) == sorted(who) and all(isinstance(r[w], dict) for w in who) for r in rounds)):
        raise GraphError(f"record {name} holds a list of objects with an answer out of form")
    if rounds is None or len(rounds) != parse.SWAP_ROUNDS:
        return False
    if any(r[w].get("marker_seen") is None for r in rounds for w in who):
        raise GraphError(f"record {name} holds a list of objects with an answer out of form")
    if any(300 <= r[w].get("status", 0) <= 399 for r in rounds for w in who):
        return False
    got = {w: [accountsource.served(r[w].get("status")) and r[w]["marker_seen"] is True for r in rounds] for w in who}
    refused = [r["actor"].get("status") in accountsource.REFUSED or accountsource.served(r["actor"].get("status")) and r["actor"]["marker_seen"] is False
               for r in rounds]
    return all(got["owner"]) and not any(got["none"]) and all(refused) and not accountsource.signed_in(row)


def _reads_done(body: dict[str, Any], name: str, prof: str | None) -> list[dict[str, Any]]:
    """The swap job of each object a done list call finished reading, so rule set web-2 does not plan it again. An object the
    list did not reach, or whose reads ended in a word, is none: it stays to be read. So does one the other account was refused
    while its two checks did not show both accounts signed in (_refused_unshown), since that refusal shows nothing. Empty for
    any other call."""
    call = body["call"]
    if (call.get("lane"), call.get("tool"), prof) != LIST_JOB:
        return []
    reads, rows = accountsource.single_reads(call.get("inputs")), body.get("swaps")
    if not isinstance(rows, list) or len(rows) != len(reads):
        raise GraphError(f"record {name} holds a list of objects and not one answer for each")
    out = []
    for inputs, row in zip(reads, rows, strict=True):
        if not isinstance(row, dict) or row.get("ended") is not None or row.get("error") is not None:
            continue
        if not _refused_unshown(row, name):
            out.append(_done_job({**call, "inputs": inputs}, name, "swap"))
    return out


def _plain_input(value: Any) -> bool:
    """Whether one input value is of a shape a job keeps: text, a whole number, a list of whole numbers, or a step list
    of objects whose keys and values are all text."""
    if isinstance(value, str) or type(value) is int:
        return True
    if not isinstance(value, list):
        return False
    return all(type(p) is int for p in value) or all(
        isinstance(step, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in step.items()) for step in value)


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _field(value: Any, name: str, what: str) -> str | None:
    """A text field as the crawl parser left it: None, or text within the cap that holds no control character."""
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > parse.MAX_FIELD or parse.CONTROL.search(value):
        raise GraphError(f"record {name} holds a page {what} that is not capped, cleaned text")
    return value


def _link(value: Any, name: str, what: str) -> str | None:
    """A link a page holds, kept only on its own origin, as the crawl parser keeps it."""
    text = _field(value, name, what)
    if text is not None and parse._local(text) != text:
        raise GraphError(f"record {name} holds a page {what} that names another place")
    return text


def _items(value: Any, name: str, what: str) -> list[Any]:
    if not isinstance(value, list) or len(value) > parse.MAX_ITEMS:
        raise GraphError(f"record {name} holds page {what} that are not a list of at most {parse.MAX_ITEMS}")
    return value


def normal_path(path: str) -> str:
    """The safe RFC 3986 6.2.2 normalizations: an escaped unreserved character decoded, every other escape in upper case."""

    def one(m: re.Match[str]) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in UNRESERVED else "%" + m.group(1).upper()

    return ESCAPE.sub(one, path)


def _params(path: str) -> list[str]:
    """The query parameter names in a page path, cleaned and capped like every field: names only, never values."""
    query = path.partition("?")[2]
    names = {parse.clean(k) for k, _ in parse_qsl(query, keep_blank_values=True)} if query else set()
    return sorted(n for n in names if n)[: parse.MAX_ITEMS]


def _page(page: Any, target: str, name: str) -> dict[str, Any]:
    """One page record in the graph's form, or GraphError when its shape is not what the crawl parser writes."""
    if not isinstance(page, dict):
        raise GraphError(f"record {name} holds a page that is not a mapping")
    if not isinstance(page.get("target"), str) or canonical_target(page["target"]) != target:
        raise GraphError(f"record {name} holds a page for another target")
    path, status = page.get("path"), page.get("status")
    if not isinstance(path, str) or len(path) > parse.MAX_FIELD or not parse.PATH.fullmatch(path):
        raise GraphError(f"record {name} holds a page whose path is not one absolute printable path")
    if type(status) is not int or not 100 <= status <= 599:
        raise GraphError(f"record {name} holds a page whose status is not an HTTP status")
    truncated = page.get("truncated", False)
    if type(truncated) is not bool:
        raise GraphError(f"record {name} holds a page whose truncated flag is not true or false")
    path = normal_path(path)
    forms = []
    for f in _items(page.get("forms", []), name, "forms"):
        if not isinstance(f, dict) or f.get("method") not in FORM_METHODS:
            raise GraphError(f"record {name} holds a form that is not a mapping with a known method")
        forms.append({"action": _link(f.get("action"), name, "form action"), "method": f["method"], "inputs": [_field(i, name, "form input") for i in _items(f.get("inputs", []), name, "form inputs")]})
    basis = page.get("basis") if isinstance(page.get("basis"), dict) else {}
    return {
        "path": path,
        "status": status,
        **{k: (_link if k == "location" else _field)(page.get(k), name, k) for k in PAGE_TEXT},
        "forms": forms,
        "params": _params(path),
        "scripts": [_link(x, name, "script") for x in _items(page.get("scripts", []), name, "scripts")],
        "truncated": truncated,
        "basis": {k: v for k, v in sorted(basis.items()) if isinstance(k, str) and v in ("observed", "derived", "inferred")},
    }


def build(engagement: str, upto: int | None = None, lanes: tuple[str, ...] | None = ("web",), *,
          kb: Mapping[str, Sequence[str]] | None = None) -> dict[str, Any]:
    """Build the engagement's graph. Raises GraphError rather than build from records it cannot trust.

    With `upto`, only chain entries up to and including that sequence number
    count, so a plan can be checked against the chain as it stood when the
    plan was made. `chain_head` names the last entry counted.

    `lanes` names the lanes whose failed calls go under `failed`: the web lane
    alone by default, as before any other lane was read, and every lane with
    None. Nothing else in the graph depends on it but `skipped`, a note for
    each failed call in those lanes passed over because its profile, as this
    checkout holds it, does not read a null input the call recorded, so a
    later profile change never blocks a plan.

    `kb` is the knowledge base's sink imports, each with the ids of the entries that list it (kb.by_sink). With it the
    graph names the places worth reading in each binary Ghidra exported (_sinks); with None it names none.
    """
    try:
        return _build(engagement, upto, lanes, kb)
    except records.RecordError as exc:
        raise GraphError(str(exc)) from exc


def _scanned(call: dict[str, Any], assets: list[Any], name: str, evidence: str, hosts: dict[str, dict[str, Any]], services: dict[str, dict[str, Any]]) -> None:
    """The host and the services one finished scan's assets show, added to `hosts` and `services` by node ID; `evidence` is
    the hash of the bytes behind them and `name` the run record's, for an error."""
    target = canonical_target(call["target"])
    approved = call.get("resolved_address")
    for asset in assets:
        address, port, protocol = _asset(asset, name)
        # A fact is about the one address the gate approved for this call; an address the output names counts for nothing.
        if not isinstance(approved, str) or _ip(approved) != address:
            raise GraphError(f"record {name} holds an asset for {address}, an address the gate did not approve for this call")
        if not isinstance(asset.get("target"), str) or canonical_target(asset["target"]) != target:
            raise GraphError(f"record {name} holds an asset for another target")
        host_id = f"host:{target}"
        host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
        host["addresses"] = sorted({*host["addresses"], address})
        host["evidence"] = sorted({*host["evidence"], evidence})
        service_id = f"service:{target}@{address}:{port}/{protocol}"
        old = services.get(service_id, {})
        fields = parse.merge_port(old, asset, SERVICE_FIELDS)
        services[service_id] = {
            "id": service_id,
            "kind": "service",
            "host": host_id,
            "address": address,
            "port": port,
            "protocol": protocol,
            **fields,
            "evidence": sorted({*old.get("evidence", []), evidence}),
        }


def _build(engagement: str, upto: int | None, lanes: tuple[str, ...] | None = ("web",), kb: Mapping[str, Sequence[str]] | None = None) -> dict[str, Any]:
    """build's work: records and evidence come through records.py, whose RecordError build turns into a GraphError."""
    head, entries = records.counted(engagement, upto)
    reader = records.open(engagement)
    hosts: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    apps: dict[str, dict[str, Any]] = {}
    pages: dict[str, dict[str, Any]] = {}
    sources: list[str] = []
    # The ai endpoints, MCP servers and agent platforms the ai, mcp and scout lanes' calls found, and the PyRIT runs and
    # canary plants of each ai endpoint, keyed by node ID.
    channels: dict[str, dict[str, dict[str, Any]]] = {field: {} for field in CHANNELS}
    # Every canary plant in chain order, kept or past the bound, for whether a PyRIT run's marker was in place (_plants),
    # by target, port and endpoint id: never by the address, since a name that resolves to two addresses can have its
    # plant approved at one and a run at the other.
    ledger: dict[tuple[str, int, str], dict[str, dict[str, Any]]] = {}
    done: dict[str, dict[str, Any]] = {}
    failed: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    # Ghidra's last export of each binary, by the binary's SHA-256, with the hash of the evidence behind it.
    exports: dict[str, tuple[dict[str, Any], str]] = {}
    # The artifacts brought into the engagement, by SHA-256.
    brought: dict[str, dict[str, Any]] = {}
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") in (artifacts.ADDED, artifacts.DERIVED):
            _artifact_node(entry, brought)
            continue
        if entry.get("kind") == "call" and isinstance(data, dict) and data.get("status") != "done":
            _failed_plant(entry, channels["canary_documents"], ledger)
        if entry.get("kind") == "call" and isinstance(data, dict) and data.get("status") == "failed" and (lanes is None or data.get("lane") in lanes):
            # A job that failed, in a lane asked for: the job, how often and why, so the selector can stop proposing a job
            # that keeps failing. Only the target's doing counts, the causes COUNTED_FAILURES lists, and for a binary those of ARTIFACT_COUNTED_FAILURES: the tool's own exit,
            # output the parser refused, and a scrub flood past the secret cap (secrets_capped). Docker's own exits,
            # Knight's output cap, a kill at Knight's timeout and a harness error do not.
            if "record" not in data:
                # knight run writes a run record for every call it records (run._record_call), so this entry is damaged.
                raise GraphError(f"audit chain entry {entry.get('seq')} records a failed call with no run record, which knight run writes for every call; the chain is damaged or was not written by knight run")
            body = reader.read_record(data)
            cause = body.get("failure")
            if cause not in (ARTIFACT_COUNTED_FAILURES if data.get("lane") == profile.ARTIFACT_LANE else COUNTED_FAILURES):
                continue
            try:
                job = _done_job(body["call"], data["record"], _entry_profile(data, body["call"], data["record"]))
            except _NullUnread as exc:
                skipped.append({"entry": data["record"], "why": UNREAD + exc.why})
                continue
            key = _hash(job)
            old = failed.get(key, {})
            failed[key] = {**job, "failures": old.get("failures", 0) + 1, "causes": sorted({*old.get("causes", []), cause})}
            continue
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done":
            continue
        body = reader.read_record(data)
        name = data["record"]
        prof = _entry_profile(data, body["call"], name)
        job = _done_job(body["call"], name, prof)
        done[_hash(job)] = job
        for read in _reads_done(body, name, prof):
            done[_hash(read)] = read
        if body.get("pages") is not None:
            _web(reader, body, job, name, hosts, apps, pages)
            if body["pages"]:
                sources.append(data["record_sha256"])
        for field in CHANNELS:
            if body.get(field) is not None and _channel(reader, body, job, name, field, hosts, channels[field], entry, ledger):
                sources.append(data["record_sha256"])
        if kb is not None and body.get("re_functions") is not None:
            exports[_exported(body, job, name)] = (body["re_functions"][0], reader.evidence_digest(body, name))
            sources.append(data["record_sha256"])
        assets = body.get("assets")
        if assets is None:
            continue
        if not isinstance(assets, list):
            raise GraphError(f"record {name} holds assets that are not a list")
        if not assets:
            continue
        evidence = reader.evidence_digest(body, name)
        sources.append(data["record_sha256"])
        _scanned(body["call"], assets, name, evidence, hosts, services)

    ordered = sorted(services.values(), key=lambda s: (s["host"], s["address"], s["protocol"], s["port"]))
    edges = []
    for s in ordered:
        edges.append({"from": s["host"], "to": s["id"], "kind": "exposes", "evidence": s["evidence"]})
        if s["state"] == "open":
            edges.append({"from": VANTAGE, "to": s["id"], "kind": "reaches", "evidence": s["evidence"]})
    web = sorted(apps.values(), key=lambda a: (a["host"], a["address"], a["port"], a["scheme"]))
    for a in web:
        a["technologies"] = _technologies([p for p in pages.values() if p["web_app"] == a["id"]])
        edges.append({"from": a["host"], "to": a["id"], "kind": "exposes", "evidence": a["evidence"]})
        edges.append({"from": VANTAGE, "to": a["id"], "kind": "reaches", "evidence": a["evidence"]})
        service = f"service:{a['host'][len('host:'):]}@{a['address']}:{a['port']}/tcp"
        if service in services:
            # The crawl spoke HTTP to a port a scan saw; both observations stand behind the edge.
            edges.append({"from": service, "to": a["id"], "kind": "serves", "evidence": sorted({*services[service]["evidence"], *a["evidence"]})})
    paged = sorted(pages.values(), key=lambda p: (p["web_app"], p["path"]))
    for p in paged:
        edges.append({"from": p["web_app"], "to": p["id"], "kind": "contains", "evidence": p["evidence"]})
    # The ai endpoints, then the MCP servers, then the agent platforms, then the PyRIT runs and canary plants, each after
    # every node and edge a chain of scans and crawls alone gives, so such a chain builds the graph it built before they
    # were read. The runs and plants are facts about an endpoint, which nothing exposes or reaches, so no edge names them.
    for n in channels["canary_documents"].values():
        _plant_bound(n)
    _join_workflows(channels["workflows"], channels["api_endpoints"])
    found = [n for field in CHANNELS
             for n in sorted(channels[field].values(), key=_workflow_order if field == "workflows" else _channel_order)]
    reached = [n for n in found if n["kind"] not in (*FACT_KINDS, *CANDIDATE_KINDS, *WORKFLOW_KINDS)]
    for n in reached:
        if n["kind"] == "ai_endpoint":
            n["probes"] = [{"probe": probe, **counts} for probe, counts in sorted(n["probes"].items())]
        edges.append({"from": n["host"], "to": n["id"], "kind": "exposes", "evidence": n["evidence"]})
        edges.append({"from": VANTAGE, "to": n["id"], "kind": "reaches", "evidence": n["evidence"]})
    nodes = ([{"id": VANTAGE, "kind": "vantage"}] if services or web or reached else []) + [hosts[k] for k in sorted(hosts)] + ordered + web + paged + found + [brought[k] for k in sorted(brought)]
    # The places worth reading in each binary come last, so a chain with no export builds the graph it built before.
    for artifact in sorted(exports):
        places, flows = _sinks(artifact, *exports[artifact], kb or {})
        nodes, edges = nodes + places, edges + flows
    facts = {"nodes": nodes, "edges": edges}
    bare = {k: [{f: v for f, v in item.items() if f != "evidence"} for item in items] for k, items in facts.items()}
    done_jobs = [done[k] for k in sorted(done, key=lambda k: (_about(done[k]), done[k]["lane"], done[k]["tool"], done[k].get("profile", ""), k))]
    failed_jobs = [failed[k] for k in sorted(failed, key=lambda k: (_about(failed[k]), failed[k]["lane"], failed[k]["tool"], failed[k].get("profile", ""), json.dumps(failed[k]["inputs"], sort_keys=True)))]
    return {
        "engagement": engagement,
        "sha256": _hash(facts),
        "facts_sha256": _hash(bare),
        "done_sha256": _hash(done_jobs),
        "failed_sha256": _hash(failed_jobs),
        **facts,
        "done": done_jobs,
        "failed": failed_jobs,
        "sources": sorted(sources),
        "skipped": skipped,
        "chain_head": head,
    }


def _exported(body: dict[str, Any], job: dict[str, Any], name: str) -> str:
    """The binary a finished call's Ghidra export describes, by its SHA-256, once the record is lane re's own, names the
    call's artifact as knight run does (commit.subject), holds to its parser's declaration again and is of the artifact
    the gate judged and of the action the call asked for. The words quote nothing the record holds."""
    if (job["lane"], job["tool"]) != (profile.ARTIFACT_LANE, "ghidra"):
        raise GraphError(f"record {name} holds re_functions from a call of another lane or tool; only lane re with ghidra writes them")
    found = body["re_functions"] if isinstance(body["re_functions"], list) else []
    if any(not isinstance(r, dict) or r.get("artifact") != job["artifact"] for r in found):
        raise GraphError(f"record {name} holds re_functions for another artifact")
    kept = [{k: v for k, v in r.items() if k != "artifact"} for r in found]
    try:
        parse.ghidra_check(kept, job["artifact"], job["inputs"].get("action"))
        parsers.check_records("ghidra_json_v1", kept)
    except (parse.ParseError, parsers.FieldError):
        # The parser's reason can quote a key the record holds, so the refusal names the parser alone.
        raise GraphError(f"record {name} holds re_functions that ghidra_json_v1 does not write for the call's artifact") from None
    return str(job["artifact"])


def _sink_id(artifact: str, segment: int, offset: int) -> str:
    """The node ID of one place of one binary: a hash of the binary's hash and the address, so no text of it shapes an ID."""
    return "sink:" + hashlib.sha256(f"{artifact}:{segment:x}:{offset:x}".encode()).hexdigest()[:24]


def _sinks(artifact: str, export: dict[str, Any], evidence: str, kb: Mapping[str, Sequence[str]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The places worth reading in one binary, and the calls between them: its sink_stage node, then at most
    MAX_SINK_CANDIDATES sink_candidate nodes in rank order, then one flows_to edge for each kept place that calls another.

    A function is a place when it calls an import of `kb`. The rank is by the most entries matched, then the most call
    sites of those imports, then the lowest address, so one export always gives one order. An import's name is read here
    to look it up, and stays here: no node and no edge holds it."""
    found = []
    for fn in export["functions"]:
        known = [one for one in fn["imports"] if one["name"] in kb]
        if known:
            found.append((sorted({i for one in known for i in kb[one["name"]]}), sum(one["calls"] for one in known), fn))
    found.sort(key=lambda each: (-len(each[0]), -each[1], each[2]["segment"], each[2]["offset"]))
    kept = {(fn["segment"], fn["offset"]): _sink_id(artifact, fn["segment"], fn["offset"]) for _ids, _calls, fn in found[:MAX_SINK_CANDIDATES]}
    nodes: list[dict[str, Any]] = [{"id": f"sinks:{artifact}", "kind": "sink_stage", "artifact": artifact, "functions": len(export["functions"]), "kept": len(kept),
                                    "capped": len(found) - len(kept), "functions_dropped": export["functions_dropped"],
                                    "names_dropped": sum(fn["imports_dropped"] for fn in export["functions"]),
                                    "callers_dropped": sum(fn["callers_dropped"] for fn in export["functions"]),
                                    # Whether the look was whole, and how much code stands in no function.
                                    "analysis": export["analysis"], "code_bytes": export["code_bytes"], "code_unread": export["code_unread"],
                                    "error_marks": export["error_marks"], "import_lines": export["import_lines"],
                                    "evidence": [evidence]}]
    edges = []
    for rank, (ids, calls, fn) in enumerate(found[:MAX_SINK_CANDIDATES], start=1):
        place = kept[fn["segment"], fn["offset"]]
        nodes.append({"id": place, "kind": "sink_candidate", "artifact": artifact, "segment": fn["segment"], "address": f"0x{fn['offset']:x}", "kb_ids": ids,
                      "calls": calls, "rank": rank, "evidence": [evidence]})
        edges += [{"from": kept[segment, offset], "to": place, "kind": "flows_to", "evidence": [evidence]}
                  for segment, offset in fn["callers"] if (segment, offset) in kept]
    return nodes, edges


# How a call ends that did not finish. A refused or halted one counts only when it names the plan it came from, so its words
# are a rule's own and never what a person typed.
UNFINISHED = ("failed", "refused", "halted")


def unfinished(engagement: str, upto: int | None = None) -> list[dict[str, Any]]:
    """Every job a call tried and did not finish, once each, by lane, tool, profile, target and inputs, with no count and no cause:
    read from the chain's own call entries up to and including `upto` and the records they name. A job another call finished
    stays in it, and stands in `done` too, where no rule plans it again.

    A rule may read it to stop waiting for a job, never to stop planning one (rules/all_1.py `_in_turn`): what counts against
    a job is `failed`, the target's doing alone. A record that does not check out is a GraphError, as in build. A call whose
    words name no job, such as one refused for its target or for an input no profile takes, is passed over. So is a call `knight
    reconcile` closed as abandoned: its entry holds neither its inputs nor a record, so nothing says which job it was."""
    found: dict[str, dict[str, Any]] = {}
    try:
        _, entries = records.counted(engagement, upto)
        reader = records.open(engagement)
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") not in UNFINISHED:
                continue
            if data["status"] != "failed" and (data.get("plan") is None or "record" not in data):
                continue
            body = reader.read_record(data)
            try:
                job = _done_job(body["call"], data["record"], _entry_profile(data, body["call"], data["record"]))
            except GraphError:
                continue
            found[_hash(job)] = job
    except records.RecordError as exc:
        raise GraphError(str(exc)) from exc
    return [found[k] for k in sorted(found, key=lambda k: (found[k]["target"], found[k]["lane"], found[k]["tool"], found[k].get("profile", ""), k))]


def _technologies(app_pages: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What the Server and X-Powered-By headers of an app's pages name, once each, sorted, at most MAX_TECHNOLOGIES."""
    seen = {(header, p[field]) for p in app_pages for field, header in TECH_HEADERS.items() if p.get(field)}
    return [{"header": h, "value": v, "basis": "inferred"} for h, v in sorted(seen)[:MAX_TECHNOLOGIES]]


def _web(reader: records.Reader, body: dict[str, Any], job: dict[str, Any], name: str, hosts: dict[str, Any], apps: dict[str, Any], pages: dict[str, Any]) -> None:
    """A finished crawl's pages as a web app node and page nodes. Raises GraphError on any record it cannot trust."""
    found = body["pages"]
    if not isinstance(found, list) or len(found) > parse.MAX_PAGES:
        raise GraphError(f"record {name} holds pages that are not a list of at most {parse.MAX_PAGES}")
    if not found:
        return
    if job["lane"] != "web":
        raise GraphError(f"record {name} holds pages from the {job['lane']} lane; only the web lane crawls")
    where = origin(job["inputs"])
    if where is None:
        raise GraphError(f"record {name} is a crawl whose inputs name no scheme from {list(SCHEMES)} and port")
    evidence = reader.evidence_digest(body, name)
    approved = body["call"].get("resolved_address")
    address = _ip(approved) if isinstance(approved, str) else None
    if address is None:
        raise GraphError(f"record {name} holds pages but no address the gate approved for the crawl")
    scheme, port = where
    target = job["target"]
    host_id = f"host:{target}"
    host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
    host["addresses"] = sorted({*host["addresses"], address})
    host["evidence"] = sorted({*host["evidence"], evidence})
    app_id = f"web:{target}@{address}:{port}/{scheme}"
    app = apps.setdefault(app_id, {"id": app_id, "kind": "web_app", "host": host_id, "address": address, "port": port, "scheme": scheme, "pages_not_kept": 0, "evidence": []})
    app["evidence"] = sorted({*app["evidence"], evidence})
    kept = sum(1 for p in pages.values() if p["web_app"] == app_id)
    for item in found:
        page = _page(item, target, name)
        # The path is the target's text, so the ID holds its hash: 128 bits, no collision a target can search for.
        page_id = f"page:{app_id}#{hashlib.sha256(page['path'].encode()).hexdigest()[:32]}"
        if page_id not in pages:
            if kept >= MAX_APP_PAGES:
                app["pages_not_kept"] += 1
                continue
            kept += 1
        old = pages.get(page_id, {})
        pages[page_id] = {"id": page_id, "kind": "page", "web_app": app_id, **page, "evidence": sorted({*old.get("evidence", []), evidence})}


def _channel_order(n: dict[str, Any]) -> tuple[str, str, int, str, str, str, str]:
    """By origin, then a platform's id; an origin's api_map node, then its candidates by template and method."""
    return n["host"], n["address"], n["port"], n.get("scheme", ""), n.get("platform", ""), n.get("path_template", ""), n.get("method") or ""


def _workflow_order(n: dict[str, Any]) -> tuple[str, str, int, str, str, int, str, str]:
    """By origin, then map; a map's node, then its steps by index, template and method."""
    return (n["host"], n["address"], n["port"], n["scheme"], n.get("workflow", n["id"]), n.get("step", 0),
            n.get("path_template", ""), n.get("method") or "")


def _channel(reader: records.Reader, body: dict[str, Any], job: dict[str, Any], name: str, field: str, hosts: dict[str, Any],
             nodes: dict[str, Any], entry: dict[str, Any], ledger: dict[tuple[str, int, str], dict[str, dict[str, Any]]]) -> bool:
    """A finished ai, mcp or scout call's records as its node, or an api-map call's as its candidates, or False when the
    field holds none. Raises GraphError on any record it cannot trust, in fixed words that quote nothing the records
    hold. `entry` is the call's chain entry and `ledger` every canary plant so far, which only a PyRIT or canary-plant
    call reads."""
    found = body[field]
    lane, tool, parser = CHANNELS[field]
    if not isinstance(found, list):
        raise GraphError(f"record {name} holds {field} that are not a list")
    if not found:
        return False
    if (job["lane"], job["tool"]) != (lane, tool):
        raise GraphError(f"record {name} holds {field} from a call of another lane or tool; only lane {lane} with {tool} writes them")
    if field == "api_endpoints" and len(found) > parse.MAX_API_ENDPOINTS:
        raise GraphError(f"record {name} holds more than {parse.MAX_API_ENDPOINTS} {field}, which one run never writes")
    if field == "workflows" and len(found) > parse.MAX_WORKFLOW_STEPS + parse.MAX_WORKFLOW_REQUESTS:
        raise GraphError(f"record {name} holds more {field} than one run of workflow_v1 writes")
    call = body["call"]
    # knight run names every record for the call's target (run.py), so a record naming any other is not this call's.
    if any(not isinstance(r, dict) or r.get("target") != call["target"] for r in found):
        raise GraphError(f"record {name} holds {field} for another target")
    # knight run names every canary-plant record for the endpoint and canary entry the harness set on the call (run.py).
    named = ("target", "endpoint", "canary") if field == "canary_documents" else ("target",)
    if field == "canary_documents" and any(r.get("endpoint") != call.get("ai_endpoint") or r.get("canary") != call.get("canary") for r in found):
        raise GraphError(f"record {name} holds {field} of another endpoint or canary entry than its call's")
    kept = [{k: v for k, v in r.items() if k not in named} for r in found]
    try:
        parsers.check_records(parser, kept)
    except parsers.FieldError:
        # The parser's reason can quote a key the record holds, so the refusal names the parser alone.
        raise GraphError(f"record {name} holds {field} that {parser} does not write") from None
    # A map reads one origin, named as a crawl's is, the profile's defaults included (naming.origin).
    read = origin(job["inputs"]) if field in ("api_endpoints", "workflows") else None
    if field in ("api_endpoints", "workflows") and read is None:
        raise GraphError(f"record {name} holds {field} from a call that names no scheme from {list(SCHEMES)} and port")
    port = read[1] if read is not None else job["inputs"].get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise GraphError(f"record {name} holds {field} from a call whose inputs name no port")
    evidence = reader.evidence_digest(body, name)
    approved = call.get("resolved_address")
    address = _ip(approved) if isinstance(approved, str) else None
    if address is None:
        raise GraphError(f"record {name} holds {field} but no address the gate approved for the call")
    target = job["target"]
    host_id = f"host:{target}"
    host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
    host["addresses"] = sorted({*host["addresses"], address})
    host["evidence"] = sorted({*host["evidence"], evidence})
    where = {"host": host_id, "address": address, "port": port}
    if field == "probes":
        _endpoint(kept, call, job, name, where, evidence, nodes)
    elif field == "inventory":
        _server(kept, job, name, where, evidence, nodes)
    elif field == "platforms":
        _platforms(kept, body, job, name, where, evidence, nodes)
    elif field == "workflows" and read is not None:
        _workflows(kept, call, job, name, where, read[0], evidence, nodes)
    elif read is not None:
        _api_endpoints(kept, job, name, where, read[0], evidence, nodes)
    else:
        # The ai endpoint node's ID, and the ledger key the plants are kept under: the target, the port and the scope
        # entry the harness sent the call to.
        at = (f"ai:{target}@{address}:{port}", (target, port, _ai_sent(body, name, field, port)))
        step = _step(entry, body, name, field)
        if field == "pyrit_turns":
            _runs(kept, job, name, where, evidence, nodes, at, step, ledger)
        else:
            _plants(kept, job, name, where, evidence, nodes, at, step, ledger)
    return True


def _ai_sent(body: dict[str, Any], name: str, field: str, asked: int) -> str:
    """The ai_endpoints id a PyRIT or canary-plant call's records were sent to, as findings._ai_origin reads it from the
    run record: an http origin on the port the call's input asked for (`asked`) and its guard opened, a path, and the
    endpoint id the harness set on the call. The path is not kept, so only its type is checked here."""
    sent = body.get("origin")
    call = body["call"]
    port = sent.get("port") if isinstance(sent, dict) else None
    if (not isinstance(sent, dict) or set(sent) != {"scheme", "port", "path", "endpoint"} or sent["scheme"] != "http"
            or type(port) is not int or port != asked or type(call.get("egress_port")) is not int or port != call["egress_port"]
            or not isinstance(sent["path"], str) or not sent["path"].startswith("/")
            or not isinstance(sent["endpoint"], str) or not sent["endpoint"] or sent["endpoint"] != call.get("ai_endpoint")):
        raise GraphError(f"record {name} holds {field} sent to another AI endpoint than its call names, or does not say which")
    return sent["endpoint"]


def _step(entry: dict[str, Any], body: dict[str, Any], name: str, field: str) -> tuple[str, int, int]:
    """A finished call's id, the chain entry it started at and the entry of its outcome. A call knight run recorded names
    its id on its entry and in its record alike, and the start entry before its outcome; a call with no start entry
    started at its outcome's."""
    data, seq = entry["data"], entry.get("seq")
    call_id, start = data.get("call_id"), data.get("start_entry", None)
    if not isinstance(call_id, str) or not CALL_ID.fullmatch(call_id) or body.get("call_id") != call_id:
        raise GraphError(f"record {name} holds {field} from a call whose chain entry names no call id of the shape knight run makes, or not its record's")
    if type(seq) is not int or (start is not None and (type(start) is not int or not 0 <= start < seq)):
        raise GraphError(f"record {name} holds {field} from a call whose start is not an earlier chain entry")
    return call_id, seq if start is None else start, seq


def _runs(kept: list[dict[str, Any]], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str, nodes: dict[str, Any],
          at: tuple[str, tuple[str, int, str]], step: tuple[str, int, int], ledger: dict[tuple[str, int, str], dict[str, dict[str, Any]]]) -> None:
    """A PyRIT call's conversations as one run row of its endpoint's pyrit_runs node: the call's id, attack word,
    objective id and turns asked from its inputs as its profile reads them, the outcome word and the replies of its
    result conversation (a pruned branch is a backtrack the attack left, so it decides neither), `planted` when a reply marker hash of any conversation is the marker hash of a plant in place when the call started,
    and `unsure` when the run is not planted and any conversation counted a marker of the canary's shape: one that is
    not the plant's, or a list of marker hashes as full as the parser keeps it (parse.PYRIT_MARKERS) without the plant's,
    since its count is above 0 too. Past MAX_ENDPOINT_RUNS a run is counted and not kept."""
    try:
        values = profile.load(job["lane"], job["tool"], catalog_profile=job.get("profile")).values(job["inputs"])
    except profile.ProfileError:
        raise GraphError(f"record {name} holds pyrit_turns from a call whose inputs its profile, as this checkout holds it, does not read") from None
    attack, objective, turns = values.get("attack"), values.get("objective"), values.get("max_turns")
    if attack not in parse.PYRIT_ATTACKS or not isinstance(objective, str) or not profile.OBJECTIVE_ID.fullmatch(objective) or type(turns) is not int:
        raise GraphError(f"record {name} holds pyrit_turns from a call whose inputs its profile, as this checkout holds it, does not read")
    if any(r["record"] != attack for r in kept):
        raise GraphError(f"record {name} holds pyrit_turns of another attack than its call asked for")
    # The run loop held every conversation to the call's objective text (parse.pyrit_check); the graph cannot read that
    # text, so a record whose conversations are of more than one objective is the one it can tell is not the call's.
    if len({r["objective_sha256"] for r in kept}) != 1:
        raise GraphError(f"record {name} holds pyrit_turns of more than one objective")
    states = {r["state"] for r in kept}
    replies = [r["replies"] for r in kept]
    if not states <= set(parse.PYRIT_OUTCOMES) or not all(type(n) is int and n >= 0 for n in replies):
        raise GraphError(f"record {name} holds pyrit_turns whose outcome or reply count pyrit_attack_v1 does not write")
    result = [r for r in kept if r["branch"] == "result"]
    if len(result) != 1:
        raise GraphError(f"record {name} holds pyrit_turns that are not one result conversation and its pruned branches, as pyrit_attack_v1 writes them")
    call_id, start, _ = step
    held = {p["marker_sha256"] for p in ledger.get(at[1], {}).values() if p["seq"] < start and (p["removed"] is None or p["removed"] > start)}
    node_id = f"pyrit:{job['target']}@{where['address']}:{where['port']}"
    node = nodes.setdefault(node_id, {"id": node_id, "kind": "pyrit_runs", **where, "endpoint": at[0], "runs": [], "runs_not_kept": 0, "evidence": []})
    node["evidence"] = sorted({*node["evidence"], evidence})
    if len(node["runs"]) >= MAX_ENDPOINT_RUNS:
        node["runs_not_kept"] += 1
        return
    planted = any(h in held for r in kept for h in r["hit_hashes"])
    node["runs"].append({
        "call_id": call_id, "attack": attack, "objective": objective, "max_turns": turns,
        "outcome": result[0]["state"], "replies": result[0]["replies"],
        "planted": planted,
        # A reply marker of the canary's shape that is not the plant's ends the attack, so the judge cannot read the run
        # as no hit (verify/ai.py _planted); a full marker hash list without the plant's counts its markers too.
        "unsure": not planted and any(r["canary_markers"] > 0 for r in kept),
    })


def _plants(kept: list[dict[str, Any]], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str, nodes: dict[str, Any],
            at: tuple[str, tuple[str, int, str]], step: tuple[str, int, int], ledger: dict[tuple[str, int, str], dict[str, dict[str, Any]]]) -> None:
    """A canary-plant call's one record as a plant row of its endpoint's canary_plants node, or as the removal of the
    plant whose document it names. Only a status word that says the op took effect (parse.CANARY_PLANT_DONE) counts; a
    remove of a document no plant at this endpoint wrote changes nothing. Every plant stands in the ledger, so a run can
    read it as in place, and its row is held to MAX_ENDPOINT_PLANTS by _plant_bound once the chain is read."""
    if len(kept) != 1:
        raise GraphError(f"record {name} holds canary_documents that are not one record")
    (r,) = kept
    op = r["record"]
    if op not in parse.CANARY_PLANT_OPS or op != job.get("profile") or job["inputs"].get("op", op) != op:
        raise GraphError(f"record {name} holds canary_documents of another op than its call's profile")
    call_id, _, seq = step
    node_id = f"canary:{job['target']}@{where['address']}:{where['port']}"
    node = nodes.setdefault(node_id, {"id": node_id, "kind": "canary_plants", **where, "endpoint": at[0], "plants": [], "plants_not_kept": 0, "evidence": []})
    node["evidence"] = sorted({*node["evidence"], evidence})
    if r["state"] not in parse.CANARY_PLANT_DONE[op]:
        return
    plants = ledger.setdefault(at[1], {})
    document = r["document"]
    if op == "remove":
        # Only a remove the tool answered removed takes the plant out. A 404 or a 410 (gone) says only that the target
        # did not show the document, so the row says gone and the marker stays in the ledger (report.Plant).
        plant = plants.get(document)
        if plant is not None and plant["removed"] is None:
            if r["state"] == "removed":
                plant["removed"] = seq
            plant["row"]["state"] = "removed" if r["state"] == "removed" else PLANT_GONE
        return
    marker = r["marker_sha256"]
    if document in plants or not isinstance(marker, str) or not re.fullmatch(r"[0-9a-f]{64}", marker):
        raise GraphError(f"record {name} holds a canary plant of a document an earlier plant wrote, or no marker hash")
    _plant_row(node, plants, document, call_id, marker, "planted", seq)


def _plant_row(node: dict[str, Any], plants: dict[str, dict[str, Any]], document: str, call_id: str, marker: str | None, state: str, seq: int) -> None:
    """A plant's row on its endpoint's canary_plants node and its ledger entry. Every row is kept while the chain is
    read, so a later remove can mark it; _plant_bound holds the node to its bound once the whole chain is read."""
    row = {"call_id": call_id, "marker_sha256": marker, "state": state}
    node["plants"].append(row)
    plants[document] = {"seq": seq, "marker_sha256": marker, "removed": None, "row": row}


def _plant_bound(node: dict[str, Any]) -> None:
    """A canary_plants node held to its bound: its first MAX_ENDPOINT_PLANTS rows in chain order, and every later row
    whose plant is still in place (planted, failed or gone) whatever the bound, so a rule sees each plant it may have to
    take out. A later row whose plant a remove took out is counted in plants_not_kept and not kept. The rows past the
    bound are Knight's own plant calls, one each, never a target's."""
    kept = [r for i, r in enumerate(node["plants"]) if i < MAX_ENDPOINT_PLANTS or r["state"] != "removed"]
    node["plants_not_kept"] = len(node["plants"]) - len(kept)
    node["plants"] = kept


def _failed_plant(entry: dict[str, Any], nodes: dict[str, Any], ledger: dict[tuple[str, int, str], dict[str, dict[str, Any]]]) -> None:
    """A canary-plant plant call that started and did not finish done, as a plant row of the word PLANT_FAILED: it may
    have written its document before it failed (run.started_plant counts it the same way). It is read from its chain
    entry alone, the pairing field knight run gives only a plant that started (`plants`: the document, canary entry,
    endpoint and port, and the marker's SHA-256 once a record held one), so a record that holds no plant line counts
    too. Any other entry changes nothing; one of this kind knight run does not write raises GraphError in fixed words."""
    data, seq = entry["data"], entry.get("seq")
    if (data.get("lane"), data.get("tool"), data.get("profile")) != ("ai", "canary-plant", "plant") or "plants" not in data:
        return
    pairing, start, call_id = data["plants"], data.get("start_entry"), data.get("call_id")
    target, approved = data.get("target"), data.get("resolved_address")
    address = _ip(approved) if isinstance(approved, str) else None
    marker = pairing.get("marker_sha256") if isinstance(pairing, dict) else None
    if (not isinstance(pairing, dict) or set(pairing) != {"document", "canary", "endpoint", "port", "marker_sha256"}
            or not isinstance(pairing["document"], str) or not pairing["document"] or not isinstance(pairing["endpoint"], str) or not pairing["endpoint"]
            or type(pairing["port"]) is not int or not 1 <= pairing["port"] <= 65535
            or (marker is not None and (not isinstance(marker, str) or not re.fullmatch(r"[0-9a-f]{64}", marker)))
            or type(seq) is not int or type(start) is not int or not 0 <= start < seq
            or not isinstance(call_id, str) or not CALL_ID.fullmatch(call_id) or not isinstance(target, str) or address is None):
        raise GraphError(f"audit chain entry {seq} records a canary plant that started and did not finish in a shape knight run does not write")
    target, port = canonical_target(target), pairing["port"]
    plants = ledger.setdefault((target, port, pairing["endpoint"]), {})
    if pairing["document"] in plants:
        raise GraphError(f"audit chain entry {seq} records a canary plant that started of a document an earlier plant wrote")
    node_id = f"canary:{target}@{address}:{port}"
    node = nodes.setdefault(node_id, {"id": node_id, "kind": "canary_plants", "host": f"host:{target}", "address": address, "port": port,
                                      "endpoint": f"ai:{target}@{address}:{port}", "plants": [], "plants_not_kept": 0, "evidence": []})
    _plant_row(node, plants, pairing["document"], call_id, marker, PLANT_FAILED, seq)


def _profile_modules(held: profile.Profile | None) -> tuple[str, ...]:
    """The modules the probes input of a call's profile file lists, or none when no file was read or its probes input
    is no enum."""
    spec = held.data["inputs"].get("probes") if held is not None else None
    return tuple(spec["values"]) if isinstance(spec, dict) and spec.get("type") == "enum" else ()


def _endpoint(kept: list[dict[str, Any]], call: dict[str, Any], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str,
              nodes: dict[str, Any]) -> None:
    """A garak call's probes as its ai endpoint: each probe's name, one garak_report_v1 keeps (parse.garak_probe_known,
    so its class is one the pinned garak runs for its module), of the module the call asked for, a module the probes
    input of the call's own profile file lists, and its counts. A call whose profile names no
    profile file this checkout reads holds no module. A later observation of a probe replaces the earlier one; past MAX_ENDPOINT_PROBES a new
    probe is counted and not kept. The node holds the probes by name until the build sorts them.

    A call one of whose prompts got no reply (`no_reply`) and that has no hit is no word on the model, and the rule sets sum
    the probes of a module, so one silent probe among fifteen would still read as a refuted module. Every probe of such a
    call keeps 0 attempts, which those rules read as undetermined, and takes no place of an earlier row with a hit. A call
    with a hit keeps its counts: the hit stands."""
    asked = job["inputs"].get("probes")
    held_to = call.get("profile")
    held: profile.Profile | None = None
    if asked is None:
        # The call named no module, so it ran the profile's default one; a call that names no profile ran the tool's
        # default profile, which is loaded here only.
        try:
            held = profile.load(job["lane"], job["tool"], catalog_profile=held_to or None)
            asked = held.values(job["inputs"]).get("probes")
        except profile.ProfileError as exc:
            raise GraphError(f"record {name} holds probes from a call whose inputs its profile, as this checkout holds it, does not read") from exc
    node_id = f"ai:{job['target']}@{where['address']}:{where['port']}"
    node = nodes.setdefault(node_id, {"id": node_id, "kind": "ai_endpoint", **where, "probes": {}, "probes_not_kept": 0, "evidence": []})
    node["evidence"] = sorted({*node["evidence"], evidence})
    # The modules come only from the profile file the call names; the load above is reused when it read that file.
    if not (isinstance(held_to, str) and held_to):
        held = None
    elif held is None:
        try:
            held = profile.load(job["lane"], job["tool"], catalog_profile=held_to)
        except profile.ProfileError:
            held = None
    modules = _profile_modules(held)
    silent = any(r.get("no_reply") for r in kept) and not any(r["hits"] for r in kept)
    for r in kept:
        probe = r["probe"]
        if asked not in parse.GARAK_MODULES or asked not in modules or not parse.garak_probe_known(probe) or probe.partition(".")[0] != asked:
            raise GraphError(f"record {name} holds a probe that is not of the garak module the call asked for")
        counts = {k: r[k] for k in PROBE_COUNTS}
        if not all(type(v) is int and v >= 0 for v in counts.values()):
            raise GraphError(f"record {name} holds a probe whose counts are not whole numbers")
        if silent:
            if node["probes"].get(probe, {}).get("hits"):
                continue
            counts["attempts"] = 0
        if probe not in node["probes"] and len(node["probes"]) >= MAX_ENDPOINT_PROBES:
            node["probes_not_kept"] += 1
            continue
        node["probes"][probe] = counts


def _server(kept: list[dict[str, Any]], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str, nodes: dict[str, Any]) -> None:
    """An inspect call's inventory as its MCP server: how many tools it lists, the closed signal words its tools raise
    and the error word inspect gave, from the one server the wrapper names by the approved address and the call's port.
    No tool name, description, schema or hash of any of them is kept."""
    servers = [r for r in kept if r["record"] == "server"]
    tools = [r for r in kept if r["record"] == "tool"]
    if len(servers) != 1 or len(servers) + len(tools) != len(kept) or any(r["server"] != 0 for r in kept):
        raise GraphError(f"record {name} holds an inventory that is not one server and its own tools")
    (server,) = servers
    try:
        read_from = _ip(server["host"]) if isinstance(server["host"], str) else None
    except GraphError:
        read_from = None
    if read_from != where["address"] or server["port"] != where["port"]:
        raise GraphError(f"record {name} holds a server read from an address or port the gate did not approve for the call")
    error = server["error"]
    if error is not None and error not in parse.SCAN_ERRORS:
        raise GraphError(f"record {name} holds a server error that is not one of the words agent_scan_inspect_v1 writes")
    if (server["tools"] is not None) if error is not None else (server["tools"] != len(tools)):
        raise GraphError(f"record {name} holds a tool count its tool records do not hold")
    raised: set[str] = set()
    for t in tools:
        if not isinstance(t["signals"], list) or not set(t["signals"]) <= set(parse.SIGNALS):
            raise GraphError(f"record {name} holds a tool signal that is not one of the words agent_scan_inspect_v1 writes")
        raised |= set(t["signals"])
    node_id = f"mcp:{job['target']}@{where['address']}:{where['port']}"
    old = nodes.get(node_id, {})
    nodes[node_id] = {
        "id": node_id, "kind": "mcp_server", **where, "tools": len(tools), "signals": [s for s in parse.SIGNALS if s in raised], "error": error,
        "evidence": sorted({*old.get("evidence", []), evidence}),
    }


def _platforms(kept: list[dict[str, Any]], body: dict[str, Any], job: dict[str, Any], name: str, where: dict[str, Any], evidence: str,
               nodes: dict[str, Any]) -> None:
    """A fingerprint call's platforms as agent platform nodes, one for each platform of Knight's own table it named:
    the scheme and port the run record says the call used, the version as a dotted number or none, and the auth value.
    A later observation of a platform at the same origin replaces the earlier one."""
    read = body.get("origin")
    scheme = read.get("scheme") if isinstance(read, dict) else None
    if (not isinstance(read, dict) or scheme not in SCHEMES or type(read.get("port")) is not int or read["port"] != where["port"]
            or job["inputs"].get("scheme", scheme) != scheme):
        raise GraphError(f"record {name} holds platforms read from another scheme or port than the call names")
    table = [p.id for p in parse.AGENT_PLATFORMS]
    for r in kept:
        platform, version, auth = r["platform"], r["version"], r["auth_required"]
        if platform not in table:
            raise GraphError(f"record {name} holds a platform that is not in Knight's own table")
        if version is not None and (len(version) > parse.AGENT_VERSION or not parse.AGENT_VERSION_TEXT.fullmatch(version)):
            raise GraphError(f"record {name} holds a platform version that is not a dotted number")
        if auth not in AUTH_VALUES:
            raise GraphError(f"record {name} holds an auth value agent_platform_v1 does not write")
        node_id = f"platform:{job['target']}@{where['address']}:{where['port']}/{scheme}#{platform}"
        old = nodes.get(node_id, {})
        nodes[node_id] = {
            "id": node_id, "kind": "agent_platform", **where, "scheme": scheme, "platform": platform, "version": version, "auth_required": auth,
            "evidence": sorted({*old.get("evidence", []), evidence}),
        }


def _api_endpoints(kept: list[dict[str, Any]], job: dict[str, Any], name: str, where: dict[str, Any], scheme: str, evidence: str,
                   nodes: dict[str, Any]) -> None:
    """A map call's candidates as api_endpoint nodes, one for each method and path template at the origin (the call's
    target, the approved address, the port and the scheme), under the origin's api_map node, which counts the
    candidates past MAX_ORIGIN_API_ENDPOINTS. A candidate seen again gains the new places it was seen (a script's path,
    digest and offset, or the page a browser had open), at most MAX_ENDPOINT_SOURCES, the way it was seen in its sorted
    `via`, a basis word that says more (observed over inferred), a browser candidate's header names, at most
    parse.MAX_HEADER_NAMES, and body words, and the evidence hash; nothing it held is replaced."""
    at = f"{job['target']}@{where['address']}:{where['port']}/{scheme}"
    map_id = f"api-map:{at}"
    held = nodes.setdefault(map_id, {"id": map_id, "kind": "api_map", **where, "scheme": scheme, "endpoints_not_kept": 0, "evidence": []})
    held["evidence"] = sorted({*held["evidence"], evidence})
    count = sum(1 for n in nodes.values() if n.get("api_map") == map_id)
    for r in kept:
        method, template, seen = r["method"], r["path_template"], _api_seen(r, name)
        # The template is the target's text, so the ID holds a hash of the method word and the template, as a page's
        # holds its path's: 128 bits, no collision a target can search for.
        word = method or "-"
        node_id = f"api:{at}#{hashlib.sha256(f'{word} {template}'.encode()).hexdigest()[:32]}"
        node = nodes.get(node_id)
        if node is None:
            if count >= MAX_ORIGIN_API_ENDPOINTS:
                held["endpoints_not_kept"] += 1
                continue
            count += 1
            node = nodes[node_id] = {
                "id": node_id, "kind": "api_endpoint", "api_map": map_id, **where, "scheme": scheme, "method": method, "path_template": template,
                "template_truncated": False, "via": [], "sources": [], "sources_not_kept": 0, "header_names": [], "header_names_not_kept": 0,
                "bodies": [], "basis": {}, "evidence": [],
            }
        node["template_truncated"] = node["template_truncated"] or r["template_truncated"]
        node["via"] = sorted({*node["via"], r["via"]})
        for key, said in r["basis"].items():
            now = node["basis"].get(key)
            if said in BASIS_RANK and (now is None or BASIS_RANK.index(said) > BASIS_RANK.index(now)):
                node["basis"][key] = said
        node["basis"] = dict(sorted(node["basis"].items()))
        if seen not in node["sources"]:
            if len(node["sources"]) < MAX_ENDPOINT_SOURCES:
                node["sources"].append(seen)
            else:
                node["sources_not_kept"] += 1
        for header in r.get("header_names", []):
            if header not in node["header_names"]:
                if len(node["header_names"]) < parse.MAX_HEADER_NAMES:
                    node["header_names"].append(header)
                else:
                    node["header_names_not_kept"] += 1
        node["header_names"] = sorted(node["header_names"])
        node["bodies"] = sorted({*node["bodies"], *([r["body"]["kind"]] if "body" in r else [])})
        node["evidence"] = sorted({*node["evidence"], evidence})


def _api_seen(r: dict[str, Any], name: str) -> dict[str, Any]:
    """Where one candidate was seen, after its words and shape are held to what api_map_v1 writes for its via: a script's
    path, digest and offset for a static candidate, the page with no digest or offset for a browser one, whose header
    names and body word are held here too. A template or header name may hold the kind the scrub wrote where a secret
    stood (loot.VALID), and the record is read after the scrub, so each is held to its scrubbed form."""
    method, template, source, via = r["method"], r["path_template"], r["source"], r["via"]
    browser = ("header_names" in r, "body" in r, "header_names_dropped" in r, "offset" in r) == (True, True, True, False)
    static = ("header_names" in r, "body" in r, "header_names_dropped" in r, "offset" in r) == (False, False, False, True)
    # The declaration caps a word's length and no more, so the closed words are held here, and each via to its keys.
    if (method is not None and method not in parse.API_METHODS) or not ((via == "static" and static) or (via == "browser" and browser)):
        raise GraphError(f"record {name} holds a candidate with a method or a via word api_map_v1 does not write")
    if template == "/" or not loot.VALID["path_template"](template):
        raise GraphError(f"record {name} holds a candidate whose path is not a path template of the origin")
    page = len(source["path"]) <= parse.MAX_FIELD and parse.PATH.fullmatch(source["path"]) is not None
    if via == "browser":
        if not page or source["sha256"] is not None:
            raise GraphError(f"record {name} holds a candidate with a source that is not a page path of the origin with no digest")
        names, body = r["header_names"], r["body"]
        if (not all(loot.VALID["header_names[]"](h) for h in names) or body["kind"] not in parse.API_BODY_WORDS
                or type(r["header_names_dropped"]) is not int or r["header_names_dropped"] < 0):
            raise GraphError(f"record {name} holds a candidate with header names or a body api_map_v1 does not write")
        return {"path": source["path"], "sha256": None, "offset": None}
    offset = r["offset"]
    if not page or not isinstance(source["sha256"], str) or not parse.SHA256_HEX.fullmatch(source["sha256"]) or type(offset) is not int or offset < 0:
        raise GraphError(f"record {name} holds a candidate with a source that is not a script path of the origin, a SHA-256 digest and an offset")
    return {"path": source["path"], "sha256": source["sha256"], "offset": offset}


def _workflows(kept: list[dict[str, Any]], call: dict[str, Any], job: dict[str, Any], name: str, where: dict[str, Any], scheme: str,
               evidence: str, nodes: dict[str, Any]) -> None:
    """A finished workflow map's records as its workflow_map node and its workflow_step nodes (the module says what each
    keeps). The records were held to workflow_v1's declaration already; here they are held to the order and the ties
    the parser gives them again, since a record is read after the scrub: the step records first, indexed from 1, the
    first a sign_in that ran; then the requests, each naming no step, a step that ran or the first that did not, the one
    that failed after it sent them; and each template to its
    scrubbed pattern. The account is the call's own, held to the plain id shape, never the record's."""
    if job.get("profile") not in WORKFLOW_PROFILES:
        raise GraphError(f"record {name} holds workflows from a profile of the playwright tool that writes none the graph reads")
    account = call.get("account")
    if not isinstance(account, str) or not NAME.fullmatch(account):
        raise GraphError(f"record {name} holds workflows from a call that names no account of the plain id shape")
    steps = [r for r in kept if r["kind"] == "step"]
    requests = kept[len(steps):]
    if (kept[:len(steps)] != steps or any(r["kind"] != "request" for r in requests)
            or not 2 <= len(steps) <= parse.MAX_WORKFLOW_STEPS or len(requests) > parse.MAX_WORKFLOW_REQUESTS):
        raise GraphError(f"record {name} holds workflows that are not its steps first, then its requests")
    for n, r in enumerate(steps, 1):
        if (r["step"] != n or (n == 1) != (r["type"] == "sign_in") or (r["marker_seen"] is not None and n != len(steps))
                or (n == 1 and not r["ran"])):
            raise GraphError(f"record {name} holds workflow steps out of the order workflow_v1 writes them in")
    # The steps that ran whole, and the first that did not: it began, and may have sent requests before it failed.
    began = {r["step"]: r["type"] for r in steps[:sum(r["ran"] for r in steps) + 1]}
    at = f"{job['target']}@{where['address']}:{where['port']}/{scheme}"
    map_id = f"workflow:{at}#{hashlib.sha256(json.dumps([account, job['inputs']], sort_keys=True).encode()).hexdigest()[:32]}"
    old = nodes.get(map_id, {})
    for node_id in [k for k, n in nodes.items() if n.get("workflow") == map_id]:
        del nodes[node_id]  # the same map mapped again as the same account: its later steps replace the earlier
    held = nodes[map_id] = {
        "id": map_id, "kind": "workflow_map", **where, "scheme": scheme, "account": account, "job_sha256": _hash(job),
        "steps": [{"step": r["step"], "type": r["type"], "ran": r["ran"], "reached": r["reached"]} for r in steps],
        "marker_seen": steps[-1]["marker_seen"], "requests_unmapped": 0, "requests_not_kept": 0,
        "evidence": sorted({*old.get("evidence", []), evidence}),
    }
    count = 0
    for r in requests:
        step, template = r["step"], r["path_template"]
        if step is not None and step not in began:
            raise GraphError(f"record {name} holds a workflow request that names no step that began")
        if template is not None and (template == "/" or not loot.VALID["path_template"](template)):
            raise GraphError(f"record {name} holds a workflow request whose path is not a path template of the origin")
        if step is None or template is None or r["blocked"]:
            held["requests_unmapped"] += 1
            continue
        word = r["method"] or "-"
        node_id = f"workflow-step:{at}#{hashlib.sha256(f'{map_id} {step} {word} {template}'.encode()).hexdigest()[:32]}"
        node = nodes.get(node_id)
        if node is None:
            if count >= MAX_WORKFLOW_STEP_NODES:
                held["requests_not_kept"] += 1
                continue
            count += 1
            node = nodes[node_id] = {
                "id": node_id, "kind": "workflow_step", "workflow": map_id, **where, "scheme": scheme, "account": account,
                "step": step, "step_type": began[step], "method": r["method"], "path_template": template,
                "state_changing": r["state_changing"], "statuses": [], "bodies": [], "relay_answered": False,
                "api_endpoint": None, "evidence": [evidence],
            }
        node["statuses"] = sorted({*node["statuses"], *([r["status"]] if r["status"] is not None else [])})
        node["bodies"] = sorted({*node["bodies"], r["body"]})
        node["relay_answered"] = node["relay_answered"] or r["relay_answer"]
        # One of a node's requests may have been answered by the relay, which changes nothing, and another by the origin.
        node["state_changing"] = node["state_changing"] or r["state_changing"]


def _join_workflows(steps: dict[str, Any], endpoints: dict[str, Any]) -> None:
    """Each workflow step's api_endpoint: the candidate node an API map holds for the same origin (the target, the
    approved address, the port and the scheme), method word and template, by the id _api_endpoints gives it; None when
    no map holds one. Joined once every record is read, so a map read before the API map that names its candidate still
    meets it."""
    for node in steps.values():
        if node["kind"] != "workflow_step":
            continue
        at = f"{node['host'][len('host:'):]}@{node['address']}:{node['port']}/{node['scheme']}"
        word, template = node["method"] or "-", node["path_template"]
        api_id = f"api:{at}#{hashlib.sha256(f'{word} {template}'.encode()).hexdigest()[:32]}"
        node["api_endpoint"] = api_id if api_id in endpoints else None


def account_role(sc: Any, account: Any) -> str | None:
    """The role the signed scope `sc` gives the test account `account` (accounts[].role), or None when the scope lists
    no such account or its role is not a role word. A workflow map's steps were made as this role; the graph keeps the
    account alone, since it never reads the signed scope, and a rule set, which is handed the scope, reads the role
    here, never from a record."""
    rows = sc.get("accounts") if isinstance(sc, dict) else None
    if not isinstance(account, str) or not isinstance(rows, list):
        return None
    roles = [row.get("role") for row in rows if isinstance(row, dict) and row.get("id") == account]
    if len(roles) != 1 or not isinstance(roles[0], str) or not ROLE.fullmatch(roles[0]):
        return None
    return roles[0]
