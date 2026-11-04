"""The selector: candidate rules, the priority formula and a fixed tie-break.

Given the same inputs, `make` returns the same plan, byte for byte, on any
machine (docs/decisions/0010-deterministic-selector.md). The inputs are the
signed scope, the attack graph, the jobs already done, the planner weights in
`config/knight.toml`, the rule version, the advisor's proposals and, for each
candidate's job key, the exec_sha256 of what its call runs (binding.py), which
`make` reads from this checkout's profiles, catalog and image folders once the
candidates are known; a claim recomputes it and refuses a call whose hash
moved since (decision.py, decision 0021). Those hashes are this machine's:
they read this checkout's files, the profile's isolation class (runc when it
names none) and the network mode, fixed at guarded, so the same facts planned
elsewhere can give other hashes and so another plan hash. `check` replays the recorded
hashes and reads no file for them. A plan recorded before candidates carried
the hash records none; `check` and the claim refuse it, plan again. No model
chooses anything here. The advisor is off unless `[advisor]` in knight.toml
names a provider; when it is on, the `knight plan` command hands `make` one
advisor round as a function (`consult.make_plan`), `make` calls it once, and
the proposals it accepted are recorded like every other input and scored by
the same formula as rule candidates. With the advisor off they are an empty
list and a plan is what it was before the advisor existed. This module never
imports consult.py or providers.py, so nothing that runs tools can reach a
model; `check` imports advisor.py, which only parses, to read a recorded
reply again.

Every number is an exact decimal. Each factor is rounded to six places before
it is multiplied, and the product is rounded again, so anyone can recompute a
priority by hand from the factors the plan prints. Candidates sort by
priority (highest first), then cost (lowest first), then origin (rule before
advisor), then the job key in plain text order. The key is unique, so the
order is total.

A plan file is sealed to its engagement's key and written and read only by
records.py (`write_plan`, `read_plan`), so the recorded scope and its
signature, the graph facts, the jobs done and failed, the weights and the
advisor's reply are not readable on disk. The plan hash is over the document
without its `sha256` and `recorded` fields, so sealing changes no plan hash, and
`check` works on the document `read_plan` returns. The chain's `plan` entry keeps
the SHA-256 of the whole document as `file_sha256`; it names every candidate and,
with the output of `knight plan --json` and `--calls-out`, stays plaintext.

A plan stores the inputs it was computed from next to their hashes, and the
audit chain entry it was built up to. The scope signature and the chain head
are recorded but left out of the plan hash, because they differ between
machines and keys while the decision does not. `check` re-verifies the scope signature
and the scope schema, re-hashes the inputs and recomputes the plan from them;
any difference, down to one rank, fails it. `against_chain` then rebuilds the
graph and the jobs done from the local audit chain as it stood at that entry,
so a forged `done` list or graph fails too. The weights are the operator's
own file and are not signed: a plan proves which weights it used, not that
they were the defaults.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import stat
import tomllib
from datetime import UTC, datetime
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature

from knight import addresses, audit, authorize, binding, decision, gate, graph, opa, paths, profile, records, scope
from knight.gate import repo_root

FORMAT = "knight-plan/1"
RULES = "web-1"
ADVISOR = "off"
ORIGINS = {"rule": 0, "advisor": 1}
# The advisor's limits (docs/how-knight-decides.md, "The advisor's limits"); advisor.py reads them from here.
ADVISOR_MAX_PROPOSALS = 5
ADVISOR_WHY_MAX = 200
ADVISOR_KEYS = {"n", "lane", "tool", "profile", "ref", "target", "inputs", "cost_key", "why"}
# Audit chain entries for an advisor call change no fact a plan is made from.
ADVISOR_ENTRIES = ("advisor_call", "advisor_reply")
NAME = re.compile(r"[a-z0-9_-]{1,64}")
SIX = Decimal("0.000001")
# One explicit arithmetic context, so no caller's decimal settings can change a score.
CONTEXT = Context(prec=28, rounding=ROUND_HALF_EVEN)
TIER_MAX = Decimal(1000)
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
TIERS = ("crown_jewel", "standard", "low")
DEFAULT_TIER = "standard"
# What the naabu and nmap profiles run when a call names no port profile.
DEFAULT_PORT_PROFILE = "top100"
# The port sweeps either scanner can run, and the most ports one nmap `listed` scan names (its profile's max_items).
SWEEPS = ("top100", "top1000")
MAX_LISTED = 1000
# The crawl rule's page budget: the fetch profile's default, written into every planned crawl so a plan says what it runs.
CRAWL_MAX_PAGES = 50
# Crawls of one target in one plan; the rest wait for the next plan, as nmap's listed ports do (MAX_LISTED).
MAX_CRAWLS = 16
# A crawl of one origin that failed this many times is not proposed again; the operator runs it by hand to retry.
CRAWL_MAX_FAILURES = 2
# nmap's names for a service that speaks HTTP. A name nmap found inside TLS reads ssl/<name> (parse.py), and two
# names mean TLS on their own. Only a name nmap derived by probing counts; a guess from its port table does not.
HTTP_NAMES = ("http", "http-alt", "http-proxy", "https", "https-alt")
TLS_NAMES = ("https", "https-alt")
# The gate's own patterns (policy/gate.rego), so the planner proposes only what the gate could allow.
GATE_IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
GATE_IPV6 = re.compile(r"[0-9a-f:.]+")
GATE_HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
COST_KEY = re.compile(r"[a-z0-9_-]+/[a-z0-9_-]+/[a-z0-9_-]+")
WEIGHT_KEYS = {"exploration_weight", "unreached_hops", "recon_likelihood", "recon_confidence", "tiers", "cost"}


class PlanError(Exception):
    """A plan cannot be made, or a recorded plan does not reproduce."""


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _six(value: Decimal) -> Decimal:
    return value.quantize(SIX, rounding=ROUND_HALF_EVEN)


def _text(value: Decimal) -> str:
    return format(_six(value), "f")


# --- weights ---------------------------------------------------------------------


def _decimal(value: Any, name: str, low: Decimal, high: Decimal | None) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise PlanError(f"weight {name} must be a quoted decimal or a whole number, not {type(value).__name__}")
    try:
        d = Decimal(value)
    except InvalidOperation as exc:
        raise PlanError(f"weight {name} is not a number: {value!r}") from exc
    if not d.is_finite() or d <= low or (high is not None and d > high):
        bound = f"above {low}" + (f" and at most {high}" if high is not None else "")
        raise PlanError(f"weight {name} must be {bound}, not {value!r}")
    d = d.normalize()
    if d.as_tuple().exponent < -6:
        # A finer value would round to a different number in every score.
        raise PlanError(f"weight {name} has more than six decimal places: {value!r}")
    return format(d, "f")


def _whole(value: Any, name: str, high: int) -> int:
    if type(value) is not int or not 0 <= value <= high:
        raise PlanError(f"weight {name} must be a whole number from 0 to {high}, not {value!r}")
    return value


def validate_weights(doc: Any) -> dict[str, Any]:
    """The planner weights in canonical form, or PlanError. Unknown keys are refused, never ignored."""
    planner = doc.get("planner") if isinstance(doc, dict) else None
    if not isinstance(planner, dict):
        raise PlanError("weights have no [planner] table")
    if set(planner) != WEIGHT_KEYS:
        raise PlanError(f"[planner] must hold exactly {sorted(WEIGHT_KEYS)}, found {sorted(planner)}")
    tiers, cost = planner["tiers"], planner["cost"]
    if not isinstance(tiers, dict) or set(tiers) != set(TIERS):
        raise PlanError(f"[planner.tiers] must hold exactly {list(TIERS)}")
    if not isinstance(cost, dict) or not all(isinstance(k, str) and COST_KEY.fullmatch(k) for k in cost):
        raise PlanError("[planner.cost] keys must read lane/tool/profile")
    one = Decimal(1)
    return {
        "exploration_weight": _decimal(planner["exploration_weight"], "exploration_weight", Decimal(0), one),
        "unreached_hops": _whole(planner["unreached_hops"], "unreached_hops", 100),
        "recon_likelihood": _decimal(planner["recon_likelihood"], "recon_likelihood", Decimal(0), one),
        "recon_confidence": _decimal(planner["recon_confidence"], "recon_confidence", Decimal(0), one),
        "tiers": {t: _decimal(tiers[t], f"tiers.{t}", Decimal(0), TIER_MAX) for t in TIERS},
        "cost": {k: _whole(cost[k], f"cost.{k}", 1_000_000) for k in sorted(cost)},
    }


def load_weights(path: Path | None = None) -> dict[str, Any]:
    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PlanError(f"cannot read weights {path}: {exc}") from exc
    return validate_weights(doc)


# --- candidate rules -------------------------------------------------------------


def _network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if "/" not in entry:
        return None
    address, _, prefix = entry.partition("/")
    # The gate reads a range the way Go's net.ParseCIDR does: an address its own patterns take, then a prefix
    # length in decimal digits. Python's ipaddress also takes a netmask after the slash, which the gate refuses.
    if not (prefix.isascii() and prefix.isdigit()) or not _gate_is_ip(address.lower()):
        return None
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None
    if net.version == 6 and net.prefixlen >= 96 and net.subnet_of(MAPPED):
        # An IPv4-mapped range holds IPv4 addresses, as the gate's range check reads it.
        return ipaddress.IPv4Network((int(net.network_address) & 0xFFFFFFFF, net.prefixlen - 96))
    return net


def _gate_canonical(value: str) -> str:
    """The gate's `canonical`: lower case with one trailing dot removed, nothing more."""
    low = value.lower()
    return low[:-1] if low.endswith(".") else low


def _gate_is_ip(value: str) -> bool:
    return bool(GATE_IPV4.fullmatch(value)) or (":" in value and bool(GATE_IPV6.fullmatch(value)))


def _gate_valid_entry(entry: Any) -> bool:
    """The gate's `valid_entry`: an exclusion, decoy or resolved entry it can read."""
    if not isinstance(entry, str) or not entry.isascii():
        return False
    c = _gate_canonical(entry)
    if GATE_HOSTNAME.fullmatch(c) and not re.fullmatch(r"[0-9.]+", c):
        return True
    if not _gate_is_ip(c.split("/")[0]):
        return False
    if "/" in c:
        return _network(c) is not None
    try:
        ipaddress.ip_network(c, strict=False)
    except ValueError:
        return False
    return True


def _single_host_problem(entry: str) -> str | None:
    """Why the gate would not read this ASCII text with no slash as one host name or IP address, or None when it would."""
    spelled = _gate_canonical(entry)
    if _gate_is_ip(spelled) and graph._ip(spelled) is None:
        return "not a host name, an IP address or a range"
    if not _gate_is_ip(spelled) and not GATE_HOSTNAME.fullmatch(spelled):
        return "not a single host the gate accepts"
    if _gate_is_ip(spelled) and _gate_translated(ipaddress.ip_address(graph._ip(spelled))):
        return "an IPv6 address that carries an IPv4 address (NAT64, 6to4, Teredo or IPv4-compatible), which the gate refuses"
    return None


def _gate_translated(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """The gate's `translated`: an IPv6 address in one of its translated ranges, outside the ::/127 carve-out."""
    return ip.version == 6 and ip not in addresses.CARVE_OUT and any(ip in r for r in addresses.CARRYING)


def _gate_refuses_scope(sc: dict[str, Any]) -> str | None:
    """Why the gate's `scope_lists_sound` would refuse every call against this scope, or None."""
    excluded, decoys = sc.get("excluded"), sc.get("flagged_decoys")
    if not isinstance(excluded, list) or not isinstance(decoys, list):
        return "excluded and flagged_decoys must both be lists"
    for e in excluded + decoys:
        if not _gate_valid_entry(e):
            return f"the exclusion or decoy entry {e!r} is not a hostname, IP address or range the gate can read"
    resolved = sc.get("resolved", {})
    if not isinstance(resolved, dict):
        return "resolved must be a map of names to address lists"
    for name, addrs in resolved.items():
        if not isinstance(addrs, list):
            return f"resolved addresses for {name!r} are not a list"
        for a in addrs:
            if not _gate_valid_entry(a) or not _gate_is_ip(_gate_canonical(a).split("/")[0]):
                return f"the resolved address {a!r} for {name!r} is not an IP address or range the gate can read"
    return None


def _matches_one(target: str, entry: str) -> bool:
    # The gate's matches: an ASCII entry, read in the gate's canonical form, so "10.0.0.0/8." is a range to both.
    if not entry.isascii():
        return False
    entry = _gate_canonical(entry)
    net = _network(entry)
    if net is not None:
        ip = graph._ip(target)
        return ip is not None and ipaddress.ip_address(ip) in net
    if "/" in entry:
        return False
    # An address matches by value, whatever its spelling; a name matches by its canonical spelling alone.
    return ((graph._ip(entry) if _gate_is_ip(entry) else None) or entry) == target


def _matches(target: str, entries: list[Any], resolved: Any = None) -> bool:
    """True if a scope entry names this canonical target, as the gate's matches_entry_or_address reads it.

    An entry matches by spelling or by a range holding the target's IP address.
    A hostname entry also matches the addresses recorded for it under the
    scope's `resolved` map, so an excluded host is not proposed by its address.
    """
    resolved = resolved if isinstance(resolved, dict) else {}
    # Every entry is text: _gate_refuses_scope refused the scope otherwise.
    for entry in entries:
        if _matches_one(target, entry):
            return True
        for name, addrs in resolved.items():
            # The gate pairs a resolved name with an entry by its own canonical form, so this does too.
            if isinstance(name, str) and isinstance(addrs, list) and _gate_canonical(name) == _gate_canonical(entry):
                if any(isinstance(a, str) and _matches_one(target, a) for a in addrs):
                    return True
    return False


def _tier(target: str, assets: list[Any]) -> str:
    named = [a.get("tier") for a in assets if isinstance(a, dict) and isinstance(a.get("target"), str) and _matches(target, [a["target"]])]
    known = [t for t in named if t in TIERS]
    # The highest tier wins when two entries name the same asset.
    return min(known, key=TIERS.index) if known else DEFAULT_TIER


def _targets(sc: dict[str, Any]) -> tuple[list[str], list[dict[str, str]]]:
    """Single in-scope targets in canonical form, and the scope entries the rules skip, with why."""
    targets: list[str] = []
    skipped: list[dict[str, str]] = []
    for entry in sc.get("targets") or []:
        if not isinstance(entry, str):
            continue
        if _network(entry) is not None:
            skipped.append({"entry": entry, "why": "a range needs host discovery, which no rule in this version does"})
            continue
        if "/" in entry:
            skipped.append({"entry": entry, "why": "not a host name, an IP address or a range"})
            continue
        if entry.isascii():
            why = _single_host_problem(entry)
            if why:
                skipped.append({"entry": entry, "why": why})
                continue
        target = graph.canonical_target(entry)
        if target in targets:
            continue
        if _matches(target, sc.get("excluded") or [], sc.get("resolved")):
            skipped.append({"entry": entry, "why": "excluded by the scope"})
        elif _matches(target, sc.get("flagged_decoys") or [], sc.get("resolved")):
            skipped.append({"entry": entry, "why": "flagged as a decoy by the scope"})
        else:
            targets.append(target)
    return targets, sorted(skipped, key=lambda s: (s["entry"], s["why"]))


def _unidentified(target: str, nodes: list[dict[str, Any]], done: list[dict[str, Any]]) -> list[int]:
    """Open TCP ports on the target that only a port sweep has seen.

    nmap gives every port it reports a basis for its service and naabu gives
    none, and the graph merges each record's basis into what earlier records
    said, so a port whose basis names no service is one nmap has not reported
    on. A port a finished `listed` scan named is left out too, so a port nmap
    did not report back is never asked about again.
    """
    listed: set[Any] = set()
    for j in done:
        inputs = j.get("inputs") or {}
        if j.get("lane") == "scout" and j.get("tool") == "nmap" and j.get("target") == target and inputs.get("port_profile") == "listed":
            listed.update(inputs.get("ports") or [])
    return sorted(
        {
            n["port"]
            for n in nodes
            if isinstance(n, dict)
            and n.get("kind") == "service"
            and n.get("host") == f"host:{target}"
            and n.get("protocol") == "tcp"
            and n.get("state") == "open"
            and "service" not in (n.get("basis") if isinstance(n.get("basis"), dict) else {})
            and type(n.get("port")) is int
            and n["port"] not in listed
        }
    )


def _http_scheme(node: dict[str, Any]) -> str | None:
    """The scheme a service node speaks when nmap found HTTP there by probing it, or None."""
    name = node.get("service")
    basis = node.get("basis") if isinstance(node.get("basis"), dict) else {}
    if not isinstance(name, str) or basis.get("service") != "derived":
        return None
    tls = name.startswith("ssl/")
    name = name[len("ssl/") :] if tls else name
    if name not in HTTP_NAMES:
        return None
    return "https" if tls or name in TLS_NAMES else "http"


CAUSES = {"tool_exit": "the crawler exited with an error", "parser": "the parser refused its output"}


def _crawl_causes(target: str, failed: list[dict[str, Any]]) -> dict[tuple[str, int], tuple[int, list[str]]]:
    """How many times a crawl of each origin on this target failed for a reason the target caused, and which reasons."""
    out: dict[tuple[str, int], tuple[int, list[str]]] = {}
    for j in failed:
        if isinstance(j, dict) and j.get("lane") == "web" and j.get("tool") == "scrapling" and j.get("target") == target and type(j.get("failures")) is int:
            where = graph.origin(j.get("inputs"))
            if where is not None:
                n, causes = out.get(where, (0, []))
                more = [c for c in j.get("causes") or [] if isinstance(c, str)]
                out[where] = (n + j["failures"], sorted({*causes, *more}))
    return out


def _crawl_failures(target: str, failed: list[dict[str, Any]]) -> dict[tuple[str, int], int]:
    """How many times a crawl of each origin on this target failed, whatever its page budget."""
    return {where: n for where, (n, _) in _crawl_causes(target, failed).items()}


def _web_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule web.first-crawl: one same-origin crawl of each open TCP port where nmap found HTTP or HTTPS.

    A finished crawl of the same scheme and port on the target counts, whatever
    its page budget and whoever ran it, so an origin is crawled once. Refused
    crawls are not in the jobs done, so they do not count; a crawl that failed
    CRAWL_MAX_FAILURES times is not proposed again, with the reason in the
    plan's skipped list. The same port on two addresses of one target is one
    origin: the crawler connects to the address the gate approves when it runs.
    At most MAX_CRAWLS crawls of one target go in one plan, lowest port first;
    the rest wait for the next plan. Returns the jobs and the skipped notes.
    """
    crawled = {
        graph.origin(j.get("inputs"))
        for j in done
        if j.get("lane") == "web" and j.get("tool") == "scrapling" and j.get("target") == target
    }
    failures = _crawl_causes(target, failed)
    found = sorted(
        {
            (scheme, n["port"])
            for n in nodes
            if isinstance(n, dict)
            and n.get("kind") == "service"
            and n.get("host") == f"host:{target}"
            and n.get("protocol") == "tcp"
            and n.get("state") == "open"
            and type(n.get("port")) is int
            and 1 <= n["port"] <= 65535
            and (scheme := _http_scheme(n)) is not None
        },
        key=lambda o: (o[1], o[0]),
    )
    notes: list[dict[str, str]] = []
    todo = []
    for scheme, port in found:
        if (scheme, port) in crawled:
            continue
        n, causes = failures.get((scheme, port), (0, []))
        if n >= CRAWL_MAX_FAILURES:
            said = ", or ".join(CAUSES.get(c, c) for c in causes)
            notes.append({"entry": target, "why": f"the crawl of {scheme} port {port} failed {n} times ({said}), so no rule plans it again; run it by hand to retry"})
            continue
        todo.append((scheme, port))
    if len(todo) > MAX_CRAWLS:
        notes.append({"entry": target, "why": f"{len(todo) - MAX_CRAWLS} more HTTP origins wait for the next plan"})
    return [
        {
            "rule": "web.first-crawl",
            "lane": "web",
            "tool": "scrapling",
            "profile": "fetch",
            "mode": scheme,
            "inputs": {"scheme": scheme, "port": port, "max_pages": CRAWL_MAX_PAGES},
            "suffix": f"/{port}",
            "why": f"port {port} speaks {scheme.upper()} and no crawl of that origin has finished",
        }
        for scheme, port in todo[:MAX_CRAWLS]
    ], notes


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set web-1 for one target: the scout-2 rules, then web.first-crawl.

    naabu sweeps for open ports, and nmap identifies the services on the ports
    a sweep found and nothing else. A sweep by either tool counts, so a target
    nmap already swept is not swept again at the same width. Each port nmap
    found HTTP or HTTPS on gets one crawl of its origin (`_web_jobs`).

    Each job names its rule, lane, tool, catalog profile (None for the scout
    tools, which have none), mode (the profile input that picks the argument
    template, and so the cost key), inputs, a key suffix that keeps two jobs of
    one tool on one target apart, and why. The skipped notes come back beside
    the jobs.
    """
    swept = {
        (j.get("inputs") or {}).get("port_profile", DEFAULT_PORT_PROFILE)
        for j in done
        if j.get("lane") == "scout" and j.get("tool") in ("naabu", "nmap") and j.get("target") == target
    } & set(SWEEPS)
    scout: list[tuple[str, str, dict[str, Any], str]] = []
    found = _unidentified(target, nodes, done)
    if found:
        more = f"; the other {len(found) - MAX_LISTED} wait for the next plan" if len(found) > MAX_LISTED else ""
        ports = "1 open port" if len(found) == 1 else f"{len(found)} open ports"
        scout.append(("scout.identify-services", "nmap", {"port_profile": "listed", "ports": found[:MAX_LISTED]}, f"{ports} found that no service scan has looked at{more}"))
    if not swept:
        scout.append(("scout.first-look", "naabu", {"port_profile": "top100"}, "no port scan of this target yet"))
    elif swept == {"top100"}:
        scout.append(("scout.wider-ports", "naabu", {"port_profile": "top1000"}, "only the top 100 ports have been scanned"))
    jobs = [
        {"rule": rule, "lane": "scout", "tool": tool, "profile": None, "mode": inputs["port_profile"], "inputs": inputs, "suffix": "", "why": why}
        for rule, tool, inputs, why in scout
    ]
    web, notes = _web_jobs(target, done, nodes, failed)
    return jobs + web, notes


# --- scoring and ranking ---------------------------------------------------------


def _score(target: str, sc: dict[str, Any], w: dict[str, Any]) -> tuple[Decimal, dict[str, str]]:
    tier = _tier(target, sc.get("assets") or [])
    hops = 0 if tier == "crown_jewel" else w["unreached_hops"]
    reach = _six(Decimal(w["tiers"][tier]) / (1 + hops))
    impact = _six(Decimal(w["exploration_weight"]))
    likelihood = _six(Decimal(w["recon_likelihood"]))
    confidence = _six(Decimal(w["recon_confidence"]))
    priority = _six(reach * impact * likelihood * confidence)
    factors = {
        "tier": tier,
        "hops": str(hops),
        "hops_basis": "the asset is a crown jewel" if hops == 0 else "no path to a crown jewel in the graph",
        "reach": _text(reach),
        "impact": _text(impact),
        "likelihood": _text(likelihood),
        "confidence": _text(confidence),
    }
    return priority, factors


def compute(recorded: dict[str, Any]) -> dict[str, Any]:
    """The ranked candidates for recorded inputs, the advisor's accepted proposals among them. A pure function: no clock, no files, no network."""
    try:
        with localcontext(CONTEXT):
            nodes = (recorded.get("graph") or {}).get("nodes") or []
            failed = recorded.get("failed") or []
            hashes = recorded.get("exec_sha256")
            return _rank(recorded["scope"], recorded["done"], recorded["weights"], nodes if isinstance(nodes, list) else [], recorded.get("advisor_proposals") or [], failed if isinstance(failed, list) else [], hashes if isinstance(hashes, dict) else {})
    except graph.GraphError as exc:
        # A scope entry the graph cannot put in canonical form, such as a non-ASCII name.
        raise PlanError(str(exc)) from exc
    except InvalidOperation as exc:
        raise PlanError(f"a score cannot be held at six decimal places: {exc}") from exc


def _advisor_target(target: Any, sc: dict[str, Any]) -> str | None:
    """Why a recorded advisor proposal's target is not one the scope allows as a single host, or None."""
    if not isinstance(target, str) or not target.isascii() or "/" in target or _single_host_problem(target) is not None:
        return "is not a single host name or IP address"
    if graph.canonical_target(target) != target:
        return "is not in canonical form"
    resolved = sc.get("resolved")
    if _matches(target, sc.get("excluded") or [], resolved):
        return "is excluded by the scope"
    if _matches(target, sc.get("flagged_decoys") or [], resolved):
        return "is flagged as a decoy by the scope"
    if not _matches(target, [t for t in sc.get("targets") or [] if isinstance(t, str)]):
        return "is outside the scope"
    return None


def _advisor_rows(proposals: Any, sc: dict[str, Any], w: dict[str, Any], failed: list[dict[str, Any]] = ()) -> list[dict[str, Any]]:
    """Candidates from the advisor's recorded proposals, scored by the same formula and factors as rule candidates.

    The proposals were checked against the view, the menu and the profiles
    when they were taken in (advisor.intake). Here, with no files, each is
    checked again for everything the plan itself can see: its shape, a target
    the scope allows, a cost the weights hold, and for a crawl an origin
    under the crawl cap the failed crawls set, as rule web.first-crawl counts
    it. A recording that fails is refused, never planned around.
    """
    if not isinstance(proposals, list) or len(proposals) > ADVISOR_MAX_PROPOSALS:
        raise PlanError(f"the advisor's proposals must be a list of at most {ADVISOR_MAX_PROPOSALS}")
    rows, numbers = [], set()
    for p in proposals:
        if not isinstance(p, dict) or set(p) != ADVISOR_KEYS:
            raise PlanError(f"a recorded advisor proposal must hold exactly {sorted(ADVISOR_KEYS)}")
        n, lane, tool, prof, target, inputs, cost_key, why = (p[k] for k in ("n", "lane", "tool", "profile", "target", "inputs", "cost_key", "why"))
        if type(n) is not int or not 1 <= n <= ADVISOR_MAX_PROPOSALS or n in numbers:
            raise PlanError(f"advisor proposal number {n!r} must be a whole number from 1 to {ADVISOR_MAX_PROPOSALS}, used once")
        numbers.add(n)
        if not all(isinstance(x, str) and NAME.fullmatch(x) for x in (lane, tool)) or not (prof is None or (isinstance(prof, str) and NAME.fullmatch(prof))):
            raise PlanError(f"advisor proposal {n} names a lane, tool or profile that is not a plain name")
        why_not = _advisor_target(target, sc)
        if why_not:
            raise PlanError(f"advisor proposal {n} names a target that {why_not}")
        if not isinstance(inputs, dict) or not isinstance(why, str) or len(why) > ADVISOR_WHY_MAX:
            raise PlanError(f"advisor proposal {n} needs inputs as a mapping and a reason of at most {ADVISOR_WHY_MAX} characters")
        where = graph.origin(inputs) if (lane, tool) == ("web", "scrapling") else None
        failures = _crawl_failures(target, failed).get(where, 0) if where else 0
        if where and failures >= CRAWL_MAX_FAILURES:
            raise PlanError(f"advisor proposal {n} crawls {where[0]} port {where[1]}, an origin whose crawl failed {failures} times: past the crawl cap, so no plan holds it; plan again")
        if not isinstance(cost_key, str) or not COST_KEY.fullmatch(cost_key) or not cost_key.startswith(f"{lane}/{tool}/"):
            raise PlanError(f"advisor proposal {n} names cost {cost_key!r}, which is not lane/tool/profile for its own lane and tool")
        if cost_key not in w["cost"]:
            raise PlanError(f"no cost for {cost_key} in the weights; a job is never given a guessed cost")
        priority, factors = _score(target, sc, w)
        rows.append(
            {
                # The rule key with a hash of the profile and inputs, so two jobs of one tool on one target never share a key.
                "key": f"{cost_key}/{target}/advisor-{_hash({'profile': prof, 'inputs': inputs})[:12]}",
                "lane": lane,
                "tool": tool,
                "inputs": inputs,
                "target": target,
                "origin": "advisor",
                "rule": "advisor",
                "proposal": n,
                "why": why,
                "factors": factors,
                "priority": _text(priority),
                "cost": w["cost"][cost_key],
            }
            | ({"profile": prof} if prof else {})
        )
    return rows


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None) -> dict[str, Any]:
    refused = _gate_refuses_scope(sc)
    if refused:
        raise PlanError(f"the gate refuses every call against this scope: {refused}")
    targets, skipped = _targets(sc)
    rows = []
    for target in targets:
        jobs, notes = _rule_jobs(target, done, nodes, failed)
        skipped = skipped + notes
        for job in jobs:
            cost_key = f"{job['lane']}/{job['tool']}/{job['mode']}"
            if cost_key not in w["cost"]:
                raise PlanError(f"no cost for {cost_key} in the weights; a job is never given a guessed cost")
            priority, factors = _score(target, sc, w)
            rows.append(
                {
                    "key": f"{cost_key}/{target}{job['suffix']}",
                    "lane": job["lane"],
                    "tool": job["tool"],
                    "inputs": job["inputs"],
                    "target": target,
                    "origin": "rule",
                    "rule": job["rule"],
                    "why": job["why"],
                    "factors": factors,
                    "priority": _text(priority),
                    "cost": w["cost"][cost_key],
                }
                # A rule names a profile only for a tool the catalog splits into profiles; the claim and the gate compare it.
                | ({"profile": job["profile"]} if job["profile"] else {})
            )
    if proposals:
        rows += _advisor_rows(proposals, sc, w, failed)
    keys = [r["key"] for r in rows]
    if len(set(keys)) != len(keys):
        raise PlanError("two candidates share a job key, so the order would not be total")
    for r in rows:
        # What the job's call runs, from the recorded hashes by job key; None until make has read them (_bind).
        r["exec_sha256"] = (hashes or {}).get(r["key"])
    rows.sort(key=lambda r: (-Decimal(r["priority"]), r["cost"], ORIGINS[r["origin"]], r["key"]))
    candidates = [{"rank": n, **r} for n, r in enumerate(rows, start=1)]
    return {"candidates": candidates, "skipped": sorted(skipped, key=lambda s: (s["entry"], s["why"])), "selected": candidates[0]["key"] if candidates else None}


# --- plans -----------------------------------------------------------------------


def _inputs(recorded: dict[str, Any]) -> dict[str, Any]:
    return {
        "scope_sha256": hashlib.sha256(scope.canonical_bytes(recorded["scope"])).hexdigest(),
        "graph_sha256": _hash({"nodes": recorded["graph"]["nodes"], "edges": recorded["graph"]["edges"]}),
        "done_sha256": _hash(recorded["done"]),
        "failed_sha256": _hash(recorded["failed"]),
        "weights_sha256": _hash(recorded["weights"]),
        "advisor_proposals_sha256": _hash(recorded["advisor_proposals"]),
        "exec_sha256_sha256": _hash(recorded["exec_sha256"]),
        # No rule in web-1 reads vulnerability data, so there is no snapshot to pin yet.
        "knowledge_base": None,
    }


def _body(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in ("sha256", "recorded")}


def _advisor_name(recorded: dict[str, Any]) -> str:
    """The advisor a plan names: off, or provider:model when the plan's recorded inputs hold a call to it."""
    rec = recorded.get("advisor")
    if not isinstance(rec, dict) or rec.get("status") == "not_called":
        return ADVISOR
    return f"{rec.get('provider')}:{rec.get('model')}"


def advisor_view(recorded: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    """The advisor's view of a plan's recorded inputs, before any proposal: built once here for asking the advisor, pricing its call and checking its reply.

    It holds the failed crawls the rules read, so the advisor's crawl check
    stops a crawl past the crawl cap just as rule web.first-crawl does.
    """
    from knight import advisor

    return advisor.view({k: recorded[k] for k in ("scope", "graph", "done", "failed", "weights")} | {"advisor_proposals": []}, root)


def _assemble(engagement: str, recorded: dict[str, Any]) -> dict[str, Any]:
    doc = {"format": FORMAT, "engagement": engagement, "rules": RULES, "advisor": _advisor_name(recorded), "inputs": _inputs(recorded), **compute(recorded)}
    return {**doc, "sha256": _hash(doc), "recorded": recorded}


def _exec_hashes(candidates: list[dict[str, Any]]) -> dict[str, str]:
    """Each candidate's exec_sha256 by its job key, as the harness will compute it for the call (run._execute).

    Keyed by job key, not by lane, tool and profile alone: a one-port profile's hash holds the port its inputs name.
    """
    found = {}
    for c in candidates:
        try:
            found[c["key"]] = binding.exec_sha256(c["lane"], c["tool"], c.get("profile"), c["inputs"])
        except binding.BindingError as exc:
            raise PlanError(f"cannot hash what candidate {c['key']} runs: {exc}") from exc
    return found


def _bind(engagement: str, recorded: dict[str, Any]) -> dict[str, Any]:
    """The plan with each candidate's exec_sha256 recorded as an input, so check replays it with no files."""
    recorded["exec_sha256"] = {}
    recorded["exec_sha256"] = _exec_hashes(_assemble(engagement, recorded)["candidates"])
    return _assemble(engagement, recorded)


def make(engagement: str, scope_path: Path, pub: Path, weights_path: Path | None = None, advise: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]] | None = None) -> dict[str, Any]:
    """Plan the next jobs for an engagement from its signed scope and chain-verified graph.

    `advise` is the advisor round (`consult.make_plan` passes it when the
    advisor is on): given the recorded inputs, it returns the advisor record
    and the proposals it accepted. None plans with the rules alone.
    """
    try:
        verified = scope.verify(scope_path, pub)
        signature = scope.signature_path(scope_path).read_text(encoding="ascii").strip()
    except (OSError, ValueError) as exc:
        raise PlanError(f"cannot read the scope, its signature or the key: {exc}") from exc
    if verified.get("engagement") != engagement:
        raise PlanError(f"{scope_path} is for {verified.get('engagement')!r}, not {engagement!r}")
    # Say plainly why the gate would refuse everything, before the preflight blames the rules.
    verified = audit.apply_halt(verified)
    if verified.get("halted") is not False:
        raise PlanError(f"engagement {engagement!r} is halted; resume it before planning")
    window = verified.get("window") or {}
    try:
        start = datetime.fromisoformat(str(window["start"]).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(window["end"]).replace("Z", "+00:00"))
    except (KeyError, ValueError) as exc:
        raise PlanError(f"the scope window cannot be read: {exc}") from exc
    if not start <= datetime.now(UTC) <= end:
        raise PlanError(f"now is outside the signed window {window['start']} to {window['end']}; no call could run")
    # The key the plan file is sealed to, made or refused before the graph is built from the chain and before the advisor is asked,
    # from the verified scope alone, so a refusal here spends no model call and appends nothing.
    try:
        entries = records.plan_key(engagement, verified)
    except records.RecordError as exc:
        raise PlanError(str(exc)) from exc
    # A job still running is not yet a fact, so a plan made now would propose it again: refused from the chain the key
    # check verified, before the advisor is asked and before a plan file is written. record_plan checks again.
    running = decision.claimed_work(entries)
    if running:
        raise PlanError(running)
    prover = authorize.Prover(public_key=pub)
    if prover.internal(verified):
        # The administrator's list goes into the chain when it changed, before the plan reads the chain's head, so
        # the preflight's own reading never makes this plan stale (decision 0030).
        prover.admin_ranges(verified)
    if not audit.chain_path(engagement).exists():
        # No chain, which plan_key leaves only by a race: plan from the scope alone, as before a first call.
        g: dict[str, Any] = {"nodes": [], "edges": [], "done": [], "failed": [], "chain_head": None}
    else:
        try:
            g = graph.build(engagement)
        except graph.GraphError as exc:
            raise PlanError(str(exc)) from exc
    recorded: dict[str, Any] = {
        "scope": scope.unverified(verified),
        "scope_signature": signature,
        "graph": {"nodes": g["nodes"], "edges": g["edges"]},
        "done": g["done"],
        "failed": g["failed"],
        "chain_head": g["chain_head"],
        "weights": load_weights(weights_path),
        "advisor_proposals": [],
        "exec_sha256": {},
    }
    doc = _bind(engagement, recorded)
    # Outside the plan hash: it records which gate approved the candidates, not part of the decision.
    gate_preflight = preflight(doc, verified, prover)
    if advise is not None:
        # The rule candidates passed the gate above, so no model is asked about a plan that cannot be made.
        record, proposals = advise(recorded)
        recorded["advisor"] = record
        recorded["advisor_proposals"] = proposals
        while True:
            doc = _bind(engagement, recorded)
            refused: list[dict[str, Any]] = []
            gate_preflight = preflight(doc, verified, prover, refused)
            if not refused:
                break
            # A proposal the gate refuses is dropped and recorded; it never stops the plan.
            gone = {r["n"] for r in refused}
            by_n = {p["n"]: p for p in recorded["advisor_proposals"]}
            record["gate_dropped"] += [{**r, "proposal": by_n[r["n"]]} for r in refused]
            record["gate_dropped"].sort(key=lambda d: d["n"])
            recorded["advisor_proposals"] = [p for p in recorded["advisor_proposals"] if p["n"] not in gone]
    doc["recorded"]["gate_preflight"] = gate_preflight
    return doc


# The folder whose profile files decide what each call runs (profile.read); the plan's policy hash covers them too.
PROFILES = "profiles"


def policy_sha256() -> str:
    """The gate's policy, the catalog and the profile files as this machine has them, so a plan names the rules and
    the profiles it was checked against.

    The files are the rule files the gate loads (gate.RULE_FILES) and every `*.yaml` under profiles/, at any depth,
    merged and sorted by POSIX relative path. Each goes in as the length of its UTF-8 path, the path, the length of its
    bytes and the bytes, each length eight bytes big-endian, so the records read back one way only and no two sets of
    files give the same input; without the lengths a file nothing parses could hold a record boundary. A missing
    profiles folder, a symbolic link at or under it, an entry under it that is neither a folder nor a regular file
    (a named pipe, a socket, a device), whatever its name, or a file under it whose suffix is `.yaml` in another case,
    is a PlanError naming it.
    """
    root = repo_root()
    files: dict[str, bytes] = {}
    for rel in gate.RULE_FILES:
        try:
            files[rel] = (root / rel).read_bytes()
        except OSError as exc:
            raise PlanError(f"cannot read the gate's rule file {rel} in {root}: {exc.strerror or exc}") from exc
    files.update(_profile_files(root))
    digest = hashlib.sha256()
    for rel in sorted(files):
        path = rel.encode()
        digest.update(len(path).to_bytes(8, "big") + path + len(files[rel]).to_bytes(8, "big") + files[rel])
    return digest.hexdigest()


def _profile_files(root: Path) -> dict[str, bytes]:
    """Every `*.yaml` under root/profiles by its POSIX path relative to root, read once; nothing reached by a link."""
    folders = [root / PROFILES]
    if folders[0].is_symlink():
        raise PlanError(f"a symbolic link at {PROFILES} in {root}; the policy hash reads only profile files inside the tree")
    if not folders[0].is_dir():
        raise PlanError(f"cannot read the profiles folder {PROFILES} in {root}: it is missing or not a folder")
    files: dict[str, bytes] = {}
    while folders:
        try:
            entries = sorted(folders.pop().iterdir())
        except OSError as exc:
            raise PlanError(f"cannot read a profiles folder in {root}: {exc.strerror or exc}") from exc
        for path in entries:
            rel = path.relative_to(root).as_posix()
            try:
                mode = path.lstat().st_mode
            except OSError as exc:
                raise PlanError(f"cannot read the profiles entry {rel} in {root}: {exc.strerror or exc}") from exc
            if stat.S_ISLNK(mode):
                raise PlanError(f"a symbolic link at {rel} in {root}; the policy hash reads only profile files inside the tree")
            if stat.S_ISDIR(mode):
                folders.append(path)
            elif not stat.S_ISREG(mode):
                # profile.read would open a named pipe and read whatever is written into it, bytes the hash never saw.
                raise PlanError(f"an entry at {rel} in {root} that is neither a folder nor a regular file; the policy hash reads only those under {PROFILES}")
            elif path.suffix.casefold() == ".yaml" and path.suffix != ".yaml":
                # A case-insensitive disk opens nmap.YAML for nmap.yaml, so a file the hash would skip could still
                # be the profile a call runs.
                raise PlanError(f"a profile file at {rel} in {root} whose suffix is not .yaml in lower case; rename it")
            elif path.suffix == ".yaml":
                try:
                    files[rel] = path.read_bytes()
                except OSError as exc:
                    raise PlanError(f"cannot read the profile file {rel} in {root}: {exc.strerror or exc}") from exc
    return files


def _profile(candidate: dict[str, Any]) -> dict[str, Any]:
    """The candidate's profile as a call field, when its rule names one; the claim compares it."""
    return {"profile": candidate["profile"]} if candidate.get("profile") else {}


def preflight(doc: dict[str, Any], verified: dict[str, Any], prover: authorize.Prover | None = None, refused_advisor: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Ask the real gate about every candidate. One refusal of a rule candidate means the planner and the gate disagree, so no plan is made.

    An advisor candidate the gate refuses is different: with `refused_advisor`
    given, its proposal number, key and the gate's reasons are added there
    and the rest are still asked, so the caller can drop it and plan again.
    A gate that could not answer at all (an answer with a failure class,
    gate.ask) refused nothing, so it stops planning for every candidate alike.

    A refusal the gate reports as `needs_signature` is the one exception: every
    check the gate makes before the address is resolved passed except the
    approval, and nobody signs before a plan exists, so the candidate is
    planned and its rank listed under `needs_signature` for `knight approve --plan`.

    The ranking is computed from the planner's copy of the gate's rules, which
    keeps it reproducible with no gate and no clock. This asks the gate itself,
    the one authority, so a drift between the two copies stops planning
    instead of producing a plan whose jobs the gate would refuse. In `letter`
    mode the harness checks each target's owner proof first, as the run loop
    will, so a target whose owner has not agreed stops planning with that reason.
    The record also names the OPA binary that answered (opa.identity).
    """
    prover = prover or authorize.Prover()
    needs: list[int] = []
    for c in doc["candidates"]:
        # The candidates are the plan, so the gate sees them as planned, as it will when they run.
        call = {"engagement": doc["engagement"], "run_id": "plan-preflight", "lane": c["lane"], "tool": c["tool"], "target": c["target"], "inputs": c["inputs"], "planned": True} | _profile(c)
        # A one-port profile carries the port its run will open, as the run loop hands it to the gate.
        call |= profile.egress_fields(c["lane"], c["tool"], c.get("profile"), c["inputs"])
        if c.get("exec_sha256"):
            # The hash the plan records for the job, as the harness sets it on the call: a standing entry that names it covers the candidate.
            call["exec_sha256"] = c["exec_sha256"]
        advised = c.get("origin") == "advisor" and refused_advisor is not None
        try:
            decision = gate.ask(call, prover.attach(verified, c["target"]))
        except scope.ScopeError as exc:
            if advised:
                refused_advisor.append({"n": c["proposal"], "key": c["key"], "reasons": [f"the gate could not be asked: {exc}"]})
                continue
            raise PlanError(f"the gate could not be asked about {c['key']}: {exc}") from exc
        if decision.failure_class:
            # The gate could not answer at all, so it judged nothing: no candidate is dropped, an advisor's included.
            raise PlanError(f"the gate could not be asked about {c['key']}: {'; '.join(decision.reasons)}")
        if decision.needs_signature:
            needs.append(c["rank"])
        elif not decision.allow:
            if advised:
                refused_advisor.append({"n": c["proposal"], "key": c["key"], "reasons": list(decision.reasons)})
                continue
            raise PlanError(f"the gate refuses candidate {c['key']}, so the planner and the gate disagree and no plan is made: {'; '.join(decision.reasons)}")
    try:
        # The OPA binary that ran the gate, by version, platform and SHA-256, beside the policy it ran.
        binary = opa.identity()
    except opa.OpaError as exc:
        raise PlanError(f"the gate's OPA cannot be named: {exc}") from exc
    return {"policy_sha256": policy_sha256(), "candidates_allowed": len(doc["candidates"]) - len(needs), "needs_signature": needs, "opa": binary}


def write(doc: dict[str, Any]) -> tuple[Path, tuple[int, int] | None]:
    """Keep the plan sealed under its engagement's key and its hashes, through records.write_plan, the one plan writer.

    It returns what write_plan returns: the path, and the device and inode of the file this call made there, or None.
    """
    try:
        return records.write_plan(doc)
    except records.RecordError as exc:
        raise PlanError(str(exc)) from exc


def check(doc: Any, pub: Path) -> list[str]:
    """Every way a recorded plan fails to reproduce from its own recorded inputs. Empty means it reproduces."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        return [f"not a {FORMAT} document"]
    problems: list[str] = []
    if doc.get("sha256") != _hash(_body(doc)):
        problems.append("the plan's sha256 does not match its contents")
    recorded = doc.get("recorded")
    needed = ("scope", "scope_signature", "graph", "done", "failed", "chain_head", "weights", "advisor_proposals")
    if not isinstance(recorded, dict) or not all(k in recorded for k in needed):
        return [*problems, "the plan holds no recorded inputs"]
    if "exec_sha256" not in recorded:
        return [*problems, "the plan records no exec_sha256 by job, so it was made before plans bound what a call runs; plan again"]
    try:
        weights = validate_weights({"planner": recorded["weights"]})
        if weights != recorded["weights"]:
            problems.append("the recorded weights are not in canonical form")
        signature = base64.b64decode(recorded["scope_signature"], validate=True)
        scope._public_key(pub).verify(signature, scope.canonical_bytes(recorded["scope"]))
    except (PlanError, scope.ScopeError, InvalidSignature, OSError, ValueError, TypeError, AttributeError) as exc:
        problems.append(f"recorded inputs do not check out: {type(exc).__name__}: {exc}")
        return problems
    from knight.schema import check_scope

    for p in check_scope({"scope": recorded["scope"]})[:5]:
        problems.append(f"the recorded scope does not match the scope schema: {p}")
    if recorded["scope"].get("engagement") != doc.get("engagement"):
        problems.append("the recorded scope is for another engagement")
    try:
        again = _assemble(doc["engagement"], recorded)
    except (PlanError, KeyError, TypeError, AttributeError) as exc:
        return [*problems, f"the plan cannot be recomputed: {exc}"]
    for field in ("rules", "advisor", "inputs", "skipped", "selected"):
        if doc.get(field) != again[field]:
            problems.append(f"{field} differs when recomputed")
            if field == "rules":
                problems.append(f"the plan was made with rule set {doc.get('rules')!r} and this version runs {again['rules']!r}; make a new plan")
    mine, theirs = doc.get("candidates"), again["candidates"]
    if not isinstance(mine, list) or len(mine) != len(theirs):
        problems.append(f"recomputing gives {len(theirs)} candidates, the plan holds {len(mine) if isinstance(mine, list) else 'none'}")
    else:
        for a, b in zip(mine, theirs, strict=True):
            if a != b:
                held = a if isinstance(a, dict) else {}
                fields = sorted(k for k in {*held, *b} if held.get(k) != b.get(k))
                problems.append(f"rank {b['rank']} differs when recomputed in {', '.join(fields)}: the plan holds {held.get('key')}, recomputing gives {b['key']}")
                break
    if doc.get("sha256") != again["sha256"]:
        problems.append("recomputing gives a different plan hash")
    if again["advisor"] == ADVISOR:
        # A plan whose advisor was off or never answered cannot hold what an advisor proposed.
        ranks = [c["rank"] for c in again["candidates"] if c["origin"] == "advisor"]
        if ranks:
            problems.append(f"the plan names no advisor, but holds advisor candidates at ranks {', '.join(str(r) for r in ranks)}")
    if "advisor" in recorded:
        problems += _advisor_replay(recorded)
    elif recorded["advisor_proposals"]:
        problems.append("the plan holds advisor proposals, but no advisor record they could come from")
    return problems


def _advisor_replay(recorded: dict[str, Any]) -> list[str]:
    """Read the recorded advisor reply again, with no model call, and compare what it gives with the recorded proposals.

    The proposals the plan holds plus those the gate dropped must be exactly
    what `advisor.intake` accepts from the recorded reply today, and the
    dropped ones must be dropped for the same reasons. This reads the
    catalog and the profiles, as taking the reply in did.
    """
    from knight import advisor

    rec, proposals = recorded["advisor"], recorded["advisor_proposals"]
    if not isinstance(rec, dict):
        return ["the recorded advisor record is not a mapping"]
    gate_dropped = rec.get("gate_dropped") if isinstance(rec.get("gate_dropped"), list) else []
    text = rec.get("reply")
    if rec.get("status") != "answered" or text is None:
        if proposals or gate_dropped:
            return ["the plan holds advisor proposals, but the advisor record holds no reply they could come from"]
        return []
    if not isinstance(text, str) or hashlib.sha256(text.encode("utf-8")).hexdigest() != rec.get("reply_sha256"):
        return ["the recorded advisor reply does not match its recorded sha256"]
    try:
        v = advisor_view(recorded)
        again = advisor.intake(text, v, recorded["weights"])
    except Exception as exc:  # noqa: BLE001 - any failure to read the reply again is a reason the plan does not reproduce
        return [f"the recorded advisor reply cannot be read again: {type(exc).__name__}: {exc}"]
    problems = []
    held = sorted([*proposals, *(d.get("proposal") for d in gate_dropped if isinstance(d, dict))], key=lambda p: p.get("n", 0) if isinstance(p, dict) else 0)
    if again["accepted"] != held:
        problems.append("the recorded advisor reply, read again, gives other proposals than the plan holds and the gate dropped")
    if again["dropped"] != rec.get("dropped") or again["reply_problems"] != rec.get("reply_problems") or [p["n"] for p in again["accepted"]] != rec.get("accepted"):
        problems.append("the recorded advisor reply, read again, drops other proposals or for other reasons than its record says")
    # Before the advisor's view held the failed crawls, a crawl past the cap was taken or dropped for another reason: say why the plan must be made again.
    recorded_drops = rec.get("dropped") if isinstance(rec.get("dropped"), list) else []
    was = {d["n"]: d.get("reasons") for d in recorded_drops if isinstance(d, dict) and type(d.get("n")) is int}
    for d in again["dropped"]:
        capped = f"duplicate: proposal {d['n']} repeats a crawl that failed "
        before = was.get(d["n"]) if isinstance(was.get(d["n"]), list) else []
        if any(r.startswith(capped) for r in d["reasons"]) and not any(isinstance(r, str) and r.startswith(capped) for r in before):
            problems.append(f"advisor proposal {d['n']} crawls an origin past the crawl cap; this plan was made before Knight checked the cap for the advisor; plan again")
    return problems



def against_chain(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Rebuild the plan's graph and jobs done from the local audit chain at its recorded head.

    Returns the problems found and `behind`, the number of chain entries
    written after the plan was made that change a fact, counted by
    `decision.moved`, the definition a claim uses: a plan that reproduces can
    still be stale. None when this machine holds no audit chain for the engagement.
    Only call this on a plan that passed `check`.
    """
    engagement, recorded = doc["engagement"], doc["recorded"]
    head = recorded["chain_head"]
    if not audit.chain_path(engagement).exists():
        return None
    try:
        # Every record the chain names, including newer ones, must still check out.
        graph.build(engagement)
    except graph.GraphError as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    try:
        # One verified read for everything said about entries after the plan's head.
        text = audit.read_text(engagement)
        if text is None:
            raise audit.AuditError("the chain disappeared while it was being read")
        entries = audit.verified_entries(text)
    except (audit.AuditError, OSError, UnicodeDecodeError) as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    if head is None:
        if recorded["graph"]["nodes"] or recorded["graph"]["edges"] or recorded["done"] or recorded["failed"]:
            return {"problems": ["the plan records facts but no audit chain entry they came from"], "behind": len(decision.moved(entries, None)), "newer": []}
        return {"problems": _advisor_chain(entries, recorded), "behind": len(decision.moved(entries, None)), "newer": _newer(entries)}
    if not isinstance(head, dict) or type(head.get("seq")) is not int:
        return {"problems": ["the plan's chain head is not a sequence number and hash"], "behind": 0, "newer": []}
    try:
        g = graph.build(engagement, upto=head["seq"])
    except graph.GraphError as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    problems = []
    if g["chain_head"] != head:
        problems.append(f"audit chain entry {head['seq']} is not the one the plan was built from")
    if {"nodes": g["nodes"], "edges": g["edges"]} != recorded["graph"]:
        problems.append("the recorded graph differs from the graph the audit chain gives at the plan's head")
    if g["done"] != recorded["done"]:
        problems.append("the recorded jobs done differ from those the audit chain gives at the plan's head")
    if g["failed"] != recorded["failed"]:
        problems.append("the recorded failed crawls differ from those the audit chain gives at the plan's head")
    try:
        # The whole chain and the head: moved checks the head against the chain before it counts.
        behind = len(decision.moved(entries, head))
    except decision.DecisionError as exc:
        # A head the chain does not hold is a problem; the graph check above may have named it already.
        behind = 0
        if not problems:
            problems.append(str(exc))
    newer = entries[head["seq"] + 1 :]
    return {"problems": problems + _advisor_chain(entries, recorded), "behind": behind, "newer": _newer(newer)}


def _advisor_chain(entries: list[dict[str, Any]], recorded: dict[str, Any]) -> list[str]:
    """The plan's advisor call and reply must be the ones the audit chain recorded, so a reply cannot be written in afterwards.

    The call must also have been asked about this plan's facts: the prompt is
    built again from the recorded inputs and its hash compared with the one
    the chain recorded for the call, so a real reply cannot be moved onto a
    plan made from other facts.
    """
    rec = recorded.get("advisor")
    if not isinstance(rec, dict) or rec.get("status") == "not_called":
        return []
    seq, back = rec.get("call_entry"), rec.get("reply_entry")
    call = entries[seq] if type(seq) is int and 0 <= seq < len(entries) else None
    if call is None or call.get("kind") != "advisor_call" or (call.get("data") or {}).get("model") != rec.get("model") or (call.get("data") or {}).get("provider") != rec.get("provider"):
        return ["the plan's advisor call is not the one the audit chain recorded at its entry"]
    from knight import advisor

    try:
        now = advisor.prompt_hashes(advisor_view(recorded))
    except Exception as exc:  # noqa: BLE001 - a prompt that cannot be built again is a reason the plan does not check out
        return [f"the plan's advisor prompt cannot be built again: {type(exc).__name__}: {exc}"]
    asked = call.get("data") or {}
    forged = "the plan's advisor call was asked about other facts than the plan holds: its prompt is not the one the audit chain recorded for the call"
    if "facts_sha256" in asked and "menu_sha256" in asked:
        # The facts come from the plan's own recorded inputs; the menu from this machine's catalog and profiles.
        if asked["facts_sha256"] != now["facts_sha256"]:
            return [forged]
        if asked["menu_sha256"] != now["menu_sha256"]:
            return ["the catalog or profiles changed since this plan was made, so the advisor's prompt cannot be checked against them; plan again"]
        if asked.get("prompt_sha256") != now["prompt_sha256"]:
            return ["the advisor's prompt text changed since this plan was made, in another version of Knight; plan again"]
    elif asked.get("prompt_sha256") != now["prompt_sha256"]:
        return [forged]
    reply = entries[back] if type(back) is int and 0 <= back < len(entries) else None
    data = (reply or {}).get("data") or {}
    if reply is None or reply.get("kind") != "advisor_reply" or data.get("call") != seq or data.get("reply_sha256") != rec.get("reply_sha256") or data.get("status") != rec.get("status"):
        return ["the plan's advisor reply is not the one the audit chain recorded for its call"]
    return []


def _claimed(c: dict[str, Any]) -> str:
    """A claim from decision.claims, in either chain shape, as plan check names it."""
    d = c.get("data") if isinstance(c.get("data"), dict) else {}
    return f"{str(d.get('plan_sha256'))[:12]} rank {d.get('rank')} run {d.get('run_id')}"


def _newer(entries: list[dict[str, Any]]) -> list[str]:
    """One line per audit chain entry written after the plan was made, each `decision.NO_FACT` kind marked as such."""
    lines = []
    for e in entries:
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        if e.get("kind") == "plan":
            what = f"{str(d.get('sha256'))[:12]} (recording a plan changes nothing)"
        elif e.get("kind") in ADVISOR_ENTRIES:
            what = f"{d.get('provider') or d.get('status') or ''} (an advisor call changes no fact)".strip()
        elif e.get("kind") in decision.NO_FACT:
            what = "(changes no fact)"
        elif e.get("kind") == decision.CLAIM:
            what = _claimed(next(decision.claims([e])))
        else:
            what = " ".join(str(d.get(k)) for k in ("status", "lane", "tool", "target") if d.get(k)) or str(d.get("reason") or d.get("lane") or "")
            # A call start that holds its claim names it as a plan_claim entry would.
            for c in decision.claims([e]):
                what = f"{what}; claims {_claimed(c)}"
        lines.append(f"entry {e.get('seq')}: {e.get('kind')} {what}".rstrip())
    return lines


def calls(doc: dict[str, Any], run_id: str) -> list[dict[str, Any]]:
    """The plan's candidates as calls for `knight run --calls`, each naming its plan and rank, so they start in plan order and are claimed against the recorded plan."""
    if not paths.safe_id(run_id):
        raise PlanError(f"run id {run_id!r} must be letters, digits, dot, dash or underscore")
    return [
        {"engagement": doc["engagement"], "run_id": run_id, "lane": c["lane"], "tool": c["tool"], "target": c["target"], "inputs": c["inputs"], "rank": c["rank"], "plan_sha256": doc["sha256"]} | _profile(c)
        for c in doc["candidates"]
    ]
