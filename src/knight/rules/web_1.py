"""Rule set web-1: the scout-2 rules (a naabu sweep, a wider sweep, an nmap scan of the ports a sweep found), then
web.first-crawl, and the score every candidate of the set is ranked by.

These moved out of plan.py unchanged, so a plan made before the move and one made after it are the same bytes. The
module imports the standard library, knight.naming and knight.rules.common, and never plan.py, graph.py, records.py
or run.py. plan.py keeps every name here importable from it.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from knight import naming
from knight.rules.common import _six, _text, _tier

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
# The weights the score reads, under [planner] in config/knight.toml; plan.validate_weights holds a file to exactly these.
WEIGHT_KEYS = {"exploration_weight", "unreached_hops", "recon_likelihood", "recon_confidence", "tiers", "cost"}
# The highest weight one tier may carry. The tiers themselves are common.TIERS, since `_tier` there reads them.
TIER_MAX = Decimal(1000)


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
            where = naming.origin(j.get("inputs"))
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
        naming.origin(j.get("inputs"))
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
