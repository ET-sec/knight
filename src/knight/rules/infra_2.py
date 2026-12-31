"""Rule set infra-2: web-1's rules, then nuclei's three wide template sets on each HTTP origin nmap identified.

web-1's discovery and crawl rules are web-1's own code, called here and kept whole (rules/web_1.py), and the failure cap
is rules/caps.py's. Rule infra.nuclei plans one call for each origin and each of detect, a scan, and default-logins and file-read,
which are exploit class, with every template of the set. infra-1 plans kev-verify in file-read's place; file-read holds its one
template and more, so this set never plans both. Planning a call allows none: policy/gate.rego asks a signed
approval for each of the two exploit sets, at every autonomy level, and `knight plan` lists them as needing one. Pure: no
clock, no files, no network.
"""

from __future__ import annotations

from typing import Any

from knight import naming
from knight.rules import caps, web_1

RULE = "infra.nuclei"
LANE, TOOL = "infra", "nuclei"
# Three of the image's sets, each a catalog profile of its own, the scan before the two that need a signature.
SETS = ("detect", "default-logins", "file-read")
# Which templates of a set a call runs: every one.
PICK = "all"
# At most this many calls of one target in one plan: every set on 16 origins.
MAX_JOBS = 48
FAILURE_CAP = 2


def _port(value: Any) -> int | None:
    """A TCP port as a whole number from 1 to 65535, or None; a boolean is no port."""
    return value if type(value) is int and 1 <= value <= 65535 else None


def cap_key(job: dict[str, Any]) -> tuple[Any, ...]:
    """Which failed jobs count together: the lane, the tool, the target, the port and the template set."""
    inputs = job.get("inputs") if isinstance(job.get("inputs"), dict) else {}
    target, named = job.get("target"), job.get("profile")
    return (job.get("lane"), job.get("tool"), target if isinstance(target, str) else None, _port(inputs.get("port")), named if isinstance(named, str) else None)


def _at_cap(job: dict[str, Any], n: int, causes: list[str], cap: int) -> str:
    """The skipped note for a job at its cap, with its set and port; the causes are caps.COUNTED words, the only ones counted."""
    return f"{job['lane']}/{job['tool']}/{job['profile']} on port {job['inputs']['port']} failed {n} times ({', '.join(causes)}), at the cap of {cap} this rule set sets, so no rule plans it again; run it by hand to retry"


def _nuclei_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule infra.nuclei: one call of each template set at each open TCP port where nmap found HTTP or HTTPS by probing.

    The port is read as rule web.first-crawl reads it (web_1._http_scheme), so a port only a sweep saw gets none. A
    finished call of the same set, scheme and port on the target is not planned again, whoever ran it, unless it ran only the
    templates of some severity and up. At most MAX_JOBS per target, lowest port first, under the failure cap.
    """
    ran = {
        (naming.origin(j.get("inputs")), j.get("profile"))
        for j in done
        if isinstance(j, dict) and j.get("lane") == LANE and j.get("tool") == TOOL and j.get("target") == target
        and (j.get("inputs") or {}).get("checks", PICK) == PICK
    }
    found = sorted(
        {
            (scheme, n["port"])
            for n in nodes
            if isinstance(n, dict)
            and n.get("kind") == "service"
            and n.get("host") == f"host:{target}"
            and n.get("protocol") == "tcp"
            and n.get("state") == "open"
            and _port(n.get("port")) is not None
            and (scheme := web_1._http_scheme(n)) is not None
        },
        key=lambda o: (o[1], o[0]),
    )
    jobs = [
        {
            "rule": RULE,
            "lane": LANE,
            "tool": TOOL,
            "profile": name,
            "mode": scheme,
            "inputs": {"scheme": scheme, "port": port, "checks": PICK},
            "suffix": f"/{port}/{name}",
            "why": f"port {port} speaks {scheme.upper()} and no nuclei call of the {name} set has finished there",
        }
        for scheme, port in found
        for name in SETS
        if ((scheme, port), name) not in ran
    ]
    kept, notes = caps.capped(jobs, target, list(failed), FAILURE_CAP, cap_key, say=_at_cap)
    if len(kept) > MAX_JOBS:
        notes.append({"entry": target, "why": f"{len(kept) - MAX_JOBS} more nuclei calls wait for the next plan"})
    return kept[:MAX_JOBS], notes


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set infra-2 for one target: web-1's jobs unchanged, then the nuclei calls."""
    web, notes = web_1._rule_jobs(target, done, nodes, failed)
    nuclei, own = _nuclei_jobs(target, done, nodes, failed)
    return web + nuclei, notes + own
