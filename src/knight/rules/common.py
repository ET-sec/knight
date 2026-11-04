"""What every rule set shares: the planner's copy of the gate's scope rules, the targets a scope names, the advisor's
proposals as candidates, the ranking and the exact decimals a score is held in.

These moved out of plan.py unchanged, so a plan made before the move and one made after it are the same bytes.
`_rank` takes the rule set's job rule and score as arguments, so the ranking calls the rules of the set a plan names.
plan.py keeps every name here importable from it, and a test that replaces one of these functions through plan.py
replaces it here too (plan._Forwarding). This module imports the standard library, knight.addresses and knight.naming,
and nothing that changes for a reason no rule has: never plan.py, graph.py, records.py or run.py.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation
from typing import Any, Callable

from knight import addresses, naming

# A rule set's job rule: for one target, the jobs it proposes and the skipped notes beside them.
JobRule = Callable[[str, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]], tuple[list[dict[str, Any]], list[dict[str, str]]]]
# A rule set's score: a target's priority and the factors a plan prints for it.
Score = Callable[[str, dict[str, Any], dict[str, Any]], tuple[Decimal, dict[str, str]]]

ORIGINS = {"rule": 0, "advisor": 1}
# The advisor's limits (docs/how-knight-decides.md, "The advisor's limits"); advisor.py reads them through plan.py.
ADVISOR_MAX_PROPOSALS = 5
ADVISOR_WHY_MAX = 200
ADVISOR_KEYS = {"n", "lane", "tool", "profile", "ref", "target", "inputs", "cost_key", "why"}
NAME = re.compile(r"[a-z0-9_-]{1,64}")
SIX = Decimal("0.000001")
# One explicit arithmetic context, so no caller's decimal settings can change a score.
CONTEXT = Context(prec=28, rounding=ROUND_HALF_EVEN)
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
# The asset tiers a scope names. `_tier` reads them here, so web_1.py and plan.validate_weights read them from here too.
TIERS = ("crown_jewel", "standard", "low")
DEFAULT_TIER = "standard"
# The gate's own patterns (policy/gate.rego), so the planner proposes only what the gate could allow.
GATE_IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
GATE_IPV6 = re.compile(r"[0-9a-f:.]+")
GATE_HOSTNAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
COST_KEY = re.compile(r"[a-z0-9_-]+/[a-z0-9_-]+/[a-z0-9_-]+")


class PlanError(Exception):
    """A plan cannot be made, or a recorded plan does not reproduce."""


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _six(value: Decimal) -> Decimal:
    return value.quantize(SIX, rounding=ROUND_HALF_EVEN)


def _text(value: Decimal) -> str:
    return format(_six(value), "f")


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


# --- the planner's copy of the gate's scope rules -------------------------------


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
    if _gate_is_ip(spelled) and naming._ip(spelled) is None:
        return "not a host name, an IP address or a range"
    if not _gate_is_ip(spelled) and not GATE_HOSTNAME.fullmatch(spelled):
        return "not a single host the gate accepts"
    if _gate_is_ip(spelled) and _gate_translated(ipaddress.ip_address(naming._ip(spelled))):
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
        ip = naming._ip(target)
        return ip is not None and ipaddress.ip_address(ip) in net
    if "/" in entry:
        return False
    # An address matches by value, whatever its spelling; a name matches by its canonical spelling alone.
    return ((naming._ip(entry) if _gate_is_ip(entry) else None) or entry) == target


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
        target = naming.canonical_target(entry)
        if target in targets:
            continue
        if _matches(target, sc.get("excluded") or [], sc.get("resolved")):
            skipped.append({"entry": entry, "why": "excluded by the scope"})
        elif _matches(target, sc.get("flagged_decoys") or [], sc.get("resolved")):
            skipped.append({"entry": entry, "why": "flagged as a decoy by the scope"})
        else:
            targets.append(target)
    return targets, sorted(skipped, key=lambda s: (s["entry"], s["why"]))


# --- the advisor's proposals and the ranking -------------------------------------


def _advisor_target(target: Any, sc: dict[str, Any]) -> str | None:
    """Why a recorded advisor proposal's target is not one the scope allows as a single host, or None."""
    if not isinstance(target, str) or not target.isascii() or "/" in target or _single_host_problem(target) is not None:
        return "is not a single host name or IP address"
    if naming.canonical_target(target) != target:
        return "is not in canonical form"
    resolved = sc.get("resolved")
    if _matches(target, sc.get("excluded") or [], resolved):
        return "is excluded by the scope"
    if _matches(target, sc.get("flagged_decoys") or [], resolved):
        return "is flagged as a decoy by the scope"
    if not _matches(target, [t for t in sc.get("targets") or [] if isinstance(t, str)]):
        return "is outside the scope"
    return None


def _advisor_rows(proposals: Any, sc: dict[str, Any], w: dict[str, Any], score: Score) -> list[dict[str, Any]]:
    """Candidates from the advisor's recorded proposals, scored by the same formula and factors as rule candidates.

    The proposals were checked against the view, the menu and the profiles
    when they were taken in (advisor.intake). Here, with no files, each is
    checked again for everything the plan itself can see: its shape, a target
    the scope allows, and a cost the weights hold. A recording that fails is
    refused, never planned around. `score` is the rule set's own.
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
        if not isinstance(cost_key, str) or not COST_KEY.fullmatch(cost_key) or not cost_key.startswith(f"{lane}/{tool}/"):
            raise PlanError(f"advisor proposal {n} names cost {cost_key!r}, which is not lane/tool/profile for its own lane and tool")
        if cost_key not in w["cost"]:
            raise PlanError(f"no cost for {cost_key} in the weights; a job is never given a guessed cost")
        priority, factors = score(target, sc, w)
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


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """The ranked candidates, the skipped notes and the selected key, from the rule set's job rule and score."""
    refused = _gate_refuses_scope(sc)
    if refused:
        raise PlanError(f"the gate refuses every call against this scope: {refused}")
    targets, skipped = _targets(sc)
    rows = []
    for target in targets:
        planned, notes = jobs(target, done, nodes, failed)
        skipped = skipped + notes
        for job in planned:
            cost_key = f"{job['lane']}/{job['tool']}/{job['mode']}"
            if cost_key not in w["cost"]:
                raise PlanError(f"no cost for {cost_key} in the weights; a job is never given a guessed cost")
            priority, factors = score(target, sc, w)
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
        rows += _advisor_rows(proposals, sc, w, score)
    keys = [r["key"] for r in rows]
    if len(set(keys)) != len(keys):
        raise PlanError("two candidates share a job key, so the order would not be total")
    for r in rows:
        # What the job's call runs, from the recorded hashes by job key; None until make has read them (plan._bind).
        r["exec_sha256"] = (hashes or {}).get(r["key"])
    rows.sort(key=lambda r: (-Decimal(r["priority"]), r["cost"], ORIGINS[r["origin"]], r["key"]))
    candidates = [{"rank": n, **r} for n, r in enumerate(rows, start=1)]
    return {"candidates": candidates, "skipped": sorted(skipped, key=lambda s: (s["entry"], s["why"])), "selected": candidates[0]["key"] if candidates else None}
