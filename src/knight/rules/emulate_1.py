"""Rule set emulate-1: an adversary profile's steps as invoke-atomic calls on the
signed scope's emulation hosts.

`knight plan --emulate <actor>` records the actor (its id, its file's SHA-256 and its steps, knight.actors) and the
tests the emulate image's allowlist names, and plan.compute hands this rule one `emulation` node with them and the
signed scope's emulation_hosts, start_state identities and accounts (id, target and credential kind; no handle). The
rule reads nothing else, and plans whatever the chain holds, since an emulation asks for its steps.

On a target that one emulation_hosts entry names, each step, in the actor's order, is one candidate when it is the
emulate lane's invoke-atomic step and names an Atomic test, its own (`test`) or one standing in for it (`substitute`),
that the recorded allowlist lists, technique and guid together; no test is ever picked by technique.
Any other step is a note in fixed words with ids alone: the step's number, its technique and its test. Each
recorded field is held to its pattern here too, since knight plan --check reads them from the plan file and not from
the actor reader. The step's number, padded, is the key's suffix, so the actor's order is the
plan's and two steps of one test stay two candidates.

An emulation host that is an IPv6 address plans nothing, with a note, since the image takes IPv4 alone.
Nor does a host written as a name, since the plan asks the gate before any name is resolved and the gate refuses an
emulate call to a name with no address: it is left out with a note, and the steps on the other hosts
plan.

The account a candidate signs in as is the one start_state identity the signed scope lists for its target, as the
gate's `matches` reads an account's target (one host, or an address or range that holds it), with credential kind
ssh_key (`account`, the set's account rule, which plan.compute applies to each ranked candidate); with
none, or more than one, no step on that target plans and a note says so. Pure: no clock, no files, no network.
"""

from __future__ import annotations

import ipaddress
import re
from decimal import Decimal
from typing import Any

from knight import naming
from knight.rules import common
from knight.rules.common import PlanError

RULE = "emulate.step"
EMULATION = "emulation"
LANE, TOOL, PROFILE, MODE = "emulate", "invoke-atomic", "run", "ssh"
SSH_KEY = "ssh_key"
PORT = 22
COST = {f"{LANE}/{TOOL}/{MODE}": 1}
ORDER = "fixed: the actor's steps in the actor's order"
TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ATOMIC_REF = re.compile(r"(T[0-9]{4}(?:\.[0-9]{3})?)/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
ACTOR_ID = re.compile(r"[a-z][a-z0-9-]{0,47}")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME_WORD = re.compile(r"[a-z][a-z0-9_-]{0,31}")
PREDICTIONS = ("alerted", "logged_silent", "invisible")
STEP_KEYS = frozenset({"technique", "lane", "tool", "prediction"})
MAX_STEPS = 64


def _node(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    found = [n for n in nodes if isinstance(n, dict) and n.get("kind") == EMULATION]
    if len(found) != 1:
        raise PlanError(f"an emulate-1 plan holds one {EMULATION} node, and this one holds {len(found)}")
    node = found[0]
    actor = node.get("actor")
    if (not isinstance(actor, dict) or set(actor) != {"id", "sha256", "steps"} or not isinstance(actor["id"], str)
            or not ACTOR_ID.fullmatch(actor["id"]) or not isinstance(actor["sha256"], str) or not SHA256.fullmatch(actor["sha256"])
            or not isinstance(actor["steps"], list) or not 1 <= len(actor["steps"]) <= MAX_STEPS):
        raise PlanError("the recorded actor is not an id, a file hash and 1 to 64 steps")
    return node


def _allowed(node: dict[str, Any]) -> set[str]:
    """The recorded allowlist as atomic_refs, each row held to its pattern; PlanError for a row out of it."""
    rows = node.get("allowlist")
    if not isinstance(rows, list):
        raise PlanError("the recorded allowlist is not a list")
    refs = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"technique", "guid"} or not isinstance(row["technique"], str)
                or not TECHNIQUE.fullmatch(row["technique"]) or not isinstance(row["guid"], str) or not GUID.fullmatch(row["guid"])):
            raise PlanError("a recorded allowlist row is not a technique id and a guid")
        refs.add(f"{row['technique']}/{row['guid']}")
    return refs


def _canonical(written: Any) -> str | None:
    try:
        return naming.canonical_target(written) if isinstance(written, str) else None
    except naming.GraphError:
        return None


def _hosts_target(node: dict[str, Any], target: str) -> bool:
    """Whether exactly one recorded emulation_hosts entry names the target as its host."""
    hosts = node.get("hosts")
    found = [e for e in hosts if isinstance(e, dict) and _canonical(e.get("host")) == target] if isinstance(hosts, list) else []
    return len(found) == 1


def _listed_for(written: Any, target: str) -> bool:
    """Whether an account written for `written` is listed for `target` as the gate's `matches` and accounts.listed read
    it: one host once canonical, or an address or range that holds it."""
    try:
        return isinstance(written, str) and common._matches_one(target, written)
    except naming.GraphError:
        return False


def _ipv6(target: str) -> bool:
    try:
        return ipaddress.ip_address(target).version == 6
    except ValueError:
        return False


def _is_name(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return True
    return False


def _identity(node: dict[str, Any], target: str) -> str | None:
    """The one start_state identity the recorded accounts list for the target with credential kind ssh_key, or None."""
    identities, accounts = node.get("identities"), node.get("accounts")
    if not isinstance(identities, list) or not isinstance(accounts, list):
        return None
    found = sorted({a["id"] for a in accounts
                    if isinstance(a, dict) and isinstance(a.get("id"), str) and a["id"] in identities
                    and a.get("kind") == SSH_KEY and _listed_for(a.get("target"), target)})
    return found[0] if len(found) == 1 else None


def _shaped(step: Any) -> bool:
    """Whether a recorded step holds each field the rule reads to its pattern."""
    if not isinstance(step, dict) or not STEP_KEYS <= set(step) <= STEP_KEYS | {"test", "substitute"}:
        return False
    if "test" in step and "substitute" in step:
        return False
    technique = step["technique"]
    ok = isinstance(technique, str) and TECHNIQUE.fullmatch(technique) is not None
    ok = ok and all(isinstance(step[k], str) and NAME_WORD.fullmatch(step[k]) for k in ("lane", "tool"))
    ok = ok and step["prediction"] in PREDICTIONS
    for key in ("test", "substitute"):
        ref = step.get(key)
        if ref is not None:
            m = ATOMIC_REF.fullmatch(ref) if isinstance(ref, str) else None
            ok = ok and m is not None and (m.group(1) == technique) == (key == "test")
    return bool(ok)


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule emulate.step for one target: the actor's steps that run here, in its order, and a note for each that does not."""
    node = _node(nodes)
    actor, allowed = node["actor"], _allowed(node)
    if not _hosts_target(node, target):
        return [], []
    if _ipv6(target):
        return [], [{"entry": target, "why": "this emulation host is an IPv6 address, and the emulate image takes IPv4 alone, "
                                              "so no step of the actor plans on it"}]
    if _is_name(target):
        return [], [{"entry": target, "why": "this emulation host is written as a name, and the gate takes an emulate call to an "
                                              "address alone, so no step of the actor plans on it; list it by its IPv4 address"}]
    if _identity(node, target) is None:
        return [], [{"entry": target, "why": "no single start_state identity with an ssh_key credential is listed for this "
                                              "emulation host, so no step of the actor plans on it"}]
    jobs, notes = [], []
    for n, step in enumerate(actor["steps"], start=1):
        if not _shaped(step):
            notes.append({"entry": target, "why": f"step {n} is not of its form, so it is not planned"})
            continue
        technique = step["technique"]
        if (step["lane"], step["tool"]) != (LANE, TOOL):
            notes.append({"entry": target, "why": f"step {n} ({technique}) is no emulate lane step of {TOOL}, so emulate-1 does not plan it"})
            continue
        ref = step.get("test") or step.get("substitute")
        if ref is None:
            notes.append({"entry": target, "why": f"unknown: step {n} ({technique}) names no Atomic test, so it is not planned"})
            continue
        if ref not in allowed:
            notes.append({"entry": target, "why": f"unknown: step {n} ({technique}) names {ref}, which the image's allowlist does not list"})
            continue
        stands = f", standing in for {technique}" if "substitute" in step else ""
        jobs.append({"rule": RULE, "lane": LANE, "tool": TOOL, "profile": PROFILE, "mode": MODE,
                     "inputs": {"session": MODE, "port": PORT, "test": ref}, "suffix": f"/step-{n:03d}",
                     "why": f"step {n} of actor {actor['id']}: test {ref}{stands}"})
    return jobs, notes


def account(candidate: dict[str, Any], nodes: list[dict[str, Any]]) -> str | None:
    """emulate-1's account rule: the test account an emulate.step candidate signs in as, from the signed scope alone
    (_identity), or None for a candidate of another rule."""
    if candidate.get("rule") != RULE:
        return None
    return _identity(_node(nodes), candidate["target"])


def _score(target: str, sc: dict[str, Any], w: dict[str, Any]) -> tuple[Decimal, dict[str, str]]:
    """The same priority for every step, so the fixed cost and the key's step number order the plan."""
    return Decimal(1), {"order": ORDER}
