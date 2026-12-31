"""Rule set actor-1: an adversary profile's steps, each planned in its own lane from a
frozen table, on the signed scope's own hosts.

`knight plan --emulate <actor> --rules actor-1` records what emulate-1's plans record: the actor (its id, its file's
SHA-256, its steps and, in format 2, its not_run list, knight.actors) and the tests the emulate image's allowlist names.
plan.compute hands this rule the one `emulation` node with them and the signed scope's emulation_hosts, start_state
identities and accounts. The rule reads nothing else, and plans whatever the chain holds, since an emulation asks for its
steps.

ROWS is the whole of what it may plan: one row for each lane and tool, with the profile, the mode and the fixed inputs
its call takes. A step of any other lane or tool is a note, so a step that names an infrastructure, a web or a staging-only
tool never plans here, and a row for one belongs in a new set. The two rows differ in where they run:

- the emulate lane's invoke-atomic step runs as emulate-1 plans it, by that set's own frozen helpers: on a host one
  emulation_hosts entry names, signed in as its one ssh_key identity, and only when the step names an Atomic test, its own
  or one standing in for it, that the recorded allowlist lists. A host written as a name or as an IPv6 address takes no
  such step, with a note, as under emulate-1, and stops no other host's steps;
- a step the technique screen denies is a note under both rows, by the numbers the plan records;
- the scout lane's nmap step is one scan of the top 100 ports of the same host, and only for the technique the row names,
  which nmap's own profile records: a scan is never planned under another technique's id. A profile is meant for the hosts
  listed for emulation, so no other host of the scope is scanned for it.

A step stood in for by the scope's assumed-breach start or by a written process check is a note and no call, and so is
each technique the actor lists under not_run. Each recorded field is held to its pattern here too, since knight plan
--check reads them from the plan file. Every note is in fixed words with ids alone. The notes stand on each emulation
host, or on every target of a scope that lists none, and a step that could run there but for the host says so by its number,
so a plan accounts for every step. When no rule plans a listed host, or the scope lists none and its targets are ranges
alone, the rule is never asked, and `unasked` says which of the two it is.

The step's number, padded, ends the job's key. The ranking sorts by cost, then by key, and both rows cost the same, so a
plan lists the emulate steps first and the scans after, each lane in the actor's order. Pure: no clock, no files, no network.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

from knight.rules import emulate_1
from knight.rules.common import PlanError

RULE = "actor.step"
EMULATE = (emulate_1.LANE, emulate_1.TOOL)
SCAN = ("scout", "nmap")
# What the set may plan, by lane and tool. `technique` is the one id a row plans a step of, or None for a row whose step
# names its Atomic test, which carries its own.
ROWS: dict[tuple[str, str], dict[str, Any]] = {
    EMULATE: {"profile": emulate_1.PROFILE, "mode": emulate_1.MODE, "inputs": {"session": emulate_1.MODE, "port": emulate_1.PORT}, "technique": None},
    SCAN: {"profile": None, "mode": "top100", "inputs": {"port_profile": "top100"}, "technique": "T1046"},
}
COST = {f"{lane}/{tool}/{row['mode']}": 1 for (lane, tool), row in ROWS.items()}
ORDER = "fixed: the actor's steps in the actor's order, lane by lane"
# knight.actors' START_STATE, PROCESS_CHECK and the reasons of its NOT_RUN, held equal by a test: no plan hashes that
# module, so the set keeps its own copy.
START_STATE = "start_state"
PROCESS_CHECK = re.compile(r"process_check:([a-z][a-z0-9-]{0,31})")
REASONS = ("command_and_control", "defense_impairment", "impact", "indicator_removal", "social_engineering")
# The numbers of the actor's steps the technique screen denies and that name no test, which plan.py records.
NEVER_RUN = "never_run"
NOT_RUN_KEYS = frozenset({"technique", "reason", "prediction"})
# How each note of this set begins, so `unasked` can tell a plan in which the rule was never asked.
NOTES = ("step ", "unknown: step ", "never run: step ", "refused: ", "not_run entry ")
UNASKED = "no step of actor {actor} is planned: no rule plans an emulation host that is excluded or a decoy"
UNLISTED = "no step of actor {actor} is planned: the scope lists no emulation host"


def _node(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    found = [n for n in nodes if isinstance(n, dict) and n.get("kind") == emulate_1.EMULATION]
    if len(found) != 1:
        raise PlanError(f"an actor-1 plan holds one {emulate_1.EMULATION} node, and this one holds {len(found)}")
    node = found[0]
    actor = node.get("actor")
    keys = {"id", "sha256", "steps"}
    if (not isinstance(actor, dict) or not keys <= set(actor) <= keys | {"not_run"} or not isinstance(actor["id"], str)
            or not emulate_1.ACTOR_ID.fullmatch(actor["id"]) or not isinstance(actor["sha256"], str)
            or not emulate_1.SHA256.fullmatch(actor["sha256"])
            or any(not isinstance(actor[k], list) or not 1 <= len(actor[k]) <= emulate_1.MAX_STEPS for k in ("steps", "not_run") if k in actor)):
        raise PlanError("the recorded actor is not an id, a file hash, 1 to 64 steps and, if any, 1 to 64 techniques not run")
    if not isinstance(node.get(NEVER_RUN, []), list):
        raise PlanError("the recorded never-run steps are not a list")
    return node


def _refused(actor: dict[str, Any]) -> list[str]:
    """A note for each technique the actor lists under not_run, in its order."""
    said = []
    for n, entry in enumerate(actor.get("not_run", []), start=1):
        ok = (isinstance(entry, dict) and set(entry) == NOT_RUN_KEYS and entry["prediction"] in emulate_1.PREDICTIONS
              and isinstance(entry["technique"], str) and emulate_1.TECHNIQUE.fullmatch(entry["technique"]) is not None
              and entry["reason"] in REASONS)
        said.append(f"refused: {entry['technique']} is never run ({entry['reason']})" if ok else f"not_run entry {n} is not of its form")
    return said


def _stood_in(step: Any) -> str | None:
    """What a step is stood in for by that is no Atomic test, in fixed words, or None. Any other substitute is None, and
    emulate-1's own check holds it to an Atomic test's form."""
    substitute = step.get("substitute") if isinstance(step, dict) else None
    if not isinstance(substitute, str):
        return None
    if substitute == START_STATE:
        return "the signed scope's assumed-breach start"
    check = PROCESS_CHECK.fullmatch(substitute)
    return f"the written check {check.group(1)}, which a person fills in" if check else None


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule actor.step for one target: the actor's steps that run here, and a note for each step and technique that does not."""
    node = _node(nodes)
    actor, allowed = node["actor"], emulate_1._allowed(node)
    host = emulate_1._hosts_target(node, target)
    listing = host or not node.get("hosts")
    blocked = None if host else "the scope lists no emulation host"
    if host and emulate_1._ipv6(target):
        blocked = "this emulation host is an IPv6 address, and the emulate image takes IPv4 alone"
    elif host and emulate_1._is_name(target):
        blocked = "this emulation host is written as a name, and the gate takes an emulate call to an address alone; list it by its IPv4 address"
    elif host and emulate_1._identity(node, target) is None:
        blocked = "no single start_state identity with an ssh_key credential is listed for this emulation host"
    jobs: list[dict[str, Any]] = []
    said: list[str] = []
    for n, step in enumerate(actor["steps"], start=1):
        stood = _stood_in(step)
        # emulate-1's check knows one kind of substitute, an Atomic test, so a step with another is held to it without that key.
        if (stood and "test" in step) or not emulate_1._shaped({k: v for k, v in step.items() if k != "substitute"} if stood else step):
            said.append(f"step {n} is not of its form, so it is not planned")
            continue
        technique, where = step["technique"], (step["lane"], step["tool"])
        # Asked before the table: the scan's row plans a step that names no test, so a denied one would run here.
        if n in node.get(NEVER_RUN, []):
            said.append(f"never run: step {n} ({technique}) is a technique the emulate lane denies, so it is listed and no test of it is planned")
            continue
        if stood:
            said.append(f"step {n} ({technique}) is stood in for by {stood}, so no call of it is planned")
            continue
        row = ROWS.get(where)
        if row is None:
            said.append(f"unknown: step {n} ({technique}) is a step of {where[0]}/{where[1]}, which actor-1 plans no call of")
            continue
        ref = step.get("test") or step.get("substitute")
        if where == EMULATE:
            if ref is None:
                said.append(f"unknown: step {n} ({technique}) names no Atomic test, so it is not planned")
                continue
            if ref not in allowed:
                said.append(f"unknown: step {n} ({technique}) names {ref}, which the image's allowlist does not list")
                continue
            if blocked:
                said.append(f"step {n} ({technique}) is not planned: {blocked}")
                continue
            inputs = {**row["inputs"], "test": ref}
            what = f"test {ref}" + (f", standing in for {technique}" if "substitute" in step else "")
        else:
            if ref is not None or technique != row["technique"]:
                said.append(f"unknown: step {n} ({technique}) is no plain {row['technique']} step, the one actor-1 plans in {where[0]}/{where[1]}")
                continue
            if not host:
                said.append(f"step {n} ({technique}) is not planned: {blocked}")
                continue
            inputs = dict(row["inputs"])
            what = f"{where[1]}'s {row['mode']} scan for {technique}"
        jobs.append({"rule": RULE, "lane": where[0], "tool": where[1], "profile": row["profile"], "mode": row["mode"], "inputs": inputs,
                     "suffix": f"/step-{n:03d}", "why": f"step {n} of actor {actor['id']}: {what}"})
    said += _refused(actor)
    return jobs, [{"entry": target, "why": why} for why in said] if listing else []


def account(candidate: dict[str, Any], nodes: list[dict[str, Any]]) -> str | None:
    """actor-1's account rule: the test account an emulate step signs in as, as emulate-1 names it, and None for a scan or a
    candidate of another rule."""
    if candidate.get("rule") != RULE or (candidate.get("lane"), candidate.get("tool")) != EMULATE:
        return None
    return emulate_1._identity(_node(nodes), candidate["target"])


def unasked(ranked: dict[str, Any], targets: list[Any], nodes: list[dict[str, Any]]) -> list[dict[str, str]]:
    """actor-1's unasked rule: one skip for each emulation host the scope lists, or for each target of a scope that lists
    none, when the job rule was asked about no host it answers for. The rule sees no exclusion, so without this the plan
    would hold no call of the profile and no word of it. A rule that is asked gives a call or a note for each step."""
    if ranked["candidates"] or any(str(s.get("why")).startswith(NOTES) for s in ranked["skipped"]):
        return []
    node = _node(nodes)
    hosts = node.get("hosts")
    listed = [e["host"] for e in hosts if isinstance(e, dict) and isinstance(e.get("host"), str)] if isinstance(hosts, list) else []
    why = (UNASKED if listed else UNLISTED).format(actor=node["actor"]["id"])
    return [{"entry": place, "why": why} for place in listed or [t for t in targets if isinstance(t, str)]]


def _score(target: str, sc: dict[str, Any], w: dict[str, Any]) -> tuple[Decimal, dict[str, str]]:
    """The same priority for every step, so the fixed cost and the key order the plan."""
    return Decimal(1), {"order": ORDER}
