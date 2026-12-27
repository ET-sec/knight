"""Rule set web-2: web-1's rules, then one two-account read for each object the signed scope's access_control lists.

web-1's discovery and crawl rules are web-1's own code, called here and kept whole (rules/web_1.py), so web-2 finds
web apps exactly as web-1 does. Rule web.access-swap plans the sign-in tool's swap profile, which signs in as two test
accounts and reads one object as each (profiles/web/signin.swap.yaml), for each access_control item of the signed
scope (scope.access_control_problem checked each when the scope was signed and verified):

- only on a web app the graph has seen: a web_app node of the item's target with its port and scheme, so Knight plans
  a read only against what a crawl observed; an item on an app not seen is a note;
- over http only where the target is the lab's, a name under LAB_SUFFIX, the names the run loop puts on the lab
  network (a sign-in over http sends the password in clear, so it is held to the practice lab); an http
  item elsewhere is a note, and an address target never takes http here, since a pure rule cannot read the lab's
  subnets;
- not again once a swap with the same inputs and the same two accounts has finished on the target, nor once swaps with
  them on the target failed SWAP_MAX_FAILURES times for a cause the target produced, web-1's crawl cap:
  a note says so for each, and the operator runs it by hand to read it again. The accounts count because the signed
  list may name one object for two readers, with one marker, the owner's: graph._done_job keeps a swap's accounts on
  its job, so one reader's finished or capped swap never stops another's.

The job rule refuses nodes that hold more than one ACCESS_NODE: only the one _rank adds counts, so a graph that held a
node of that kind could not slip in objects the signed scope does not list.

The job names the item's account and owner_account, which common_v2 carries onto its candidate, and the read's
method is GET. A rule cannot see the scope, so _rank, web-2's ranking (RuleSet.rank), hands the job rule one node
more, ACCESS_NODE, a copy of the scope's list, and ranks with common_v2; no other set's ranking builds that node, so
no frozen set's job rule ever sees it. Pure: no clock, no files, no network.
"""

from __future__ import annotations

from typing import Any

from knight import naming
from knight.rules import common_v2, web_1
from knight.rules.common import JobRule, PlanError, Score

SWAP_RULE = "web.access-swap"
# The kind of the node _rank adds, which only this rule reads.
ACCESS_NODE = "access_control"
# The names the run loop puts on the lab network (run.network_for); http is planned only for a target under it.
LAB_SUFFIX = ".lab.test"
METHOD = "GET"
# A swap whose identical calls on the target failed this many times is not proposed again: web-1's crawl cap.
SWAP_MAX_FAILURES = web_1.CRAWL_MAX_FAILURES
# The counted causes, in the note's words.
SWAP_CAUSES = {"tool_exit": "the sign-in tool exited with an error", "parser": "the parser refused its output"}


def _access_node(sc: Any) -> dict[str, Any]:
    """The node for the signed scope's access_control list: a copy of each item, whose values are scalars (the scope
    schema), so no rule can change the recorded scope; an empty list when the scope holds none."""
    items = sc.get("access_control") if isinstance(sc, dict) else None
    return {"kind": ACCESS_NODE, "items": [dict(i) for i in items if isinstance(i, dict)] if isinstance(items, list) else []}


def _rank(sc: dict[str, Any], done: list[dict[str, Any]], w: dict[str, Any], nodes: list[dict[str, Any]], proposals: Any = (), failed: list[dict[str, Any]] = (), hashes: dict[str, Any] | None = None, *, jobs: JobRule, score: Score) -> dict[str, Any]:
    """web-2's ranking: common_v2's, its job rule handed the graph's nodes and the access_control node."""
    return common_v2._rank(sc, done, w, [*nodes, _access_node(sc)], proposals, failed, hashes, jobs=jobs, score=score)


def _spelled(target: Any) -> str | None:
    try:
        return naming.canonical_target(target) if isinstance(target, str) else None
    except naming.GraphError:
        return None


def _seen(nodes: list[dict[str, Any]], target: str, port: Any, scheme: Any) -> bool:
    """Whether the graph holds a web_app node of the target on this port and scheme."""
    return any(n.get("kind") == "web_app" and n.get("host") == f"host:{target}" and n.get("port") == port and n.get("scheme") == scheme
               for n in nodes if isinstance(n, dict))


def _accounts(entry: dict[str, Any]) -> tuple[Any, Any]:
    return entry.get("account"), entry.get("owner_account")


def _swap_failures(target: str, failed: list[dict[str, Any]], inputs: dict[str, Any], accounts: tuple[Any, Any]) -> tuple[int, list[str]]:
    """How many times swaps with these inputs and accounts on this target failed, and for which causes, as web-1 counts
    a crawl's."""
    n, causes = 0, set()
    for j in failed:
        if (isinstance(j, dict) and j.get("lane") == "web" and j.get("tool") == "signin" and j.get("target") == target
                and j.get("inputs") == inputs and _accounts(j) == accounts and type(j.get("failures")) is int):
            n += j["failures"]
            causes |= {c for c in j.get("causes") or [] if isinstance(c, str)}
    return n, sorted(causes)


def _swap_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule web.access-swap for one target: one swap job for each access_control item of the target, as the module says."""
    held = [n for n in nodes if isinstance(n, dict) and n.get("kind") == ACCESS_NODE]
    if len(held) > 1:
        raise PlanError("the web-2 job rule was handed more than one access_control node; only web-2's ranking adds one, so the graph may hold none of that kind")
    items = held[0]["items"] if held else []
    finished = [(j["inputs"], _accounts(j)) for j in done if isinstance(j, dict) and j.get("lane") == "web"
                and j.get("tool") == "signin" and j.get("target") == target and isinstance(j.get("inputs"), dict)]
    jobs: list[dict[str, Any]] = []
    notes: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict) or _spelled(item.get("target")) != target:
            continue
        scheme, port, path = item["scheme"], item["port"], item["path"]
        where = f"{scheme} port {port}"
        if scheme == "http" and not target.endswith(LAB_SUFFIX):
            notes.append({"entry": target, "why": f"access_control lists an object over {where}, and a sign-in goes over http only on the lab; list it over https to plan its swap"})
            continue
        if not _seen(nodes, target, port, scheme):
            notes.append({"entry": target, "why": f"access_control lists an object on {where}, and the graph has seen no web app there; crawl it to plan its swap"})
            continue
        inputs = {"scheme": scheme, "port": port, "method": METHOD, "object": path, "marker": item["marker"]}
        accounts = (item["account"], item["owner_account"])
        who = f"as {accounts[0]}, owned by {accounts[1]}"
        if (inputs, accounts) in finished:
            notes.append({"entry": target, "why": f"the swap of an object on {where} {who}, has finished, so no rule plans it again; run it by hand to read it again"})
            continue
        n, causes = _swap_failures(target, failed, inputs, accounts)
        if n >= SWAP_MAX_FAILURES:
            said = ", or ".join(SWAP_CAUSES.get(c, c) for c in causes)
            notes.append({"entry": target, "why": f"the swap of an object on {where} {who}, failed {n} times ({said}), so no rule plans it again; run it by hand to retry"})
            continue
        jobs.append(
            {
                "rule": SWAP_RULE,
                "lane": "web",
                "tool": "signin",
                "profile": "swap",
                "mode": scheme,
                "inputs": inputs,
                "suffix": f"/swap/{port}/{item['account']}/{item['owner_account']}{path}",
                "why": f"the signed scope lists an object on {where} for a two-account read, and the graph has seen that web app",
                "account": item["account"],
                "owner_account": item["owner_account"],
            }
        )
    return jobs, notes


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set web-2 for one target: web-1's jobs unchanged, then the swaps."""
    web, notes = web_1._rule_jobs(target, done, nodes, failed)
    swaps, more = _swap_jobs(target, done, nodes, failed)
    return web + swaps, notes + more
