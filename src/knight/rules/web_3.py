"""Rule set web-3: a flow a signed-in map walked to its end, run again with one of its steps left out.

web-3 plans the logic rule alone (on the steps below): no crawl of
web-1's and no swap of web-2's, so an engagement plans with web-1 or web-2 first and with web-3 once a map exists. Rule
web.step-skip plans playwright's variant profile, which runs one signed step list in full and then without step `skip`
(profiles/web/playwright.variant.yaml), from each workflow_map node of the graph (knight.graph):

- only from a map whose every step ran and whose last page held its marker: a flow that did not reach its end in full
  shows nothing by failing with a step left out;
- only when the last step changed something at the target. A flow that ends by reading a page, such as the last order,
  shows that page after any earlier order, and the judge calls it inconclusive (verify/workflow.py);
- for each step from the third to the one before the last that changed something there itself: a step that changed
  nothing is no check to pass by. A step counts, the last one too, when it is no open or capture and the map holds a
  request of it the judge would count (verify/workflow.py): named by method and path, answered 2xx or 3xx, and one that no
  other step of the map had taken, as a page's own POST is by every page. The
  lab's answer key gives the same rule (lab/answers/workflow.yaml);
- at most VARIANT_MAX of them for one map, the first in step order, with a note that names the rest;
- over http and on the lab alone, a target under LAB_SUFFIX, as the run loop holds the call (run.workflow_step);
- not again once the same call as the same account has finished, nor once it failed VARIANT_MAX_FAILURES times for a
  cause caps.COUNTED lists, web-1's crawl cap. Each map or step passed over is a note. A variant whose page opened a
  WebSocket (the failure relay_socket) is the target's doing too and is not counted here: the account's
  own count of sign-ins and the signature each call needs are what stop it.

A map's steps, account and marker are the operator's own signed inputs, never a page's words. The map node names the
finished job that holds them by its hash (job_sha256); a node that names a job not in the done list, or not the map's,
is refused, so no node can bring a step list of its own. The job names the map's account, which common_v2 carries onto
its candidate, and its key holds the account, the hash of the step list with its marker and the step left out, so two
accounts' maps of one flow give two candidates, and one flow mapped at two addresses of its target gives one. Each
candidate waits for its own signature: the profile is never-auto credential_use and data_change. Pure: no clock, no
files, no network.
"""

from __future__ import annotations

from typing import Any

from knight.rules.common import PlanError, _hash

VARIANT_RULE = "web.step-skip"
# The names the run loop puts on the lab network (scope.LAB_SUFFIX).
LAB_SUFFIX = ".lab.test"
FIRST_SKIP = 3  # parse.FIRST_SKIP: the sign-in and the open after it are never left out
READS = ("open", "capture")  # verify/workflow.READS: the step types that only read
VARIANT_MAX = 8  # step skips planned for one map
VARIANT_MAX_FAILURES = 2  # web-1's crawl cap (web_1.CRAWL_MAX_FAILURES)
VARIANT_CAUSES = {"tool_exit": "the browser tool exited with an error", "parser": "the parser refused its output"}
MAP_JOB = ("web", "playwright", "workflow")
VARIANT_JOB = ("web", "playwright", "variant")


def _job(entry: Any) -> tuple[Any, Any, Any]:
    return (entry.get("lane"), entry.get("tool"), entry.get("profile")) if isinstance(entry, dict) else (None, None, None)


def _mapped(node: dict[str, Any], target: str, done: list[dict[str, Any]]) -> dict[str, Any]:
    """The inputs of the finished map job `node` names by its hash, or PlanError when the done list holds no such job of
    the map's own target, port, scheme and account."""
    for job in done:
        if _job(job) == MAP_JOB and _hash(job) == node.get("job_sha256"):
            inputs = job.get("inputs")
            if (job.get("target") == target and job.get("account") == node.get("account") and isinstance(inputs, dict)
                    and isinstance(inputs.get("steps"), list) and isinstance(inputs.get("marker"), str)):
                return inputs
    raise PlanError("a workflow map in the graph names a job that is not a finished map in the plan's done list, so its steps are no operator's")


def _failures(target: str, failed: list[dict[str, Any]], inputs: dict[str, Any], account: Any) -> tuple[int, list[str]]:
    """How many times this call as this account failed on this target, and for which causes, as web-1 counts a crawl's."""
    n, causes = 0, set()
    for j in failed:
        if _job(j) == VARIANT_JOB and j.get("target") == target and j.get("inputs") == inputs and j.get("account") == account and type(j.get("failures")) is int:
            n += j["failures"]
            causes |= {c for c in j.get("causes") or [] if isinstance(c, str)}
    return n, sorted(causes)


def _took(node: Any, map_id: Any) -> bool:
    """Whether `node` is a request of the map `map_id` that changed something at the target as the judge counts it: one
    named by method and path, and answered 2xx or 3xx there."""
    if not isinstance(node, dict) or node.get("kind") != "workflow_step" or node.get("workflow") != map_id or node.get("state_changing") is not True:
        return False
    return (isinstance(node.get("method"), str) and isinstance(node.get("path_template"), str)
            and any(type(s) is int and 200 <= s <= 399 for s in node.get("statuses") or []))


def _changed(node: dict[str, Any], nodes: list[dict[str, Any]]) -> set[int]:
    """The steps of the map `node` that changed something at the target as the judge counts it (verify/workflow._changes)."""
    took = {(n["step"], n["method"], n["path_template"]) for n in nodes if _took(n, node["id"])}
    reads = {n for n, step in enumerate(node["steps"], 1) if step["type"] in READS}
    pages = {tuple(name) for step, *name in took if step in reads}
    return {step for step, *name in took if step not in reads and tuple(name) not in pages}


def _passed_over(node: dict[str, Any], target: str, changed: set[int]) -> str | None:
    """Why no step of the map is left out, or None when some may be."""
    steps = node["steps"]
    if node.get("scheme") != "http" or not target.endswith(LAB_SUFFIX):
        return "a signed-in flow runs over http on the lab alone"
    if not all(step["ran"] for step in steps):
        return "a step of it did not run whole, so it never reached its end; map it again"
    if node.get("marker_seen") is not True:
        return "its last page did not hold the marker, so it never reached its end; map it again"
    if len(steps) not in changed:
        return "its last step changed nothing at the target, or nothing that opening a page did not change too, so its last page would show the marker whatever was left out; end it on the step that does"
    if not any(FIRST_SKIP <= n < len(steps) for n in changed):
        return "no step between its first page and its last step changed anything at the target that opening a page did not, so there is none to leave out"
    return None


def _variants(node: dict[str, Any], target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]],
              failed: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule web.step-skip for one map: its jobs, and a note for the map or each step passed over."""
    mapped = _mapped(node, target, done)
    account, port, scheme = node["account"], node["port"], node["scheme"]
    flow = _hash([mapped["steps"], mapped["marker"]])
    where = f"the map of flow {flow[:12]} on {scheme} port {port} as {account}"
    changed = _changed(node, nodes)
    lost = node.get("requests_not_kept")
    short = [{"entry": target, "why": f"{where}: {lost} of its requests were past what the graph keeps, so a step that changed something may be missing here"}
             ] if type(lost) is int and lost > 0 else []
    why = _passed_over(node, target, changed)
    if why is not None:
        return [], [*short, {"entry": target, "why": f"{where} gives no step skip: {why}"}]
    skips = sorted(n for n in changed if FIRST_SKIP <= n < len(node["steps"]))
    jobs: list[dict[str, Any]] = []
    notes: list[dict[str, str]] = short
    for skip in skips[:VARIANT_MAX]:
        inputs = {"scheme": scheme, "port": port, "steps": mapped["steps"], "marker": mapped["marker"], "skip": skip}
        if any(_job(j) == VARIANT_JOB and j.get("target") == target and j.get("inputs") == inputs and j.get("account") == account for j in done):
            notes.append({"entry": target, "why": f"{where}, run without step {skip}, has finished, so no rule plans it again; run it by hand to try it again"})
            continue
        n, causes = _failures(target, failed, inputs, account)
        if n >= VARIANT_MAX_FAILURES:
            said = ", or ".join(VARIANT_CAUSES.get(c, c) for c in causes)
            notes.append({"entry": target, "why": f"{where}, run without step {skip}, failed {n} times ({said}), so no rule plans it again; run it by hand to retry"})
            continue
        jobs.append(
            {
                "rule": VARIANT_RULE,
                "lane": "web",
                "tool": "playwright",
                "profile": "variant",
                "mode": scheme,
                "inputs": inputs,
                "suffix": f"/variant/{port}/{account}/{flow[:32]}/{skip}",
                "why": f"{where} reached its end, and its step {skip} and its last step each changed something at the target",
                "account": account,
            }
        )
    if len(skips) > VARIANT_MAX:
        left = ", ".join(str(n) for n in skips[VARIANT_MAX:])
        notes.append({"entry": target, "why": f"{where} has {len(skips)} steps to leave out, and {VARIANT_MAX} are planned for one map; not planned: {left}"})
    return jobs, notes


def _rule_jobs(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]], failed: list[dict[str, Any]] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Rule set web-3 for one target: the step skips of each of its maps, or a note when it has none."""
    maps = sorted((n for n in nodes if isinstance(n, dict) and n.get("kind") == "workflow_map" and n.get("host") == f"host:{target}"),
                  key=lambda n: str(n["id"]))
    if not maps:
        return [], [{"entry": target, "why": "the graph holds no signed-in workflow map of it, and web-3 plans from one; run playwright's workflow profile first"}]
    jobs: list[dict[str, Any]] = []
    notes: list[dict[str, str]] = []
    for node in maps:
        planned, passed = _variants(node, target, done, nodes, list(failed))
        held = {job["suffix"] for job in jobs}
        jobs += [job for job in planned if job["suffix"] not in held]
        notes += [note for note in passed if note not in notes]
    return jobs, notes
