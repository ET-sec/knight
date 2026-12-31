"""The selector: candidate rules, the priority formula and a fixed tie-break.

The rules and the formula live in the rule set a plan names (rules/__init__.py): web-1's own rules and score in
rules/web_1.py, and what every set shares, the planner's copy of the gate's scope rules and the ranking, in
rules/common.py. This module picks the set by id, ranks with it, and makes, writes and checks the plan.

Given the same inputs, `make` returns the same plan, byte for byte, on any
machine (docs/decisions/0010-deterministic-selector.md). The inputs are the
signed scope, the attack graph, the jobs already done, the planner weights in
`config/knight.toml` (each rule set reads its own table), the rule set's id and,
for a knight-plan/2 plan, the hash of each module its rules import, the
advisor's proposals and, for each candidate's job key, the exec_sha256 of what its call runs (binding.py), which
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
machines and keys while the decision does not. The scope signature is the
scope's `.sig` as the signer pair's format 2 document, and `check` re-verifies
it with both halves of the public pair. A plan made before the pair recorded
the Ed25519 half's signature in base64; `check` reads that only when its
caller asks for history (`knight plan --check`), with the pair's Ed25519 half
while the allowance register holds t1-23. `check` re-verifies
the scope schema too, re-hashes the inputs and recomputes the plan from them;
any difference, down to one rank, fails it, and for a knight-plan/2 plan it
names each rule module whose hash differs. `against_chain` then rebuilds the
graph, the jobs done and the failed jobs from the local audit chain as it
stood at that entry (the failed jobs of every lane for a knight-plan/2 plan,
the web lane's for a knight-plan/1 plan), so a forged `done` or `failed` list
or graph fails too. The weights are the operator's
own file and are not signed: a plan proves which weights it used, not that
they were the defaults.
"""

from __future__ import annotations

import copy
import hashlib
import re
import stat
import sys
import tomllib
from datetime import UTC, datetime
from decimal import InvalidOperation, localcontext
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from knight import audit, authorize, binding, daemons, decision, emulate_screen, gate, graph, kb, opa, paths, profile, records, scope, signer
from knight import rules as rulesets
from knight.gate import repo_root
from knight.rules import common, hashing, web_1
from knight.rules.common import CONTEXT, PlanError, _hash

# The format `make` writes. A knight-plan/2 plan records the SHA-256 of each module its rule set declares
# (rules/hashing.py), so `check` names a module edited since the plan was made. A knight-plan/1 plan records none, was
# always made with web-1, and still checks: `check` recomputes it with web-1 and the inputs that format records.
FORMAT_1 = "knight-plan/1"
FORMAT = "knight-plan/2"
FORMATS = (FORMAT_1, FORMAT)
FORMAT_1_RULES = "web-1"
# The rule sets a Knight could plan with before swap jobs named their accounts (that change). web-2, whose own rule
# plans swaps, came with those names, and so does every set after it, so a plan of any set but these whose swap jobs
# name no account was changed after it was made.
UNNAMED_ACCOUNT_RULES = frozenset({"web-1", "ai-1", "ai-2", "mcp-1", "verify-ai-1"})
# The rule set a plan is made with when its caller names none (rules/__init__.py).
RULES = rulesets.DEFAULT
ADVISOR = "off"
# The one rule set an advisor round runs under: advisor.view, its checks and the replay in `check` rank with it.
ADVISOR_RULES = "web-1"
# The one rule set that plans from a verification request, the calls of one knight verify --ai run
# (rules/verify_ai_1.py), and the node compute hands its job rule beside the graph's.
VERIFY_RULES = "verify-ai-1"
# The rule set whose graph is built from the knowledge base (KB) of milestone M7, and the recorded input that holds what was
# read of it: each file's SHA-256 by its name, and the rows, each sink import name with the KB ids that list it.
KB_RULES = "re-2"
KB_INPUT = "knowledge_base"
VERIFICATION = "verification"
# The two rule sets that plan an adversary profile's steps, and the recorded input and node they read: the actor (id, file
# hash and steps, knight.actors.recorded) and the emulate image's allowlisted tests, from `knight plan --emulate <actor>`.
# No other set takes it, and those take nothing else. emulate-1, the default (rules/emulate_1.py), plans the emulate
# lane's steps of a format 1 actor; actor-1 (rules/actor_1.py) plans each step in its own lane and reads both formats.
EMULATE_RULES = "emulate-1"
ACTOR_RULES = "actor-1"
EMULATION_RULES = (EMULATE_RULES, ACTOR_RULES)
EMULATION = "emulation"
# Where the actor files are, under the repository root (a top-level folder, not under profiles/).
ACTORS = "actors"
# The emulation technique screen's reviewed table (docs/tools/emulate.md), which
# scripts/check_repo.py holds the image's allowlist to and knight plan --emulate holds each actor step to.
SCREEN = "config/emulate-techniques.yaml"
_SCREEN_KEYS = frozenset({"format", "denied_tactics", "denied_techniques", "techniques"})
# The recorded emulation input's third key, only when the actor holds such a step, so every other plan keeps its bytes: the
# numbers of the steps whose own technique the screen denies and that name nothing to run in its place.
NEVER_RUN = "never_run"
_SCREEN_TACTIC = re.compile(r"TA[0-9]{4}")
_SCREEN_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
_SCREEN_SHA256 = re.compile(r"[0-9a-f]{64}")
# The recorded input a rule set that reads it plans from (RuleSet.unfinished): the jobs a call tried and never finished
# (graph.unfinished), and the node compute hands that set's ranking. A plan of any other set holds neither.
UNFINISHED = "unfinished"
# Audit chain entries for an advisor call change no fact a plan is made from.
ADVISOR_ENTRIES = ("advisor_call", "advisor_reply")

# Every name that moved to rules/common.py or rules/web_1.py, by the module that now holds it. Each stays readable
# here, as advisor.py, authorize.py, estimate.py and the tests read it, and `_Forwarding` below makes a replacement
# set through this module in the module that holds the name too, so a stand-in for plan._matches is the one the
# rules call.
_MOVED: dict[str, ModuleType] = {
    **dict.fromkeys(
        (
            "ORIGINS", "ADVISOR_MAX_PROPOSALS", "ADVISOR_WHY_MAX", "ADVISOR_KEYS", "NAME", "SIX", "CONTEXT", "MAPPED",
            "TIERS", "DEFAULT_TIER", "GATE_IPV4", "GATE_IPV6", "GATE_HOSTNAME", "COST_KEY", "PlanError", "_hash",
            "_six", "_text", "_decimal", "_whole", "_network", "_gate_canonical", "_gate_is_ip", "_gate_valid_entry",
            "_single_host_problem", "_gate_translated", "_gate_refuses_scope", "_matches_one", "_matches", "_tier",
            "_targets", "_advisor_target", "_advisor_rows", "_rank",
        ),
        common,
    ),
    **dict.fromkeys(
        (
            "DEFAULT_PORT_PROFILE", "SWEEPS", "MAX_LISTED", "CRAWL_MAX_PAGES", "MAX_CRAWLS", "CRAWL_MAX_FAILURES",
            "HTTP_NAMES", "TLS_NAMES", "WEIGHT_KEYS", "TIER_MAX", "CAUSES", "_unidentified", "_http_scheme",
            "_crawl_causes", "_crawl_failures", "_web_jobs", "_rule_jobs", "_score",
        ),
        web_1,
    ),
}
globals().update({name: getattr(owner, name) for name, owner in _MOVED.items()})


class _Forwarding(ModuleType):
    """This module, where setting a moved name sets it in the module that holds it as well, and undoing it undoes both."""

    def __setattr__(self, name: str, value: Any) -> None:
        owner = _MOVED.get(name)
        if owner is not None:
            setattr(owner, name, value)
        super().__setattr__(name, value)


sys.modules[__name__].__class__ = _Forwarding


# --- weights ---------------------------------------------------------------------


def _rule_set(rules: str) -> rulesets.RuleSet:
    """The rule set registered under this exact id, or PlanError naming the ids this version holds."""
    try:
        return rulesets.get(rules)
    except rulesets.RuleSetError as exc:
        raise PlanError(str(exc)) from exc


def validate_weights(doc: Any, rules: str = rulesets.DEFAULT) -> dict[str, Any]:
    """The named rule set's planner weights in canonical form, or PlanError. Unknown keys are refused, never ignored.

    The set reads its own table (`rules.weights_table`: `[planner]` for web-1, `[rules."<id>".planner]` for any other)
    and holds it to its own schema, so a key another set adds is refused here, never accepted for this set.
    """
    rule_set = _rule_set(rules)
    table = doc
    for name in rulesets.weights_table(rule_set.id):
        table = table.get(name) if isinstance(table, dict) else None
    if not isinstance(table, dict):
        raise PlanError(f"weights have no {rulesets.weights_table_name(rule_set.id)} table")
    return rule_set.weights(table)


def _rule_tables(doc: dict[str, Any]) -> None:
    """Refuse a `[rules]` table that names a set this version does not hold, web-1's own id (web-1 reads `[planner]`),
    or a set table that holds anything but its planner table."""
    if "rules" not in doc:
        return
    sets = doc["rules"]
    if not isinstance(sets, dict):
        raise PlanError("[rules] must be a table of rule set tables")
    for id, table in sets.items():
        name = f'[rules."{id}"]'
        if id == rulesets.PLANNER_TABLE_SET:
            raise PlanError(f"{id} reads its weights from [planner], so a {name} table is refused")
        if id not in rulesets.RULE_SETS:
            raise PlanError(f"{name} names a rule set this version does not hold; it holds {', '.join(sorted(rulesets.RULE_SETS))}")
        if not isinstance(table, dict) or set(table) - {"planner"}:
            found = sorted(table) if isinstance(table, dict) else type(table).__name__
            raise PlanError(f"{name} may hold only a planner table, found {found}")


def load_weights(path: Path | None = None, rules: str = rulesets.DEFAULT) -> dict[str, Any]:
    """The named rule set's weights from a weights file (config/knight.toml by default), in canonical form.

    Only the planner tables are read: `[planner]` and `[rules]`. Every `[rules."<id>"]` table must name a set this
    version holds and hold only its planner table, whichever set is asked for; the named set's table must then pass
    its schema. Other tables of the file, such as `[authorization]` and `[advisor]`, are left to their own readers.
    """
    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PlanError(f"cannot read weights {path}: {exc}") from exc
    _rule_tables(doc)
    return validate_weights(doc, rules)


# --- candidates ------------------------------------------------------------------

# The node `compute` hands every job rule beside the graph's: a copy of the signed scope's ai_endpoints and mcp_servers
# lists, and nothing else. web-1 reads no node of this kind, so its plans are what they were.
SCOPE_LISTS = "scope_lists"


def _scope_lists(sc: Any) -> dict[str, Any]:
    """The scope_lists node for a recorded scope: each list copied as the scope holds it, an empty list when it holds none."""
    sc = sc if isinstance(sc, dict) else {}
    return {"kind": SCOPE_LISTS, "ai_endpoints": copy.deepcopy(sc.get("ai_endpoints", [])), "mcp_servers": copy.deepcopy(sc.get("mcp_servers", []))}


# The node `compute` hands every job rule after scope_lists when the signed scope's campaign block holds a steer menu:
# a copy of campaign.steer and nothing else, each menu's reader filled in as true where the menu leaves it out,
# so a rule never derives that default itself. A scope with no menu gets no node, so every plan made from
# one keeps its nodes and its hash; web-1, ai-1 and mcp-1 read no node of this kind. A menu's notebook switch is
# carried only when it is true and gets no default, so a menu that leaves it out or sets it false gives the node it
# gave before the switch existed, and no plan hash moves.
STEER_MENU = "steer_menu"


def _steer_menu(sc: Any) -> dict[str, Any] | None:
    """The steer_menu node for a recorded scope, or None when its campaign block holds no steer menu."""
    block = sc.get("campaign") if isinstance(sc, dict) else None
    if not isinstance(block, dict) or "steer" not in block:
        return None
    steer = copy.deepcopy(block["steer"])
    for menu in steer if isinstance(steer, list) else []:
        if isinstance(menu, dict) and "reader" not in menu:
            menu["reader"] = True
        if isinstance(menu, dict) and "notebook" in menu and menu["notebook"] is not True:
            del menu["notebook"]
    return {"kind": STEER_MENU, "steer": steer}


def _verification(recorded: dict[str, Any]) -> dict[str, Any]:
    """The verification node for a verify-ai-1 plan: a copy of the recorded request, with the recorded scope's engagement
    and obtain block, which the job rule reads for the plant's call id and the confirm's system."""
    sc = recorded["scope"] if isinstance(recorded["scope"], dict) else {}
    return {"kind": VERIFICATION, "request": copy.deepcopy(recorded[VERIFICATION]), "engagement": sc.get("engagement"),
            "obtain": copy.deepcopy(sc.get("obtain"))}


def _emulation(recorded: dict[str, Any]) -> dict[str, Any]:
    """The emulation node for an adversary profile's plan (EMULATION_RULES): a copy of the recorded actor and allowlist, with the signed scope's
    emulation_hosts, start_state identities and each accounts entry's id, target and credential kind (password when it
    names none; never its handle), which the job rule reads, since a rule cannot see the scope."""
    sc = recorded["scope"] if isinstance(recorded["scope"], dict) else {}
    state = sc.get("start_state") if isinstance(sc.get("start_state"), dict) else {}
    entries = sc.get("accounts") if isinstance(sc.get("accounts"), list) else []
    return {"kind": EMULATION, "actor": copy.deepcopy(recorded[EMULATION].get("actor")),
            "allowlist": copy.deepcopy(recorded[EMULATION].get("allowlist")),
            **({NEVER_RUN: copy.deepcopy(recorded[EMULATION][NEVER_RUN])} if NEVER_RUN in recorded[EMULATION] else {}),
            "hosts": copy.deepcopy(sc.get("emulation_hosts", [])), "identities": copy.deepcopy(state.get("identities", [])),
            "accounts": [{"id": e.get("id"), "target": e.get("target"), "kind": e.get("credential_kind", "password")}
                         for e in entries if isinstance(e, dict)]}


def compute(recorded: dict[str, Any], rules: str = rulesets.DEFAULT) -> dict[str, Any]:
    """The ranked candidates for recorded inputs, the advisor's accepted proposals among them. A pure function: no clock, no files, no network.

    `rules` names the rule set whose job rule and score rank them (rules/__init__.py); an id this version does not
    hold is a PlanError.
    """
    try:
        rule_set = rulesets.get(rules)
    except rulesets.RuleSetError as exc:
        raise PlanError(str(exc)) from exc
    try:
        with localcontext(CONTEXT):
            nodes = (recorded.get("graph") or {}).get("nodes") or []
            failed = recorded.get("failed") or []
            hashes = recorded.get("exec_sha256")
            failed = failed if isinstance(failed, list) else []
            # The job rule sees the graph's nodes and one more, the signed scope's two lists, since a rule cannot see the
            # scope (rules/agents.py reads it). A copy, so no rule can change the recorded scope or graph.
            nodes = [*(nodes if isinstance(nodes, list) else []), _scope_lists(recorded["scope"])]
            # Then the signed steer menu, a copy too, when the scope's campaign block holds one; otherwise nothing.
            menu = _steer_menu(recorded["scope"])
            if menu is not None:
                nodes.append(menu)
            if (VERIFICATION in recorded) != (rule_set.id == VERIFY_RULES):
                raise PlanError(f"rule set {VERIFY_RULES} plans from a verification request and no other set reads one, so a plan "
                                f"with rule set {rule_set.id} {'holds' if VERIFICATION in recorded else 'needs'} one")
            if VERIFICATION in recorded:
                nodes.append(_verification(recorded))
            if (EMULATION in recorded) != (rule_set.id in EMULATION_RULES):
                raise PlanError(f"rule sets {' and '.join(EMULATION_RULES)} plan an adversary profile's steps and no other set reads one, so a plan "
                                f"with rule set {rule_set.id} {'holds' if EMULATION in recorded else 'needs'} one")
            if EMULATION in recorded:
                held = recorded[EMULATION]
                if not isinstance(held, dict) or not {"actor", "allowlist"} <= set(held) <= {"actor", "allowlist", NEVER_RUN}:
                    raise PlanError(f"the recorded emulation input holds other keys than actor, allowlist and {NEVER_RUN}")
                nodes.append(_emulation(recorded))
            if (UNFINISHED in recorded) != bool(rule_set.unfinished):
                raise PlanError(f"a plan with rule set {rule_set.id} {'holds' if UNFINISHED in recorded else 'needs'} a list of the jobs no call finished"
                                f"{', which that set does not read' if UNFINISHED in recorded else ''}")
            if UNFINISHED in recorded:
                nodes.append({"kind": UNFINISHED, "jobs": copy.deepcopy(recorded[UNFINISHED])})
            # A set that names a ranking of its own ranks with it (web-2's carries accounts); every other set with common's.
            rank = rule_set.rank or common._rank
            ranked = rank(recorded["scope"], recorded["done"], recorded["weights"], nodes, recorded.get("advisor_proposals") or [], failed, hashes if isinstance(hashes, dict) else {}, jobs=rule_set.jobs, score=rule_set.score)
            # The set's own module holds the advisor's proposals to its checks, such as a failure cap its job rule applies.
            ranked = rule_set.advisor_filter(ranked, failed)
            # A set that names a test account per call (EMULATION_RULES) does it in its own module, from the nodes alone; every
            # other set's candidates get no account key, so their bytes and hashes stay as they were.
            if rule_set.account is not None:
                for candidate in ranked["candidates"]:
                    named = rule_set.account(candidate, nodes)
                    if named is not None:
                        candidate["account"] = named
            # A set that can be left unasked about every host it answers for says so in its own frozen words.
            if rule_set.unasked is not None:
                ranked["skipped"] += rule_set.unasked(ranked, recorded["scope"].get("targets") or [], nodes)
            if EMULATION in recorded:
                _say_never_run(ranked["skipped"], recorded[EMULATION])
            return ranked
    except graph.GraphError as exc:
        # A scope entry the graph cannot put in canonical form, such as a non-ASCII name.
        raise PlanError(str(exc)) from exc
    except InvalidOperation as exc:
        raise PlanError(f"a score cannot be held at six decimal places: {exc}") from exc


# --- plans -----------------------------------------------------------------------


def _inputs_1(recorded: dict[str, Any]) -> dict[str, Any]:
    """The inputs a knight-plan/1 plan records."""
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


def _kb_read() -> dict[str, Any]:
    """The knowledge base as this checkout holds it, for the recorded inputs of a plan under KB_RULES."""
    try:
        entries, files = kb.read()
    except (kb.KbError, OSError) as exc:
        raise PlanError(f"the knowledge base cannot be read: {exc}") from exc
    return {"files": files, "rows": {name: list(ids) for name, ids in kb.by_sink(entries).items()}}


def _kb_rows(recorded: dict[str, Any]) -> dict[str, Any]:
    """What graph.build is handed of the recorded knowledge base: its rows under `kb`, or nothing for a plan that read none."""
    return {"kb": recorded[KB_INPUT]["rows"]} if KB_INPUT in recorded else {}


def _kb_input(recorded: dict[str, Any], rules: str) -> dict[str, Any]:
    """The knowledge base in a plan's inputs: null under every rule set but KB_RULES, whose plans name each file by its
    SHA-256, so a plan says by itself which knowledge base it was made from."""
    empty = {"kb_tree_sha256": None, "kb_rows_read": None, "intel_snapshot_sha256": None, "intel_rows_read": None}
    if (KB_INPUT in recorded) != (rules == KB_RULES):
        raise PlanError(f"rule set {KB_RULES} plans from the knowledge base and no other set reads it, so a plan with rule set {rules} "
                        f"{'holds' if KB_INPUT in recorded else 'needs'} it")
    if KB_INPUT not in recorded:
        return empty
    held = recorded[KB_INPUT]
    files, rows = (held.get(k) if isinstance(held, dict) else None for k in ("files", "rows"))
    if not isinstance(files, dict) or not isinstance(rows, dict) or any(not isinstance(v, str) for v in files.values()):
        raise PlanError("the recorded knowledge base holds no files by hash and no rows")
    return {**empty, "kb_tree_sha256": _hash(files), "kb_rows_read": len(rows), "kb_rows_sha256": _hash(rows), "kb_files": dict(sorted(files.items()))}


def _kb_problems(recorded: dict[str, Any]) -> list[str]:
    """One line for each knowledge base file that is another in this checkout than when the plan was made, naming it."""
    if KB_INPUT not in recorded:
        return []
    try:
        now = _kb_read()
    except PlanError as exc:
        return [str(exc)]
    was, files, problems = recorded[KB_INPUT]["files"], now["files"], []
    for name in sorted({*was, *files}, key=str):
        if was.get(name) == files.get(name):
            continue
        if name not in files:
            problems.append(f"knowledge base file {name!r} was read for this plan and is not in this checkout")
        elif name not in was:
            problems.append(f"knowledge base file {name!r} is in this checkout and was not read for this plan")
        else:
            problems.append(f"knowledge base file {name!r} changed since this plan was made (the plan holds {was[name][:12]}, this checkout holds {files[name][:12]}); make a new plan")
    if not problems and recorded[KB_INPUT]["rows"] != now["rows"]:
        problems.append("the recorded knowledge base rows are not the ones its files give")
    return problems


def _inputs_2(recorded: dict[str, Any], rules: str) -> dict[str, Any]:
    """The inputs a knight-plan/2 plan records: knight-plan/1's, the rule set's module hashes, and the knowledge base and
    verification inputs, null until a rule set reads them (web-1 reads neither; re-2 the knowledge base, _kb_input). verify-ai-1 reads the verification
    request, so its plans record it here as well as in the recorded inputs."""
    try:
        rule_set = rulesets.get(rules)
        modules, whole = hashing.module_hashes(rule_set), hashing.rules_sha256(rule_set)
    except rulesets.RuleSetError as exc:
        raise PlanError(str(exc)) from exc
    return {
        **_inputs_1(recorded),
        "rule_modules": modules,
        "rules_sha256": whole,
        "knowledge_base": _kb_input(recorded, rules),
        "verification": copy.deepcopy(recorded.get(VERIFICATION)),
        # Only an adversary profile's plan records it, so every other plan's inputs keep their bytes.
        **({EMULATION: copy.deepcopy(recorded[EMULATION])} if EMULATION in recorded else {}),
        # Only a plan of a set that reads the list names its hash, so every other plan keeps its shape.
        **({"unfinished_sha256": _hash(recorded[UNFINISHED])} if UNFINISHED in recorded else {}),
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


def _assemble(engagement: str, recorded: dict[str, Any], rules: str = rulesets.DEFAULT, fmt: str = FORMAT) -> dict[str, Any]:
    inputs = _inputs_1(recorded) if fmt == FORMAT_1 else _inputs_2(recorded, rules)
    doc = {"format": fmt, "engagement": engagement, "rules": rules, "advisor": _advisor_name(recorded), "inputs": inputs, **compute(recorded, rules)}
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


def _bind(engagement: str, recorded: dict[str, Any], rules: str = rulesets.DEFAULT) -> dict[str, Any]:
    """The plan with each candidate's exec_sha256 recorded as an input, so check replays it with no files."""
    recorded["exec_sha256"] = {}
    recorded["exec_sha256"] = _exec_hashes(_assemble(engagement, recorded, rules)["candidates"])
    return _assemble(engagement, recorded, rules)


def _chain(engagement: str) -> list[dict[str, Any]]:
    """The engagement's verified chain, read as records.plan_key reads it, for a dry run that makes no key."""
    try:
        return audit.entries(engagement)
    except audit.AuditError as exc:
        raise PlanError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc


def advisor_refused(rules: str) -> str:
    """Why no advisor round runs under this rule set: its view, its checks and its replay read web-1's rules."""
    return f"the advisor is refused under rule set {rules}: its view and its checks read web-1's rules, so it runs only under web-1; plan with the advisor off"


# Why a command given --expect-scope refuses a scope signed under another hash; the two hashes follow it.
ANOTHER_SCOPE = scope.ANOTHER_SCOPE


def _stopped(engagement: str, g: dict[str, Any]) -> list[dict[str, Any]]:
    """The jobs no call finished, read up to the head the graph was built from, so both are the same chain's; none before a first call."""
    if g["chain_head"] is None:
        return []
    try:
        return graph.unfinished(engagement, upto=g["chain_head"]["seq"])
    except graph.GraphError as exc:
        raise PlanError(str(exc)) from exc


def make(engagement: str, scope_path: Path, pub: Path, weights_path: Path | None = None, advise: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]] | None = None, *, dry_run: bool = False, rules: str = rulesets.DEFAULT, expect_scope: str | None = None,
         verification: dict[str, Any] | None = None, emulate: str | None = None) -> dict[str, Any]:
    """Plan the next jobs for an engagement from its signed scope and chain-verified graph.

    `advise` is the advisor round (`consult.make_plan` passes it when the
    advisor is on): given the recorded inputs, it returns the advisor record
    and the proposals it accepted. None plans with the rules alone.

    `dry_run` is knight plan --dry-run's plan, which writes nothing: the scope is
    verified read only, no evidence key is made, the administrator's list is not
    recorded, and the gate is not asked, since knight plan --dry-run asks it about
    each candidate and prints every answer. An advisor round records its call, so
    a dry run plans with the rules alone and refuses `advise`.

    `rules` is the id of the rule set to plan with, as the caller names it (`knight plan --rules`), never taken from the
    scope, a record or a model. An advisor round runs only under web-1, and is refused under any other set before
    anything is read.

    `expect_scope` is the hash `knight plan --expect-scope` names (decision.scope_sha256). A scope that verifies under
    another hash is refused where the scope file is read, here: before the plan's key is made, before the plan writes
    anything to the chain and before the advisor is asked. The file is read once, and scope.verify compares its hash
    before the passkey half writes anything, so a scope that is not the expected one leaves no passkey state behind
    and a scope swapped in after that read is never the one the plan is made from.
    A dry run reads it read only. None plans under whatever scope verifies.

    `verification` is the request knight verify --ai records (verifier.verification), given with rule set verify-ai-1
    and with no other: the plan's calls are that run's, and the request is a recorded input and inputs.verification, so
    `check` recomputes every call from it.

    `emulate` is the id of an actor file under actors/ (`knight plan --emulate`), given with rule set emulate-1 or
    actor-1 and with no other: the actor (knight.actors.recorded: its id, file hash and steps) and the tests containers/invoke-atomic/allowlist.yaml
    lists are a recorded input and inputs.emulation, so `check` recomputes every step from the plan file.
    """
    if dry_run and advise is not None:
        raise PlanError("a dry run plans with the rules alone, since an advisor round records its call")
    # The named set, or a PlanError naming the sets this version holds.
    rule_set = _rule_set(rules)
    if (verification is not None) != (rule_set.id == VERIFY_RULES):
        raise PlanError(f"rule set {VERIFY_RULES} plans the calls of one knight verify --ai request and no other set takes one; "
                        f"plan with {VERIFY_RULES} through knight verify --ai --record-plan")
    if (emulate is not None) != (rule_set.id in EMULATION_RULES):
        raise PlanError(f"rule sets {' and '.join(EMULATION_RULES)} plan an adversary profile's steps and no other set takes one; plan with "
                        f"knight plan --emulate <actor>")
    if advise is not None and rule_set.id != ADVISOR_RULES:
        raise PlanError(advisor_refused(rule_set.id))
    emulation = _emulation_input(emulate, rule_set.id) if emulate is not None else None
    # A frozen set whose module differs from its frozen table would record hashes no shipped version holds, so the plan
    # is refused before the chain is read or written.
    try:
        frozen = hashing.frozen_problems(rule_set)
    except rulesets.RuleSetError as exc:
        raise PlanError(str(exc)) from exc
    if frozen:
        raise PlanError(f"rule set {rule_set.id} is frozen and this checkout differs from it: {'; '.join(frozen)}")
    try:
        # Read only in a dry run, as knightd verifies, so no passkey state is written. With a hash expected the one read
        # is compared before any passkey state is written (scope.verify), so nothing is written for another scope.
        if dry_run:
            verified = scope.verify(scope_path, pub, read_only=True, expected=expect_scope)
        else:
            verified = scope.verify(scope_path, pub, expected=expect_scope)
        signature = signer.parse_document(scope.signature_path(scope_path).read_text(encoding="ascii"))
    except (OSError, ValueError, signer.SignerError) as exc:
        raise PlanError(f"cannot read the scope, its signature or the key: {exc}") from exc
    except scope.AnotherScope as exc:
        raise PlanError(str(exc)) from exc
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
        entries = _chain(engagement) if dry_run else records.plan_key(engagement, verified)
    except records.RecordError as exc:
        raise PlanError(str(exc)) from exc
    # A job still running is not yet a fact, so a plan made now would propose it again: refused from the chain the key
    # check verified, before the advisor is asked and before a plan file is written. record_plan checks again.
    running = decision.claimed_work(entries)
    if running:
        raise PlanError(running)
    prover = authorize.Prover(public_key=pub)
    if prover.internal(verified) and not dry_run:
        # The administrator's list goes into the chain when it changed, before the plan reads the chain's head, so
        # the preflight's own reading never makes this plan stale (decision 0030).
        prover.admin_ranges(verified)
    # The knowledge base is read once, here, and the graph is built from the rows this plan records.
    held: dict[str, Any] = {KB_INPUT: _kb_read()} if rule_set.id == KB_RULES else {}
    if not audit.chain_path(engagement).exists():
        # No chain, which plan_key leaves only by a race: plan from the scope alone, as before a first call.
        g: dict[str, Any] = {"nodes": [], "edges": [], "done": [], "failed": [], "chain_head": None}
    else:
        try:
            # A knight-plan/2 plan records the failed jobs of every lane, so a rule set can cap any of them.
            g = graph.build(engagement, lanes=None, **_kb_rows(held))
        except graph.GraphError as exc:
            raise PlanError(str(exc)) from exc
    recorded: dict[str, Any] = {
        "scope": scope.unverified(verified),
        "scope_signature": signature,
        "graph": {"nodes": g["nodes"], "edges": g["edges"]},
        "done": g["done"],
        "failed": g["failed"],
        "chain_head": g["chain_head"],
        "weights": load_weights(weights_path, rule_set.id),
        "advisor_proposals": [],
        "exec_sha256": {},
        **held,
    }
    if verification is not None:
        recorded[VERIFICATION] = copy.deepcopy(verification)
    if emulation is not None:
        recorded[EMULATION] = emulation
    if rule_set.unfinished:
        recorded[UNFINISHED] = _stopped(engagement, g)
    doc = _bind(engagement, recorded, rule_set.id)
    if dry_run:
        return doc
    # Outside the plan hash: it records which gate approved the candidates, not part of the decision.
    gate_preflight = preflight(doc, verified, prover)
    if advise is not None:
        # The rule candidates passed the gate above, so no model is asked about a plan that cannot be made.
        record, proposals = advise(recorded)
        recorded["advisor"] = record
        recorded["advisor_proposals"] = proposals
        while True:
            doc = _bind(engagement, recorded, rule_set.id)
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


def _reads(actor_id: str, root: Path) -> bool:
    """Whether actor-1, which reads every format, reads the actor's file."""
    from knight import actors

    try:
        actors.load(actor_id, root / ACTORS, formats=actors.FORMATS)
    except actors.ActorError:
        return False
    return True


def _emulation_input(actor_id: str, rules: str = EMULATE_RULES) -> dict[str, Any]:
    """What a plan with rule set `rules` records of an adversary profile: the actor `actor_id` from actors/ (an id, never a
    path), in a format that set reads, and the tests the emulate image's allowlist lists (emulate_screen.allowlist), each a
    technique id and a guid; PlanError for either out of its form."""
    from knight import actors

    root = gate.repo_root()
    try:
        # Format 1 alone for emulate-1, which was frozen before format 2 and does not hash knight.actors;
        # actor-1 reads every format.
        doc, digest = actors.load(actor_id, root / ACTORS, formats=actors.FORMATS if rules == ACTOR_RULES else (actors.FORMAT,))
    except actors.ActorError as exc:
        # The one refusal another set lifts: the file is sound in a format emulate-1 does not read.
        other = f"; rule set {ACTOR_RULES} reads it: add --rules {ACTOR_RULES}" if rules != ACTOR_RULES and _reads(actor_id, root) else ""
        raise PlanError(f"actor {actor_id!r}: {exc}{other}") from exc
    table_rows, never = _screened(doc, root)
    try:
        rows = emulate_screen.allowlist(root)
    except emulate_screen.AllowlistError as exc:
        raise PlanError(f"{exc}, so no emulate step can be held to it") from exc
    allowlist = [{"technique": r["technique"], "guid": r["guid"]} for r in rows]
    _rowed(allowlist, table_rows)
    return {"actor": actors.recorded(doc, digest), "allowlist": allowlist, **({NEVER_RUN: never} if never else {})}


def _rowed(allowlist: list[dict[str, Any]], table_rows: dict[str, frozenset[str]]) -> None:
    """PlanError when a technique the allowlist lists has no row of the screen table, as the repo checker refuses it:
    a checkout whose allowlist was edited by hand to add a technique the table does not know
    plans no emulate step."""
    if missing := sorted(_shown(t) for t in {t.get("technique") for t in allowlist} - set(table_rows)):
        raise PlanError(f"containers/invoke-atomic/allowlist.yaml lists {', '.join(missing)}, which the emulation screen holds no row "
                        f"for ({SCREEN}), so no emulate step is planned")


def _screen(root: Path) -> tuple[frozenset[str], frozenset[str], dict[str, frozenset[str]]]:
    """The screen table's denied tactics, its denied techniques and each row's tactics, read as scripts/check_repo.py
    reads it (knight.emulate_screen's reader and floor): PlanError when the table cannot be read, holds a key twice in
    any case or a merge key, is out of its form, names an id twice in one list, or leaves out an id of the floor, so no
    emulate plan is made past a screen Knight could not read or one that denies less than docs/tools/emulate.md."""
    import yaml

    unread = f"{SCREEN} cannot be read as the emulation technique screen, so no emulate step can be screened"
    try:
        data = emulate_screen.load((root / SCREEN).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        raise PlanError(f"{unread}: {exc}" if isinstance(exc, yaml.YAMLError) else unread) from exc
    if (not isinstance(data, dict) or set(data) != _SCREEN_KEYS or data["format"] != "knight-emulate-screen/1"
            or not isinstance(data["techniques"], dict)):
        raise PlanError(f"{unread}: it is not a knight-emulate-screen/1 table")

    def ids(value: Any, pattern: re.Pattern[str], what: str) -> frozenset[str]:
        if (not isinstance(value, list) or not value or not all(isinstance(i, str) and pattern.fullmatch(i) for i in value)
                or len(set(value)) != len(value)):
            raise PlanError(f"{unread}: {what} is not a list of one or more ATT&CK ids, each once")
        return frozenset(value)

    tactics = ids(data["denied_tactics"], _SCREEN_TACTIC, "denied_tactics")
    techniques = ids(data["denied_techniques"], _SCREEN_TECHNIQUE, "denied_techniques")
    for what, floor, held in (("denied_tactics", emulate_screen.DENIED_TACTICS, tactics),
                              ("denied_techniques", emulate_screen.DENIED_TECHNIQUES, techniques)):
        if missing := [i for i in floor if i not in held]:
            raise PlanError(f"{unread}: {what} leaves out {', '.join(missing)}, which the emulate lane denies by name")
    rows: dict[str, frozenset[str]] = {}
    for technique, row in data["techniques"].items():
        if (not (isinstance(technique, str) and _SCREEN_TECHNIQUE.fullmatch(technique)) or not emulate_screen.row_ok(row)
                or not isinstance(row["name"], str) or not row["name"].strip()
                or not isinstance(row["file_sha256"], str) or not _SCREEN_SHA256.fullmatch(row["file_sha256"])):
            raise PlanError(f"{unread}: techniques holds {technique!r} out of its form: a technique id and a map of its name, "
                            "tactics and file_sha256")
        rows[technique] = ids(row["tactics"], _SCREEN_TACTIC, f"{technique}'s tactics")
    return tactics, techniques, rows


def _shown(technique: Any) -> str:
    """A technique as a refusal names it: an id in form as it is, anything else escaped (its ascii form, quoted), since
    only a file edited by hand holds one off its form and a refusal must not print its text as written."""
    return technique if isinstance(technique, str) and _SCREEN_TECHNIQUE.fullmatch(technique) else ascii(technique)


def _screened(doc: dict[str, Any], root: Path) -> tuple[dict[str, frozenset[str]], list[int]]:
    """PlanError for the first step of the actor `doc` that would run a technique the screen denies, its own `test`'s or its
    `substitute`'s: a denied technique or a sub-technique of one, or a technique the table files under a denied tactic, by
    its own row or its parent technique's (stricter than the repo checker, which reads a sub-technique's own row alone).
    Knight never runs a step that is command and control, does damage, impairs the defender, clears logs or is
    social engineering (docs/tools/emulate.md), and one such step refuses the whole actor before anything starts.

    A denied technique whose step names no test, or what stands in for it (an allowed test, the assumed start or a written
    check), runs nothing of that technique, so it refuses nothing: the actor may say what the attacker does.
    The assumed start stands in for social engineering alone among the denied: an identity takes the place of a phishing
    mail, never of damage, a control channel or a blinded defender, so such a step refuses the actor.

    A format 2 actor also names what Knight refuses by rule in its not_run list (knight.actors). An entry there that the
    screen does not deny refuses the actor, so a step Knight has only not built yet can never be passed off as one it
    refuses by rule; so does an entry whose reason is not the one the technique is denied for.

    Returns the table's rows, each technique's tactics, and the numbers of the denied steps that name nothing to run, which
    the plan lists as never run."""
    from knight import actors

    screen = _screen(root)
    never: list[int] = []
    for n, step in enumerate(doc["steps"], 1):
        if step.get("substitute") == actors.START_STATE and (why := emulate_screen.denial(step["technique"], *screen)) and (
                "social_engineering" not in emulate_screen.reasons(step["technique"], screen[0], screen[2])):
            raise PlanError(f"actor {doc['id']!r}: step {n}'s technique {_shown(step['technique'])} {why} ({SCREEN}), and the assumed "
                            "start stands in for social engineering alone, so it belongs under not_run")
        # A `test` is one of the step's own technique (knight.actors), so that technique is what runs. Both are read of a
        # `test`, since a recorded step edited by hand may name another's. A substitute that is no Atomic test is no technique.
        runs = [("technique", step["technique"]), ("test", step["test"])] if "test" in step else []
        runs += [("substitute", step["substitute"])] if "substitute" in step else []
        for field, written in runs:
            technique = written.split("/", 1)[0]
            if why := emulate_screen.denial(technique, *screen):
                raise PlanError(f"actor {doc['id']!r}: step {n}'s {field} {_shown(technique)} {why} ({SCREEN}), so no step of the "
                                "actor is planned")
        if not runs and emulate_screen.denial(step["technique"], *screen):
            never.append(n)
    for n, entry in enumerate(doc.get("not_run", []), 1):
        technique = entry["technique"]
        if emulate_screen.denial(technique, *screen) is None:
            raise PlanError(f"actor {doc['id']!r}: not_run entry {n}'s technique {_shown(technique)} is not one the emulation "
                            f"screen denies ({SCREEN}), so it belongs under steps, where a plan lists it unknown")
        why_denied = emulate_screen.reasons(technique, screen[0], screen[2])
        if why_denied and entry["reason"] not in why_denied:
            raise PlanError(f"actor {doc['id']!r}: not_run entry {n}'s reason is not why Knight refuses {_shown(technique)}, which is "
                            f"{' or '.join(why_denied)}")
    return screen[2], never


def _say_never_run(skipped: list[dict[str, Any]], held: dict[str, Any]) -> None:
    """Each recorded never-run step's note says so in place of the rule set's own word: emulate-1 is frozen and calls a step
    that names no test `unknown`, which reads as a gap to fill. PlanError for numbers that are not steps of the recorded
    actor that name nothing to run, in order and each once."""
    never = held.get(NEVER_RUN, [])
    steps = held["actor"]["steps"]
    if NEVER_RUN in held and (not isinstance(never, list) or not never or not all(type(n) is int and 1 <= n <= len(steps) for n in never)
                              or sorted(set(never)) != never or any({"test", "substitute"} & set(steps[n - 1]) for n in never)):
        raise PlanError("the recorded never-run steps are not numbers of the actor's steps that name nothing to run")
    for n in never:
        technique = _shown(steps[n - 1]["technique"])
        for note in skipped:
            if note["why"].startswith((f"unknown: step {n} (", f"step {n} (")):
                note["why"] = f"never run: step {n} ({technique}) is a technique the emulate lane denies, so it is listed and no test of it is planned"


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


def _accounts(candidate: dict[str, Any]) -> dict[str, Any]:
    """The candidate's test accounts as call fields, each only when its rule named it (common_v2); the claim compares
    them with the plan's record (decision.ACCOUNT_FIELDS), so every copy of a planned call carries them."""
    return {f: candidate[f] for f in decision.ACCOUNT_FIELDS if f in candidate}


def _subject(candidate: dict[str, Any]) -> dict[str, Any]:
    """What the candidate's call is about, as call fields: its target, or, for one that reads an artifact, its subject
    kind and the artifact's SHA-256 with no target, since the gate refuses an artifact call that carries one. The claim
    compares both (decision.SUBJECT_FIELDS), so every copy of a planned call is built from here."""
    if "artifact" in candidate:
        return {f: candidate[f] for f in decision.SUBJECT_FIELDS}
    return {"target": candidate["target"]}


# The reason preflight gives for an advisor's candidate the gate says needs a signature.
ADVISED_NEEDS_SIGNATURE = "the advisor may not propose work that needs a signature"


def preflight(doc: dict[str, Any], verified: dict[str, Any], prover: authorize.Prover | None = None, refused_advisor: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Ask the real gate about every candidate. One refusal of a rule candidate means the planner and the gate disagree, so no plan is made.

    An advisor candidate the gate refuses is different: with `refused_advisor`
    given, its proposal number, key and the gate's reasons are added there
    and the rest are still asked, so the caller can drop it and plan again.
    A gate that could not answer at all (an answer with a failure class, or a
    decoy refusal whose no_answer says the gate is down, gate.down) refused
    nothing, so it stops planning for every candidate alike.

    A refusal the gate reports as `needs_signature` is the one exception: every
    check the gate makes before the address is resolved passed except the
    approval, and nobody signs before a plan exists, so the candidate is
    planned and its rank listed under `needs_signature` for `knight approve --plan`.
    That holds for the planner's own candidates only: an advisor candidate that
    needs a signature is added to `refused_advisor`, first reason
    ADVISED_NEEDS_SIGNATURE, whatever the advisor's menu offered.

    The ranking is computed from the planner's copy of the gate's rules, which
    keeps it reproducible with no gate and no clock. This asks the gate itself,
    the one authority, so a drift between the two copies stops planning
    instead of producing a plan whose jobs the gate would refuse. In `letter`
    mode the harness checks each target's owner proof first, as the run loop
    will, so a target whose owner has not agreed stops planning with that reason.
    The record also names the OPA binary that answered (opa.identity).

    The gate judges every candidate against one read of the catalog, binding.read_catalog(), the bytes the run loop
    hands the gate and its exec_sha256 covers, so a configured catalog is the one the plan and the run both judge
    against; a catalog that cannot be read stops planning.
    """
    prover = prover or authorize.Prover()
    needs: list[int] = []
    try:
        catalog_raw = binding.read_catalog()
    except binding.BindingError as exc:
        raise PlanError(f"the gate could not be asked: {exc}") from exc
    for c in doc["candidates"]:
        # The candidates are the plan, so the gate sees them as planned, as it will when they run.
        call = ({"engagement": doc["engagement"], "run_id": "plan-preflight", "lane": c["lane"], "tool": c["tool"], **_subject(c), "inputs": c["inputs"], "planned": True} | _profile(c) | _accounts(c)
                # The call the plan's candidate makes names its account (EMULATION_RULES), so the gate weighs credential_use and
                # the account's listing as the run will.
                | ({"account": c["account"]} if "account" in c else {})
                # A plan made from an adversary profile: its exploit steps wait for a signature, as run.planned_as says at the run.
                | ({"actor_step": True} if EMULATION in (doc.get("inputs") or {}) else {}))
        # A one-port profile carries the port its run will open, as the run loop hands it to the gate.
        call |= profile.egress_fields(c["lane"], c["tool"], c.get("profile"), c["inputs"])
        # The model endpoint an ai lane call reaches is the signed scope's, named as the run loop names it.
        endpoint = profile.ai_endpoint(call, verified)
        if endpoint is not None:
            call["ai_endpoint"] = endpoint
        # So are the MCP server a lane mcp call reaches and the Caldera server caldera-import reads, from the call's
        # target and the egress_port set above.
        call |= profile.scope_servers(call, verified)
        # So is the API definition a web API scan reads, from its pin, target, egress_port and scheme.
        call |= profile.api_fields(call, verified)
        if c.get("exec_sha256"):
            # The hash the plan records for the job, as the harness sets it on the call: a standing entry that names it covers the candidate.
            call["exec_sha256"] = c["exec_sha256"]
        # The class the candidate's profile names, as the run loop hands it over.
        call |= profile.gate_fields(call)
        # The daemon the signed scope plans for the candidate's lane and class, and a capture's sensor and keep word, as the run loop's
        # first ask names them.
        call |= {**daemons.capture_fields(call), "daemon": daemons.planned_daemon(call, verified, profile.planned_class(c["tool"], c.get("profile")))}
        advised = c.get("origin") == "advisor" and refused_advisor is not None
        try:
            decision = gate.ask(call, prover.attach(verified, c.get("target"), c.get("artifact")), catalog=catalog_raw)
        except scope.ScopeError as exc:
            if advised:
                refused_advisor.append({"n": c["proposal"], "key": c["key"], "reasons": [f"the gate could not be asked: {exc}"]})
                continue
            raise PlanError(f"the gate could not be asked about {c['key']}: {exc}") from exc
        if decision.failure_class:
            # The gate could not answer at all, so it judged nothing: no candidate is dropped, an advisor's included.
            raise PlanError(f"the gate could not be asked about {c['key']}: {'; '.join(decision.reasons)}")
        if gate.down(decision.no_answer):
            # The same for a decoy candidate refused while the gate was down, which carries no failure class: its
            # no_answer says the gate is down, and its decoy words stay out of the error.
            raise PlanError(f"the gate could not be asked about {c['key']}: {decision.no_answer}")
        if decision.needs_signature and advised:
            # The planner's own wall behind the advisor's menu: work an advisor proposed is never queued for a signature.
            refused_advisor.append({"n": c["proposal"], "key": c["key"], "reasons": [ADVISED_NEEDS_SIGNATURE, *decision.reasons]})
            continue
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


# What check reports for a plan whose recorded scope signature is the one Knight wrote before the signer pair, when
# its caller has not asked for history.
BEFORE_PAIR = "the plan records the scope signature Knight wrote before the signer pair, the Ed25519 half alone; make the plan again"


def signed_before_pair(doc: Any) -> bool:
    """Whether the plan records its scope signature as Knight wrote it before the signer pair: base64 text, where a plan
    made since holds the pair's format 2 document."""
    recorded = doc.get("recorded") if isinstance(doc, dict) else None
    return isinstance(recorded, dict) and isinstance(recorded.get("scope_signature"), str)


def _scope_signature_problem(recorded: dict[str, Any], pub: Path, history: bool) -> str | None:
    """Why the recorded scope signature does not verify for the operator's public pair in `pub`, or None.

    A format 2 document is checked with both halves. Base64 text, the `.sig` of a plan made before the pair, is read
    only when `history` is asked for, as a format 1 document with the pair's Ed25519 half, while the allowance register
    holds t1-23 (signer.verify_classical); otherwise the plan is told to be made again. The caller picks the path."""
    stored = recorded["scope_signature"]
    if isinstance(stored, str) and not history:
        return BEFORE_PAIR
    try:
        pair = scope.public_pair(pub)
        data = scope.canonical_bytes(recorded["scope"])
    except (scope.ScopeError, OSError, ValueError, TypeError, AttributeError) as exc:
        return f"{type(exc).__name__}: {exc}"
    try:
        if isinstance(stored, str):
            signer.verify_classical("scope", data, {"format": signer.FORMAT_CLASSICAL, signer.ED25519: stored}, pair.ed25519)
        else:
            signer.verify("scope", data, stored, pair)
    except signer.SignerError as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def check(doc: Any, pub: Path, *, history: bool = False) -> list[str]:
    """Every way a recorded plan fails to reproduce from its own recorded inputs. Empty means it reproduces.

    `history` is the caller's choice, never the document's: with it, a plan made before the signer pair has its
    recorded scope signature checked as history (_scope_signature_problem). Only `knight plan --check` asks for it;
    nothing that acts on a plan does.

    A knight-plan/1 plan is recomputed with web-1 and the inputs knight-plan/1 records, as it was made. A knight-plan/2
    plan is recomputed with the rule set registered under its exact `rules` id, or with the default set when no set
    holds that id, so the rules comparison below names both; its module hashes are then compared one by one.
    """
    fmt = doc.get("format") if isinstance(doc, dict) else None
    if fmt not in FORMATS:
        return [f"not a {FORMAT_1} or {FORMAT} document"]
    problems: list[str] = []
    if doc.get("sha256") != _hash(_body(doc)):
        problems.append("the plan's sha256 does not match its contents")
    recorded = doc.get("recorded")
    needed = ("scope", "scope_signature", "graph", "done", "failed", "chain_head", "weights", "advisor_proposals")
    if not isinstance(recorded, dict) or not all(k in recorded for k in needed):
        return [*problems, "the plan holds no recorded inputs"]
    if "exec_sha256" not in recorded:
        return [*problems, "the plan records no exec_sha256 by job, so it was made before plans bound what a call runs; plan again"]
    named = doc.get("rules")
    if fmt == FORMAT_1:
        rules = FORMAT_1_RULES
    else:
        rules = named if isinstance(named, str) and named in rulesets.RULE_SETS else rulesets.DEFAULT
        if rules != named:
            # No set this version holds can recompute the plan, and its weights were never another set's to judge.
            return [*problems, "rules differs when recomputed", f"the plan was made with rule set {named!r} and this version runs {rules!r}; make a new plan"]
    try:
        # The recorded weights are held to the schema of the set the plan is recomputed with, put back in its table.
        table: Any = recorded["weights"]
        for name in reversed(rulesets.weights_table(rules)):
            table = {name: table}
        weights = validate_weights(table, rules)
        if weights != recorded["weights"]:
            problems.append("the recorded weights are not in canonical form")
    except (PlanError, OSError, ValueError, TypeError, AttributeError) as exc:
        problems.append(f"recorded inputs do not check out: {type(exc).__name__}: {exc}")
        return problems
    unsigned = _scope_signature_problem(recorded, pub, history)
    if unsigned is not None:
        problems.append(f"recorded inputs do not check out: {unsigned}")
        return problems
    from knight.schema import check_scope

    for p in check_scope({"scope": recorded["scope"]})[:5]:
        problems.append(f"the recorded scope does not match the scope schema: {p}")
    if recorded["scope"].get("engagement") != doc.get("engagement"):
        problems.append("the recorded scope is for another engagement")
    if EMULATION in recorded:
        # A recorded actor is screened again against the table as it stands: a plan made before a
        # technique was denied, or written by hand, no longer checks out.
        try:
            actor = recorded[EMULATION]["actor"]
            rows, never = _screened({"id": actor["id"], "steps": list(actor["steps"]), "not_run": list(actor.get("not_run", []))},
                                    gate.repo_root())
            _rowed(list(recorded[EMULATION]["allowlist"]), rows)
            if recorded[EMULATION].get(NEVER_RUN, []) != never:
                raise PlanError("the steps it records as never run are not the ones the screen denies now")
        except (PlanError, KeyError, TypeError, AttributeError) as exc:
            return [*problems, f"the recorded actor does not pass the emulation screen: {exc}"]
    try:
        again = _assemble(doc["engagement"], recorded, rules, fmt)
    except (PlanError, KeyError, TypeError, AttributeError) as exc:
        return [*problems, f"the plan cannot be recomputed: {exc}"]
    for field in ("rules", "advisor", "inputs", "skipped", "selected"):
        if doc.get(field) != again[field]:
            problems.append(f"{field} differs when recomputed")
            if field == "rules":
                problems.append(f"the plan was made with rule set {doc.get('rules')!r} and this version runs {again['rules']!r}; make a new plan")
    if fmt == FORMAT and named == again["rules"]:
        problems += _module_problems(doc.get("inputs"), again["inputs"]["rule_modules"], again["rules"]) + _kb_problems(recorded)
    if doc.get("places") != again.get("places"):
        problems.append("places differs when recomputed")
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
    rec = recorded.get("advisor")
    if again["rules"] != ADVISOR_RULES and (again["advisor"] != ADVISOR or (isinstance(rec, dict) and rec.get("status") != "not_called")):
        # No advisor round runs under another set, and replaying one would read web-1's rules.
        return [*problems, f"the plan records an advisor round, and {advisor_refused(again['rules'])}"]
    if "advisor" in recorded:
        problems += _advisor_replay(recorded)
    elif recorded["advisor_proposals"]:
        problems.append("the plan holds advisor proposals, but no advisor record they could come from")
    return problems


def _module_problems(inputs: Any, now: dict[str, str], rules: str) -> list[str]:
    """One line per module whose hash the plan records differently from this version, naming the module.

    The names compared are the ones the rule set declares and the ones the plan records; neither is imported or read.
    """
    held = inputs.get("rule_modules") if isinstance(inputs, dict) else None
    if not isinstance(held, dict):
        return ["the plan records no rule module hashes"]
    problems = []
    for name in sorted({*held, *now}, key=str):
        theirs, mine = held.get(name), now.get(name)
        if theirs == mine:
            continue
        if mine is None:
            problems.append(f"the plan records rule module {name!r}, which rule set {rules} does not declare")
        elif theirs is None:
            problems.append(f"rule module {name} is declared by rule set {rules} and the plan records no hash for it")
        else:
            problems.append(f"rule module {name} changed since this plan was made (the plan holds {str(theirs)[:12]}, this version holds {mine[:12]}); {rules} is frozen, so a change belongs in a new rule set")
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
    # A crawl dropped for the cap now that its record took or dropped for another reason, as before the advisor's view held the failed crawls: say so.
    recorded_drops = rec.get("dropped") if isinstance(rec.get("dropped"), list) else []
    was = {d["n"]: d.get("reasons") for d in recorded_drops if isinstance(d, dict) and type(d.get("n")) is int}
    for d in again["dropped"]:
        capped = f"duplicate: proposal {d['n']} repeats a crawl that failed "
        before = was.get(d["n"]) if isinstance(was.get(d["n"]), list) else []
        if any(r.startswith(capped) for r in d["reasons"]) and not any(isinstance(r, str) and r.startswith(capped) for r in before):
            problems.append(f"advisor proposal {d['n']} crawls an origin past the crawl cap, which its record did not drop it for; plan again")
    return problems



# A plan made before a job named its catalog profile (graph._done_job) records the same jobs with no profile. The
# check still refuses it, and says why, so the operator plans again rather than suspect a forged list. Only a recorded
# list equal to the chain's once the chain's own profiles alone are left out gets these words; a recorded job that names a
# profile, another one included, is read as it stands and so reads as differing.
EARLIER_DONE = ("the recorded jobs done name no catalog profile where the audit chain gives one: the plan was made by "
                "an earlier Knight; plan again")
EARLIER_FAILED = ("the recorded failed jobs name no catalog profile where the audit chain gives one: the plan was made "
                  "by an earlier Knight; plan again")


def _job_hashes(jobs: Any, drop_profile: bool) -> list[str] | None:
    """The hash of each job, its profile left out when `drop_profile`, in sorted order; None for a list that is not jobs."""
    if not isinstance(jobs, list) or not all(isinstance(j, dict) for j in jobs):
        return None
    return sorted(_hash({k: v for k, v in j.items() if not (drop_profile and k == "profile")}) for j in jobs)


def _earlier(chain: list[dict[str, Any]], recorded: Any) -> bool:
    """Whether recorded jobs, read as they stand, are the chain's jobs with the chain's profiles left out."""
    return _job_hashes(chain, True) == _job_hashes(recorded, False)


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
    # The failed jobs a plan recorded: the web lane's alone in a knight-plan/1 plan, as it was made, every lane's after.
    lanes: tuple[str, ...] | None = ("web",) if doc.get("format") == FORMAT_1 else None
    if not audit.chain_path(engagement).exists():
        return None
    try:
        # Every record the chain names, including newer ones, must still check out.
        graph.build(engagement, lanes=lanes, **_kb_rows(recorded))
    except graph.GraphError as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    try:
        # One verified read for everything said about entries after the plan's head.
        text = audit.read_text(engagement)
        if text is None:
            raise audit.AuditError("the chain disappeared while it was being read")
        entries = audit.verified_entries(text, engagement)
    except (audit.AuditError, OSError, UnicodeDecodeError) as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    if head is None:
        if recorded["graph"]["nodes"] or recorded["graph"]["edges"] or recorded["done"] or recorded["failed"] or recorded.get(UNFINISHED):
            return {"problems": ["the plan records facts but no audit chain entry they came from"], "behind": len(decision.moved(entries, None)), "newer": []}
        return {"problems": _advisor_chain(entries, recorded), "behind": len(decision.moved(entries, None)), "newer": _newer(entries)}
    if not isinstance(head, dict) or type(head.get("seq")) is not int:
        return {"problems": ["the plan's chain head is not a sequence number and hash"], "behind": 0, "newer": []}
    try:
        g = graph.build(engagement, upto=head["seq"], lanes=lanes, **_kb_rows(recorded))
        stopped = graph.unfinished(engagement, upto=head["seq"]) if UNFINISHED in recorded else None
    except graph.GraphError as exc:
        return {"problems": [f"the audit chain cannot vouch for the plan's inputs: {exc}"], "behind": 0, "newer": []}
    problems = []
    if g["chain_head"] != head:
        problems.append(f"audit chain entry {head['seq']} is not the one the plan was built from")
    if {"nodes": g["nodes"], "edges": g["edges"]} != recorded["graph"]:
        problems.append("the recorded graph differs from the graph the audit chain gives at the plan's head")
    done, failed = g["done"], g["failed"]
    # A plan is checked in the shape it was recorded in: one whose swap jobs name no account was
    # recorded before they did (that change), so the chain's jobs are read as that Knight built them. A plan that
    # names one is held to the chain's accounts, so a changed account fails. A set that came with the names never
    # planned without them, so its plan is held to the chain's accounts whatever it names.
    if (doc.get("rules", FORMAT_1_RULES) in UNNAMED_ACCOUNT_RULES
            and not graph.names_accounts(recorded["done"]) and not graph.names_accounts(recorded["failed"])):
        done, failed = graph.without_accounts(done), graph.without_accounts(failed)
    if done != recorded["done"]:
        problems.append(EARLIER_DONE if _earlier(done, recorded["done"]) else "the recorded jobs done differ from those the audit chain gives at the plan's head")
    if failed != recorded["failed"]:
        problems.append(EARLIER_FAILED if _earlier(failed, recorded["failed"]) else "the recorded failed jobs differ from those the audit chain gives at the plan's head")
    if UNFINISHED in recorded and stopped != recorded[UNFINISHED]:
        problems.append("the recorded jobs no call finished differ from those the audit chain gives at the plan's head")
    try:
        # The whole chain and the head: moved checks the head against the chain before it counts.
        behind = len(decision.moved(entries, head))
    except decision.DecisionError as exc:
        # A head the chain does not hold is a problem; the graph check above may have named it already.
        behind = 0
        if not problems:
            problems.append(str(exc))
    newer = entries[head["seq"] + 1 :]
    return {"problems": problems + _advisor_chain(entries, recorded, doc.get("rules", ADVISOR_RULES)), "behind": behind, "newer": _newer(newer)}


def _advisor_chain(entries: list[dict[str, Any]], recorded: dict[str, Any], rules: Any = ADVISOR_RULES) -> list[str]:
    """The plan's advisor call and reply must be the ones the audit chain recorded, so a reply cannot be written in afterwards.

    The call must also have been asked about this plan's facts: the prompt is
    built again from the recorded inputs and its hash compared with the one
    the chain recorded for the call, so a real reply cannot be moved onto a
    plan made from other facts.
    """
    rec = recorded.get("advisor")
    if not isinstance(rec, dict) or rec.get("status") == "not_called":
        return []
    if rules != ADVISOR_RULES:
        # The prompt would be built from web-1's rules, so it is never built for a plan under another set.
        return [f"the plan records an advisor round, and {advisor_refused(str(rules))}"]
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
        {"engagement": doc["engagement"], "run_id": run_id, "lane": c["lane"], "tool": c["tool"], **_subject(c), "inputs": c["inputs"], "rank": c["rank"], "plan_sha256": doc["sha256"]} | _profile(c) | _accounts(c)
        # An emulate-1 candidate names the test account its call signs in as (rules/emulate_1.py `account`).
        | ({"account": c["account"]} if "account" in c else {})
        for c in doc["candidates"]
    ]
