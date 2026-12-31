"""Decision records: plans in the audit chain, and each planned job claimed once.

`knight plan` writes the plan file and then records the decision in the
audit chain as a `plan` entry. Among other fields it holds the plan hash, the
chain entry the plan was built up to, the scope hash, the policy that approved
it, every candidate with its rank, priority, score factors and the
exec_sha256 of what its call runs (plan.py records it per job key; decision
0021), what was skipped and why, and under `silent` each target a finished port
sweep found nothing open on and nothing else heard from (silent_targets), under
`part_swept` each one that answered and was swept in part alone (part_swept), and under
`passed_over` each port a finished service scan ended on and no rule took (passed_over). The entry is written only if nothing other than a plan
record landed in the chain after the plan's head, so a decision recorded
there was made from the chain as it stands.

A call written by `knight plan --calls-out` names its plan and rank. Just
before such a call's tool starts, the harness claims it under the chain's
write lock, in the call's commit (commit.py, `claim_check`). A claim sits in
one of two chain shapes, and every reader reads both for ever: a
`plan_claim` entry of its own, the shape an older Knight wrote and `claim`
still writes, or a `claim` object (`plan_sha256`,
`plan_entry`, `rank`, `key`, `target`) inside the call's `call_started`
entry, the commit point's shape the run loop writes, which holds
the call's start, its claim and its approval spend in one entry. `claims`
yields both in one claim shape, carrying the entry's seq, run id and daemon.
Unchanged facts give the same plan hash, so the same plan can be recorded
more than once; a claim is checked against its newest record. The claim is
refused when:

- the engagement's chain holds `engagement_closed` (audit.closed_refusal),
  checked first;
- the plan is not recorded in this engagement's chain, or records of it
  disagree;
- the plan has no candidate at that rank;
- the call differs from the plan's candidate at that rank in lane, tool,
  profile, target, inputs, account, owner_account, subject_kind, artifact or
  exec_sha256 (`COMPARED`, compared as JSON; a field neither holds is equal). The
  call's exec_sha256 is the one the harness computed for it just now
  (binding.py), so this is the recompute: an edit to the profile, the
  catalog entry, the images or the limits since planning refuses the call,
  and so does a plan recorded before candidates carried the hash; either
  way, plan again;
- the scope the call runs under is not the scope the plan was made from;
- the plan is stale: after the plan's head, an entry landed whose kind is
  not in `NO_FACT` (plan records, advisor calls, credential issues,
  renewals and failed renewals, passkey bookkeeping, the owner's proof
  checks, acknowledged pauses) and that is not this plan record's own
  work (its claims, the call starts, calls and approval spends that name
  it, the tool_key entries of its own seals and confirm spends that name it
  by entry and hash, and refused calls that name the plan). `moved` is that one definition; plan check and the
  estimate count with it too, without the own work exemption. Another
  run's work, a halt, a resume, a revoked credential or a stopped lane
  makes the plan stale;
- that rank was already claimed under the same plan record, by any run and
  in either shape, or is still running under an older record of the same plan.

A refused claim is recorded like any refused call, so the attempt log shows
it, and marked `claim_refused`, so neither the run credential nor the
injection pause counts it: plan drift is bookkeeping, not a sign of
injection. Each planned job runs at most once per plan record; to try again, plan
again, which records the plan anew.
A call with no plan runs as before and is recorded as off-plan.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from typing import Any

from knight import audit, records, scope

PLAN = "plan"
CLAIM = "plan_claim"
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_RANK = 1_000_000
# Entries that change no fact a plan was made from, whoever wrote them: the one list, read by `moved` for a
# claim, for recording a plan and for plan check and the estimate. An advisor call is spent while
# planning and adds no fact. An owner's proof check and a
# security.txt read are written while planning and before a call starts, so counting them would make every
# plan stale; a revocation does count. A waiver for a flagged tool image (images.WAIVER) is applied while a call's
# image is made ready, before its claim, and says nothing about the targets; so is the note that a call ran on a stale
# clean scan record (images.STALE). Acknowledging a pause only lets a run id's calls start again. knight reconcile's
# slot release and orphan kill only free a slot and stop containers whose calls left no output behind.
# clean scan record (images.STALE). Acknowledging a pause only lets a run id's calls start again. A rendered report
# (report.RENDERED) only reads the chain.
# (report.RENDERED) and the tester's signature over one (report.SIGNED) only read the chain and move no finding.
# An engagement's evidence key (keystore.KEY) only names the key its evidence is sealed to, and its intent
# (keystore.INTENT), written just before it, only the hashes of the two key files the creation is about to write.
# Sealing the records an engagement wrote before it had that key (records.MIGRATED) changes no fact in them.
# Releasing a legal hold (audit.HOLD_RELEASED) only lets the engagement close.
# knightd's own entries (commitsvc.SCHED, commitsvc.KNIGHTD_START) record what its queue admitted, refused, paused or
# continued and where each knightd's entries begin; the calls it runs write their facts in their own entries.
# The tools chain's answers and install outcomes (supply.CONSENT, DECLINED, INSTALLED, INSTALL_FAILED) belong to the
# machine's tools chain, never to an engagement's; listed so a reader that reduces an engagement chain never counts one.
# An engagement's tool set (supply.TOOL_SET) only names the tools in force when its calls ran.
# A Joust verdict (joust.VERDICT) says what a sensor saw of a step, and a Joust pull (joust.PULL) which sensor file it
# was judged from; nothing that plans may read either.
# A proxied call's authority make and drop (egress.AUTHORITY, egress.AUTHORITY_END) say what its one authority was:
# hashes, a not-after, a count of leaves and whether its key is zero, written between the plan and the call's start.
# A tool's model pipe call and reply (modelpipe.CALL, modelpipe.REPLY) say what a model was asked and answered by hash
# and count, written while the call's tool runs; nothing a plan is made from.
# The campaign loop's seven entries (loop_started, loop_turn, loop_reserve, loop_turn_end, loop_paused, loop_resumed,
# loop_stopped) say what the loop is about to do and what it did: a turn charged, a step's worst case reserved, a
# stop. The loop writes its reserve between a plan's record and that plan's first claim, so counting one would make
# every plan the loop made stale. The calls its children run write their facts in their own entries. Whole kinds only:
# another kind that starts with loop is a fact, as any unknown kind is.
# The operator's signer_pair entry (audit.SIGNER_PAIR) marks where the chain's history signed by Ed25519 alone ends; it
# changes no fact a plan read, and a pair-signed command or `knight scope keygen --upgrade` writes it at any time.
NO_FACT =('plan', 'advisor_call', 'advisor_reply', 'credential_issue', 'credential_renew', 'approver_added', 'passkey_policy', 'passkey_policy_changed', 'passkey_fresh_engagement', 'passkey_pin_moved', 'passkey_pin_dropped', 'authorization_check', 'contact_check', 'image_waiver', 'image_scan_stale', 'pause_acknowledged', 'proof_unknown', 'credential_renew_failed', 'slot_release', 'orphan_killed', 'report_rendered', 'report_signed', 'evidence_key', 'evidence_key_intent', 'evidence_migrated', 'legal_hold_released', 'sched', 'knightd_start', 'tool_consent', 'tool_declined', 'tool_installed', 'tool_install_failed', 'tool_set', 'joust_verdict', 'joust_pull', 'egress_authority', 'egress_authority_end', 'model_pipe_call', 'model_pipe_reply', 'loop_started', 'loop_turn', 'loop_reserve', 'loop_turn_end', 'loop_paused', 'loop_resumed', 'loop_stopped', 'signer_pair')
CANDIDATE_FIELDS = ("rank", "key", "lane", "tool", "target", "inputs", "priority", "cost", "origin", "rule", "exec_sha256")
# The test accounts a candidate's call reads as (account) and whose object it reads (owner_account), held only by a
# candidate whose rule named them (web-2's swap). The record keeps them, and the claim compares them, so a calls file
# cannot name another account under a recorded rank.
ACCOUNT_FIELDS = ("account", "owner_account")
# What a candidate that reads an artifact names in place of a target (rules/re_1.py): its subject kind and the
# artifact's SHA-256. The record keeps them and no target, and the claim compares them.
SUBJECT_FIELDS = ("subject_kind", "artifact")
# What a planned call must share with its candidate, compared as JSON, by the claim. exec_sha256 is what the call runs
# (binding.py), as the harness computes it. Before the gate, exec_drift asks the hash alone and awaiting_signature the
# rest, so the two checks never overlap and neither disagrees with the claim.
# account is the test account the candidate names (rule set emulate-1); a candidate that names none, as every other set's
# does, matches only a call that names none.
COMPARED = ("lane", "tool", "profile", "target", "inputs", *ACCOUNT_FIELDS, *SUBJECT_FIELDS, "exec_sha256")
# COMPARED less the harness's hash: what the call's author chose, so what a made-up or altered plan reference cannot match.
CHOSEN = ("lane", "tool", "profile", "target", "inputs", *ACCOUNT_FIELDS, *SUBJECT_FIELDS)


class DecisionError(Exception):
    """A plan could not be recorded, or a planned call could not be claimed."""


def scope_sha256(verified_scope: dict[str, Any]) -> str:
    """The hash a plan records for its scope, from the signed fields only."""
    return hashlib.sha256(scope.canonical_bytes(verified_scope)).hexdigest()


def _head_seq(head: Any) -> int:
    if head is None:
        return -1
    if not isinstance(head, dict) or type(head.get("seq")) is not int or head["seq"] < 0:
        raise DecisionError("the plan's chain head is not a sequence number and hash")
    return head["seq"]


def _same(a: Any, b: Any) -> bool:
    """Equal as JSON, so true is not 1 and 80 is not 80.0."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def names_record(ref: Any, seq: Any, sha256: Any) -> bool:
    """Whether the plan reference `ref` names the plan record at chain entry `seq` and the plan by its hash `sha256`,
    held by type: an int entry equal to an int `seq`, and a str hash equal to a str `sha256`, so neither a True for entry
    1 nor two missing hashes pass as a match. The one test of a tool_key entry's plan reference, read by moved and by
    run.sealed_by_plan."""
    return (isinstance(ref, dict) and type(seq) is int and type(ref.get("entry")) is int and ref["entry"] == seq
            and isinstance(sha256, str) and isinstance(ref.get("sha256"), str) and ref["sha256"] == sha256)


def moved(entries: list[dict[str, Any]], head: Any, own: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Entries after the plan's head that change what the plan was made from: the one definition of stale.

    `entries` is the whole chain, since the head is checked against it. A
    `NO_FACT` kind never counts. With `own`, the plan record a claim is
    checked against, the plan's own work does not count: its claims and the
    call starts, calls and approval spends that name that record, and refused
    calls that name the plan, which change no fact. A run id proves nothing here, because the operator
    chooses it.

    A `tool_key` entry is own work only when its `plan` names this record by its entry and the plan by its hash: the
    seal of a value a planned second tier call obtained and its planned confirm's spend, which carry the plan reference
    of the call that wrote them. One with no reference, as the operator's knight mcp key add and
    remove write, or naming another plan or another record of it, is a fact, and tool_key stays out of `NO_FACT`.
    """
    start = _head_seq(head) + 1
    if start > len(entries) or (start > 0 and {"seq": entries[start - 1]["seq"], "hash": entries[start - 1]["hash"]} != head):
        raise DecisionError("the plan's chain head is not in this audit chain")
    found = []
    for e in entries[start:]:
        kind = e.get("kind")
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        ref = data.get("plan") if isinstance(data.get("plan"), dict) else {}
        if kind in NO_FACT:
            continue
        if own is not None:
            if kind == CLAIM and data.get("plan_entry") == own["seq"]:
                continue
            # A call start is the plan's own work as its call is: a batch's first start must not make its plan stale.
            if kind in ("call", audit.CALL_STARTED, "approval_spent") and ref.get("entry") == own["seq"]:
                continue
            if kind == "call" and data.get("status") == "refused" and ref.get("sha256") == own["data"].get("sha256"):
                continue
            if kind == "tool_key" and names_record(ref, own["seq"], own["data"].get("sha256")):
                continue
        found.append(e)
    return found


def _claim_of(e: dict[str, Any]) -> dict[str, Any] | None:
    """The claim an entry holds, claim shaped, or None: a `plan_claim` as written, or a view of a start's `claim`.

    The view carries the start's seq, run id and daemon, the fields a halt (audit.reached_by) and the refusals read.
    A halt reads chains that did not verify, so any field may hold anything here.
    """
    kind = e.get("kind")
    if kind == CLAIM:
        return e
    data = e.get("data") if isinstance(e.get("data"), dict) else {}
    if kind != audit.CALL_STARTED or not isinstance(data.get("claim"), dict):
        return None
    view = {**data["claim"], "run_id": data.get("run_id")}
    if "daemon" in data:
        view["daemon"] = data["daemon"]
    return {"seq": e.get("seq"), "kind": kind, "data": view}


def claims(entries: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Every claim in the chain, oldest first, whichever entry holds it: each `plan_claim` as written, and a
    claim-shaped view of each `call_started` that holds a `claim` object."""
    for e in entries:
        found = _claim_of(e)
        if found is not None:
            yield found


def open_claims(entries: list[dict[str, Any]], sha256: str | None = None) -> list[dict[str, Any]]:
    """Claims whose job may still be running: no call has finished them, no halt has reached them since, and knight
    reconcile has not settled them, by an `abandoned` outcome with the kill confirmed or by a `slot_release`.

    A claim inside a call start closes when a `call` entry names that start as its `start_entry`; a `plan_claim`
    entry, the older shape, when a `call` entry names its plan entry and rank. A call entry that says a container of the call may still run
    (`unstopped`) leaves its claim open, as it leaves its call start open
    (audit.open_starts), so planning stays refused until a halt reaches
    that daemon or knight reconcile confirms the kill and writes a
    `slot_release` naming the start that holds the claim. A halt kills every container of the engagement on each
    daemon it reaches, so it closes the claims whose recorded daemon it reached (audit.reached_by),
    and every claim when it or the claim predates daemon records (audit.py).
    A claim on a daemon the halt did not reach stays open, so planning stays
    refused until a later halt reaches it or knight reconcile, once it
    confirms the kill, abandons the call or writes a `slot_release`; one whose daemon was replaced
    closes once a `halt_incomplete` reports it. With `sha256`, only claims of
    that plan hash. Claims are read in both shapes (`claims`).
    """
    def key(a: Any, b: Any) -> tuple[Any, Any] | None:
        # A claim is keyed by its plan entry and rank, both whole numbers when Knight wrote them; a halt reads chains
        # that did not verify, where a list there would make the key unhashable, so such a pair matches nothing.
        return (a, b) if all(v is None or isinstance(v, (int, str)) for v in (a, b)) else None

    open_: dict[tuple[Any, Any], dict[str, Any]] = {}
    for e in entries:
        kind = e.get("kind")
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        ref = data.get("plan") if isinstance(data.get("plan"), dict) else {}
        found = _claim_of(e)
        if found is not None:
            held = found["data"] if isinstance(found.get("data"), dict) else {}
            claimed = key(held.get("plan_entry"), held.get("rank"))
            if claimed is not None and (sha256 is None or held.get("plan_sha256") == sha256):
                open_[claimed] = found
        elif kind == "call" and data.get("unstopped") is not True:
            start = data.get("start_entry")
            if type(start) is int:
                # A claim inside a start closes only by the outcome that names that start, so a call refused on the
                # same rank, which committed nothing, never closes the claim of the call that holds it.
                open_ = {k: c for k, c in open_.items() if not (c.get("kind") == audit.CALL_STARTED and c.get("seq") == start)}
            finished = key(ref.get("entry"), ref.get("rank")) if "entry" in ref else None
            if finished is not None and open_.get(finished, {}).get("kind") == CLAIM:
                # A `plan_claim`, the older shape, closes by the plan entry and rank its call names.
                open_.pop(finished)
        elif kind == audit.SLOT_RELEASE and type(data.get("start_entry")) is int:
            open_ = {k: c for k, c in open_.items() if c.get("seq") != data["start_entry"]}
        elif kind == "halt":
            open_ = {k: c for k, c in open_.items() if not audit.reached_by(data, c["data"].get("daemon") if isinstance(c.get("data"), dict) else None)}
        elif kind == audit.HALT_INCOMPLETE:
            gone = audit.replaced(data)
            open_ = {k: c for k, c in open_.items() if c.get("seq") not in gone}
    return list(open_.values())


def plan_entry(entries: list[dict[str, Any]], sha256: str) -> dict[str, Any] | None:
    """The newest `plan` entry recording this plan hash: re-planning on unchanged facts records the same hash again."""
    for e in reversed(entries):
        if e.get("kind") == PLAN and isinstance(e.get("data"), dict) and e["data"].get("sha256") == sha256:
            return e
    return None


def claimed_work(entries: list[dict[str, Any]]) -> str | None:
    """Why nothing may be planned or verified while claimed work runs, or None when no claim is open.

    `knight plan` and `knight verify` both refuse with it. A halt closes the
    claim only once it reaches the daemon the claim recorded, so the refusal
    names that daemon when there is one.
    """
    running = open_claims(entries)
    if not running:
        return None
    recorded = running[0]["data"].get("daemon")
    at = f" ({recorded['name']} at {recorded['host']})" if isinstance(recorded, dict) and all(isinstance(recorded.get(k), str) for k in ("name", "host")) else ""
    return f"claimed work is still running (entry {running[0]['seq']}); wait for it to finish, or halt once the Docker daemon it runs on{at} answers, then plan again"


def recorded_candidate(c: dict[str, Any]) -> dict[str, Any]:
    """A plan candidate as its decision record keeps it: CANDIDATE_FIELDS and its factors, and its profile and each
    account field only when the candidate holds them, so a plan whose rules name neither records what it did before.
    A candidate that reads an artifact holds SUBJECT_FIELDS and no target, and is recorded so."""
    fields = [k for k in CANDIDATE_FIELDS if k != "target" or "artifact" not in c]
    return ({k: c[k] for k in fields} | {f: c[f] for f in SUBJECT_FIELDS if f in c} | {"factors": c["factors"]}
            | ({"profile": c["profile"]} if "profile" in c else {}) | {f: c[f] for f in ACCOUNT_FIELDS if f in c})


# The port states in which a target answered: an open port, and a port it refused, which says the target is up.
ANSWERED = ("open", "closed", "unfiltered")
SILENT_WORDS = "a finished port sweep found no open port, so it may be down, filtered or have nothing open there; check that it is up and reachable from here"


def _no_answer(node: dict[str, Any]) -> bool:
    """Whether a graph node a call left is no sign that its target answered: a port in no state of ANSWERED; an MCP server
    whose inspect ended in an error, which still ends done, but for the word that says HTTP came back; or an ai endpoint
    none of whose probes got a reply."""
    kind = node.get("kind")
    if kind == "service":
        return node.get("state") not in ANSWERED
    if kind == "mcp_server":
        return node.get("error") not in (None, "server_http_error")
    if kind == "ai_endpoint":
        return not any((p.get("replies") or 0) > 0 for p in node.get("probes") or [])
    return kind not in ("web_app", "agent_platform")  # made only from a reply; a kind with no case here is no answer


def silent_targets(recorded: dict[str, Any]) -> list[str]:
    """The scope's targets, by name, that a finished port sweep looked at and that nothing in a plan's recorded
    graph shows answering: down, filtered or empty, and nothing says which. A host that refused every port is one too,
    since nmap folds those ports into a summary no parser of Knight's reads. A rule set plans no more work for such a
    target, so without this a loop would report it as tested.

    Read from what the plan recorded, by the graph's own `exposes` edges: a target that exposes anything but a node
    _no_answer names, such as an open port or a crawled application, did answer. A target no sweep has
    finished on is not silent: its sweep is still planned. Outside the rule sets, some of which are frozen, and
    outside the plan's hash, so a plan made before this reads and recomputes as it did."""
    from knight.rules import common, web_1

    graph, done, sc = recorded.get("graph") or {}, recorded.get("done") or [], recorded.get("scope") or {}
    swept = {j.get("target") for j in done if j.get("lane") == "scout" and j.get("tool") in ("naabu", "nmap")
             # One slice of a sweep counts too, and one with ports left out: web-1 reads the width alone and plans no second
             # look after either, so a host silent there is named here or nowhere.
             and (j.get("inputs") or {}).get("port_profile", web_1.DEFAULT_PORT_PROFILE) in (*web_1.SWEEPS, "all")}
    unheard = {n.get("id") for n in graph.get("nodes") or [] if _no_answer(n)}
    answered = {e.get("from") for e in graph.get("edges") or [] if e.get("kind") == "exposes" and e.get("to") not in unheard}
    return sorted(t for t in common._targets(sc)[0] if t in swept and f"host:{t}" not in answered)


PART_SWEPT_WORDS = "it answered, and no finished sweep tried every port of the wider look, since each was a slice, left ports out or had a time to stop at; rule set all-1 sweeps every port last, unless a call left some out by hand, and under any other set you sweep the rest by hand"


def part_swept(recorded: dict[str, Any]) -> list[str]:
    """The scope's targets, by name, that answered and whose wider port sweep was finished in part alone, in order.

    web-1 reads how wide a finished sweep was and nothing else, so after one slice of a top1000, or one with ports left
    out, it plans no other, and without this a loop would report the target as tested with most of its ports never tried.
    A whole top1000 or `all` ends it, and so does every slice of one set, 1/4 to 4/4, of either width, with no port left
    out. After a top100 or `all` in part alone web-1 plans the wider sweep itself. A target already under `silent` is not
    named twice. Outside the rule sets, some of which are frozen, and outside the plan's hash, as silent_targets is."""
    from knight.rules import common, web_1

    slices: dict[tuple[Any, str, str], set[str]] = {}
    cut, whole = set(), set()
    for j in recorded.get("done") or []:
        inputs = j.get("inputs") or {}
        width = inputs.get("port_profile", web_1.DEFAULT_PORT_PROFILE)
        if j.get("lane") != "scout" or j.get("tool") not in ("naabu", "nmap") or width not in ("top1000", "all"):
            continue
        # What the plan recorded of a call does not say whether its sweep was cut, so one that had a time to stop at is not read as whole.
        target, part, left_out = j.get("target"), inputs.get("slice"), inputs.get("exclude_ports") or inputs.get("stop_after")
        if not part and not left_out:
            whole.add(target)
            continue
        if width == "top1000":
            cut.add(target)
        if part and not left_out:
            nth, _, of = str(part).partition("/")
            slices.setdefault((target, width, of), set()).add(nth)
    whole |= {target for (target, _, of), had in slices.items() if of.isdecimal() and had == {str(n) for n in range(1, int(of) + 1)}}
    named = (cut - whole) - set(silent_targets(recorded))
    return sorted(t for t in common._targets(recorded.get("scope") or {})[0] if t in named)


PASSED_OVER_WORDS = "a finished service scan found no web service there, so no rule looks at it; a site can answer under another name, or late, so look at it by hand"


def passed_over(recorded: dict[str, Any]) -> list[dict[str, Any]]:
    """The scope's targets with TCP ports a finished service scan ended on and no rule took, as {"target", "ports"}, in order.

    web-1, and every rule set that holds it, asks nmap once about a port a sweep found open and works on it only when nmap
    named HTTP there by probing (web_1._http_scheme). The target chooses what nmap hears: one that greets a silent client
    as SSH and a browser with a page, closes each connection, or shuts nmap out after the sweep is asked nothing more, so
    without this a loop would report the port as looked at. A port that truly speaks SSH is named too: no rule tests it.

    Read from what the plan recorded: an open port nmap reported on, or was asked about by number, that it did not name
    HTTP, and a port asked about by number that is no longer open, since a rule asks only about ports a sweep found open.
    A port no service scan was asked about yet is still planned, and a port nmap's own sweep reported shut was never seen
    open, so neither is named. Nor is one where another call got an answer, as a crawl a person started did, or one a
    call of the ai, mcp, infra, identity or emulate lane finished at; one the scope lists for them and no call asked is a gap as any other. No name
    nmap gave is kept, since the target chose it. Outside the rule sets, some of which are frozen, and outside the plan's hash, as silent_targets is."""
    from knight.rules import common, web_1

    graph, done = recorded.get("graph") or {}, recorded.get("done") or []
    nodes = [n for n in graph.get("nodes") or [] if isinstance(n, dict)]
    asked = {(f"host:{j.get('target')}", p) for j in done if j.get("lane") == "scout" and j.get("tool") == "nmap"
             and (j.get("inputs") or {}).get("port_profile") == "listed" for p in (j.get("inputs") or {}).get("ports") or []}
    looked = {(n.get("host"), n.get("address"), n.get("port")) for n in nodes
              if n.get("kind") in ("web_app", "ai_endpoint", "mcp_server", "agent_platform") and not _no_answer(n)}
    asked_there = {(f"host:{j.get('target')}", (j.get("inputs") or {}).get("port")) for j in done if j.get("lane") in ("ai", "mcp", "infra", "identity", "emulate")}
    found: dict[str, set[int]] = {}
    for n in nodes:
        host, port = str(n.get("host")), n.get("port")
        if (n.get("kind") != "service" or n.get("protocol") != "tcp" or not isinstance(port, int) or (host, port) in asked_there
                or (host, n.get("address"), port) in looked):
            continue
        by_number = (host, port) in asked
        if n.get("state") == "open":
            over = (by_number or "service" in (n.get("basis") or {})) and web_1._http_scheme(n) is None
        else:
            over = by_number
        if over:
            found.setdefault(host, set()).add(port)
    return [{"target": t, "ports": sorted(found[f"host:{t}"])} for t in sorted(common._targets(recorded.get("scope") or {})[0]) if f"host:{t}" in found]


def record_plan(doc: dict[str, Any], file_name: str, notes: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write the plan's decision record into the audit chain. Refused if the chain moved since the plan was made.

    `notes` are the Skeptic and Defender notes (notes.py), kept beside the candidates and never
    compared between records of one plan, since they read files the plan does not record.
    """
    recorded = doc["recorded"]
    head = recorded["chain_head"]
    data = {
        "sha256": doc["sha256"],
        "file": file_name,
        # The SHA-256 of the plaintext the plan file seals (records.plan_bytes): records.read_plan opens the file only to it.
        "file_sha256": hashlib.sha256(records.plan_bytes(doc)).hexdigest(),
        "format": doc["format"],
        "rules": doc["rules"],
        "advisor": doc["advisor"],
        "chain_head": head,
        "scope_sha256": doc["inputs"]["scope_sha256"],
        "inputs": doc["inputs"],
        "policy_sha256": (recorded.get("gate_preflight") or {}).get("policy_sha256"),
        # Ranks the gate would allow once signed: planned now, signed later with knight approve --plan.
        "needs_signature": (recorded.get("gate_preflight") or {}).get("needs_signature", []),
        "selected": doc["selected"],
        # The profile is part of what was planned whenever a rule names one.
        "candidates": [recorded_candidate(c) for c in doc["candidates"]],
        "skipped": doc["skipped"],
        "notes": notes or {},
    }
    if silent := silent_targets(recorded):
        # Only a plan that has one names them, so every other entry keeps the shape it had.
        data["silent"] = silent
    if part := part_swept(recorded):
        data["part_swept"] = part
    if over := passed_over(recorded):
        data["passed_over"] = over
    if "places" in doc:
        # The ranked places of each binary (rules/re_2.py), whole, so a report reads them from the chain and opens no plan file.
        data["places"] = doc["places"]
    if isinstance(recorded.get("advisor"), dict):
        from knight import advisor

        # What the advisor was asked, what came back and what was dropped and why; the reply itself stays in the plan file.
        data["advisor_review"] = advisor.review(recorded["advisor"])

    def unchanged(entries: list[dict[str, Any]]) -> str | None:
        # A job still running is not yet a fact, so a plan made now would propose it again.
        running = claimed_work(entries)
        if running:
            return running
        try:
            later = moved(entries, head)
        except DecisionError as exc:
            return str(exc)
        if later:
            return f"the audit chain moved while planning (entry {later[0]['seq']}: {later[0].get('kind')}); plan again"
        return None

    try:
        return audit.append(doc["engagement"], PLAN, data, check=unchanged)
    except audit.AuditError as exc:
        raise DecisionError(f"the plan was not recorded: {exc}") from exc


def plan_ref(call: dict[str, Any]) -> dict[str, Any] | None:
    """The plan reference a call carries, checked for shape, or None for an off-plan call."""
    sha, rank = call.get("plan_sha256"), call.get("rank")
    if sha is None:
        return None
    if not isinstance(sha, str) or not SHA256.fullmatch(sha):
        raise DecisionError("plan_sha256 must be 64 lower-case hex digits")
    if type(rank) is not int or not 1 <= rank <= MAX_RANK:
        raise DecisionError(f"a call naming a plan needs its rank, a whole number from 1 to {MAX_RANK}")
    return {"sha256": sha, "rank": rank}


def current_record(entries: list[dict[str, Any]], sha: str, scope_sha: str) -> tuple[dict[str, Any] | None, str | None]:
    """The newest record of plan `sha` if work may still be done against it, else the reason it may not.

    The record must exist, agree with every other record of the same hash,
    come from this scope, and the chain must not have moved on since: the
    checks a claim makes before its own rank, and a batch approval before it is signed.
    """
    entry = plan_entry(entries, sha)
    if entry is None:
        return None, f"plan {sha[:12]} is not recorded in this audit chain"
    data = entry["data"]
    # One plan hash is one decision: records of it that disagree mean the chain was tampered with.
    for other in entries:
        od = other.get("data") if isinstance(other.get("data"), dict) else {}
        if other.get("kind") == PLAN and od.get("sha256") == sha and not all(_same(od.get(k), data.get(k)) for k in ("candidates", "scope_sha256", "selected")):
            return None, f"the audit chain holds records of plan {sha[:12]} that disagree (entries {other['seq']} and {entry['seq']})"
    if data.get("scope_sha256") != scope_sha:
        return None, f"plan {sha[:12]} was made from another scope; plan again under this one"
    try:
        later = moved(entries, data.get("chain_head"), entry)
    except DecisionError as exc:
        return None, str(exc)
    if later:
        first = later[0]
        return None, f"plan {sha[:12]} is stale: entry {first['seq']} ({first.get('kind')}) landed after it was made; plan again"
    return entry, None


def _differs(candidate: dict[str, Any], call: dict[str, Any], fields: tuple[str, ...] = COMPARED) -> list[str]:
    """The `fields` in which a call is not its candidate, compared as JSON; a call with no inputs has `{}`."""
    return [f for f in fields if not _same(candidate.get(f), call.get(f) or ({} if f == "inputs" else None))]


def _drift_reason(sha: str, rank: int, candidate: dict[str, Any], differs: list[str]) -> str:
    """The claim's refusal for a call that is not its candidate, with the "plan again" advice when exec_sha256 moved."""
    why = f"the call differs from plan {sha[:12]} rank {rank} in {', '.join(differs)}"
    if "exec_sha256" in differs:
        if not candidate.get("exec_sha256"):
            why += f"; plan {sha[:12]} records no exec_sha256, so it was made before plans bound what a call runs: plan again"
        else:
            why += "; the profile, catalog entry, images or limits changed since the plan was made: plan again"
    return why


def _recorded_candidate(call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The newest record of the call's plan and its candidate at the call's rank, read only, or None.

    The record must come from this scope, agree with every other record of
    the same plan in a verified chain, and hold a candidate at the rank, and
    the call must match that candidate in lane, tool, profile, target,
    inputs, account, owner_account, subject_kind and artifact (CHOSEN). Freshness is not asked. A made-up plan reference, or a real one
    with any of those fields changed, matches nothing, so it goes on to the
    gate like any call.
    """
    try:
        entries = audit.verified_entries(audit.read_text(call["engagement"]) or "", call["engagement"])
    except (audit.AuditError, OSError, UnicodeDecodeError):
        return None
    entry = plan_entry(entries, ref["sha256"])
    if entry is None or entry["data"].get("scope_sha256") != scope_sha256(verified_scope):
        return None
    for other in entries:
        od = other.get("data") if isinstance(other.get("data"), dict) else {}
        if other.get("kind") == PLAN and od.get("sha256") == ref["sha256"] and not all(_same(od.get(k), entry["data"].get(k)) for k in ("candidates", "scope_sha256", "selected")):
            return None
    candidate = next((c for c in entry["data"].get("candidates") or [] if isinstance(c, dict) and c.get("rank") == ref["rank"]), None)
    if candidate is None or _differs(candidate, call, CHOSEN):
        return None
    return entry, candidate


def exec_drift(call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """The claim's refusal for a planned call whose exec_sha256 is not its candidate's, or None.

    Asked before the call's approval or batch item and before the gate, so a
    call whose profile, catalog entry, images or limits moved since planning,
    or whose plan was recorded before candidates carried the hash, is refused
    as plan bookkeeping with the text the claim gives ("plan again"), signed
    or not, and neither the run credential nor the injection pause counts it. Only a call that matches its recorded candidate in every
    other compared field qualifies (`_recorded_candidate`): the harness
    computes exec_sha256 from this machine's files, so no target can steer it,
    while a call with a changed target or inputs goes on to the gate.
    """
    found = _recorded_candidate(call, ref, verified_scope)
    if found is None or not _differs(found[1], call, ("exec_sha256",)):
        return None
    return _drift_reason(ref["sha256"], ref["rank"], found[1], ["exec_sha256"])


def awaiting_signature(call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any]) -> str | None:
    """Why this unsigned call is a rank its recorded plan lists as waiting for a signature, or None.

    Read only. The newest record of the plan in this chain must agree with
    every other record of it and come from this scope, the call must match
    its candidate in lane, tool, profile, target, inputs, account,
    owner_account, subject_kind and artifact
    (`_recorded_candidate`; a moved exec_sha256 is `exec_drift`'s, asked
    first), and that record must list the rank under `needs_signature`.
    Freshness is not asked: the record match is what a made-up reference
    cannot meet, and a plan gone stale since still lists the same waiting
    ranks, which no target caused. A made-up plan reference matches nothing
    here and goes on to the gate like any call.
    """
    found = _recorded_candidate(call, ref, verified_scope)
    if found is None:
        return None
    waiting = found[0]["data"].get("needs_signature")
    if not isinstance(waiting, list) or ref["rank"] not in waiting:
        return None
    return f"plan {ref['sha256'][:12]} rank {ref['rank']} waits for your signature: sign it with knight approve --plan and run it with --batch"


def claim_check(entries: list[dict[str, Any]], call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any], expect_entry: int | None = None) -> tuple[str | None, dict[str, Any]]:
    """Why this planned call may not claim its job in this verified chain, or None, with the claim it would hold.

    Read only, for a check under the chain's write lock (commit.check, and `claim`
    below): `entries` must come from a verified read of the chain. The claim is
    `plan_sha256`, `plan_entry`, `rank`, `key` and `target`, or `artifact` in place of
    `target` for a call that reads one; `plan_entry` is the plan record the claim was
    checked against, filled in only when the claim is allowed.
    With `expect_entry`, the plan record a batch approval was signed against, the
    claim is refused unless that record is still the newest of its plan.
    """
    sha, rank = ref["sha256"], ref["rank"]
    subject = "artifact" if "artifact" in call and "target" not in call else "target"
    claim_data: dict[str, Any] = {"plan_sha256": sha, "plan_entry": None, "rank": rank, "key": f"{call['lane']}/{call['tool']}", subject: call[subject]}
    shut = audit.closed_entry(entries)
    if shut is not None:
        return audit.closed_refusal(call["engagement"], shut), claim_data
    if plan_entry(entries, sha) is None:
        return f"plan {sha[:12]} is not recorded in the audit chain of {call['engagement']!r}", claim_data
    entry, problem = current_record(entries, sha, scope_sha256(verified_scope))
    if entry is None:
        return problem, claim_data
    if expect_entry is not None and entry["seq"] != expect_entry:
        return f"the batch approval was signed for plan {sha[:12]} as recorded at entry {expect_entry}; its newest record is entry {entry['seq']}, so sign the batch again", claim_data
    candidate = next((c for c in entry["data"].get("candidates") or [] if isinstance(c, dict) and c.get("rank") == rank), None)
    if candidate is None:
        return f"plan {sha[:12]} has no candidate at rank {rank}", claim_data
    # The profile decides the gate's risk class and never-auto effects, so a call may not swap it; exec_sha256 is
    # recomputed by the harness for this call, so what runs may not have changed since the plan was made.
    differs = _differs(candidate, call)
    if differs:
        return _drift_reason(sha, rank, candidate, differs), claim_data
    for c in claims(entries):
        d = c.get("data") if isinstance(c.get("data"), dict) else {}
        if d.get("plan_entry") == entry["seq"] and d.get("rank") == rank:
            return f"plan {sha[:12]} rank {rank} was already claimed at entry {c['seq']} by run {d.get('run_id')}; plan again to retry", claim_data
    running = [c for c in open_claims(entries, sha) if c["data"].get("rank") == rank]
    if running:
        return f"plan {sha[:12]} rank {rank} is still running under the claim at entry {running[0]['seq']}", claim_data
    claim_data["plan_entry"] = entry["seq"]
    return None, claim_data


def claim(call: dict[str, Any], ref: dict[str, Any], verified_scope: dict[str, Any], expect_entry: int | None = None, daemon: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write a `plan_claim` entry for one planned job, atomically. Raises DecisionError with the reason when refused.

    The run loop no longer calls this: its claim sits in the call's commit (commit.py), and this
    writer stays for the chains and tests that hold the older shape. The checks are `claim_check`'s. `daemon` is
    the name, socket and id of the Docker daemon the call asked before claiming, recorded with the claim so a
    halt can tell whether it reached the daemon the claimed work runs on.
    """
    engagement = call["engagement"]
    # Filled in under the lock with the plan record the claim is checked against.
    claim_data: dict[str, Any] = {}

    def allowed(entries: list[dict[str, Any]]) -> str | None:
        reason, found = claim_check(entries, call, ref, verified_scope, expect_entry)
        claim_data.update(found, run_id=call["run_id"])  # recorded, never trusted
        if daemon is not None:
            # Only a claim the run loop made names one, so a claim written any other way keeps its shape.
            claim_data["daemon"] = daemon
        return reason

    try:
        return audit.append(engagement, CLAIM, claim_data, check=allowed)
    except audit.AuditError as exc:
        raise DecisionError(str(exc)) from exc
