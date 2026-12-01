"""`knight verify`: replay each distinct request of an engagement's candidate findings in three calls of one send, or take a second inventory of each MCP server, and record a verdict for every finding it covers.

The steps, in order:

1. Refuse while the engagement is halted, so the kill switch never shows
   up as inconclusive verdicts, and while claimed work runs
   (decision.claimed_work), with the message `knight plan` gives, since a
   replay call and a verdict are both facts a running plan has not seen.
2. Take every `candidate` findings.collect lists, or only the ones named,
   and split them by the hook of each one's lane row (`replayable`,
   verify.web.replayable for the web lane): a finding whose row has no hook
   is skipped with `NO_HOOK`, one the hook says the table cannot judge with
   its reason, and no chain entry records the skip. Each lane is judged
   with its own row's verify part (findings.Verifying): its judge, criteria
   table hash and call shape. A replayable finding whose row brings no part
   of its own lane is refused by name (`NO_JUDGE`), before any call and
   before a dry run returns.
3. Group the replayable ones by lane and request (scheme, port, method,
   path, host) and by the work that found them (a replay call names one
   source), so one request's calls cover every finding seen at that request.
   A row's verify part may give the key instead (findings.Verifying `group`):
   a scout finding is grouped by its origin alone, since one second probe
   reads the whole fixed path list and names every platform there. A web
   finding whose row reads the reply's body also groups by its control path
   (verify.web.control_for), and the first of its request's calls asks for
   one control send (controls 1): the request with the attacked parameter
   left empty, one more request to the target, which that call's argument
   hash and approval bind. A web request gets three replay calls of one send,
   ordinals 1 to 3, naming the lowest finding id of the group; an MCP server
   gets one more mcp-scan inspect call, of the target and port the finding's
   location names, its server set by the harness from the signed scope as for
   any call. The groups are ordered by their lowest finding id, so the same
   chain gives the same calls. A replay of exploit class work, ZAP's active
   scan, runs each call only with its own signed approval: `emit_calls`
   writes the three calls of each such group to a folder for `knight approve
   --call`, and with `approvals`, the folder of the signed files, each call
   carries the approval for its ordinal. Without them, or with one missing,
   the group's findings are skipped with the reason.
4. Run the calls through dispatch.execute_many, the path `knight run
   --calls` takes, with the run's prover and scope recheck, in two passes:
   ordinal 1 of every request first, then ordinals 2 and 3 of each request
   whose first call finished. A request the gate refuses is refused once, so
   one request never counts three times toward the dispatcher's injection
   pause, and the gap between a request's calls spaces its sends. The gate,
   the guard and the argument hash judge each call as any other. One guard
   decides whether the second pass starts, reading in this order: the
   engagement halted during the first pass, so the kill switch never leads to
   a second run credential; the run id paused in the chain (run.pause_refusal:
   the first pass's credential revoked, or the injection pause); a first call
   that reached a flagged decoy and stopped its lane; the pause the first
   dispatch reported; and a first call refused in a way the run credential
   counts, read from its chain entry with its marks as the credential's
   renewal reads it (failure.counted). Each names its own reason. A lane stop,
   the pause's count of refusals and the credential all last one dispatch, so
   a second one would start each of them clean. With none of those, the
   second pass runs as the rest of one batch would.
5. Read each call's record back through the records the chain vouches for,
   judge every finding of its group with its row's judge (the replies of a
   web request's three calls together, verify.web.judge_replays; the second
   inventory against the finding as it stood before it, verify.mcp.judge),
   and append one verdict entry per finding: `finding_replayed`,
   `finding_dropped` or `finding_replay_inconclusive`. The verdict cites
   every call entry of the group that reached the chain, in chain order
   (`replay_entries`). No verdict is written for a finding findings.collect
   does not list at the head, since the reader refuses a verdict no vouched
   record reported and the chain only grows. The append's check refuses a
   verdict for a finding a verdict already moved, unless it is a drop a
   later scan reported again, one citing an entry that is not in the chain
   or is not one of the finding's calls, and one judged on finished calls
   that a later call on the finding's target overtook after the first of
   them (the finding's row's reported_after), which the reader would not
   accept, and one that would leave the finding breaking its schema, which
   would stop the listing; that finding is reported unrecorded and stays a
   candidate.

When any of a request's three calls was refused, failed, halted or not made,
each finding of its group gets an inconclusive verdict naming the first such
call, its reasons (for a call the second pass did not make, why it did not
start) and its `failure` word (run.FAILURES), so infrastructure
never drops a finding and replies from fewer than three finished calls are
never judged. findings.collect judges every verdict again when it reads the
chain, so a verdict entry written here proves nothing on its own.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from knight import approval, audit, authorize, daemons, decision, dispatch, failure, findings, lab, records, run, tools
from knight.verify import web

# A request as a replay call resends it: scheme, port, method, path and the host the finding was seen on.
Key = tuple[str, int, str, str, str]
# The class of work whose replay the gate allows only with a signed approval for each call (policy/gate.rego, replay_ok).
SIGNED_ONLY = "exploit"
NEEDS_APPROVALS = "needs a signed approval for each of its three replay calls"
# The verdict kinds by the result each states, and the kinds that move a finding (findings.TRANSITIONS).
KINDS = {result: kind for kind, result in findings.VERDICTS.items()}
MOVES = frozenset(row[1] for row in findings.TRANSITIONS)
# The sends each web replay call asks for: a request's three calls of one send give the replies a verdict needs.
CALL_SENDS = findings.CALL_SENDS
# The one lane whose findings get a control send: a web finding whose row reads the reply's body (web.control_for).
JUDGED = "web"
# Why a candidate whose lane row has no verify hook is not replayed, naming its lane.
NO_HOOK = "knight verify replays no finding of lane {lane!r}"
# The location fields plan, Group and _append read, with the types they need: param may be null, and a bool is no port.
LOCATION: dict[str, tuple[type, ...]] = {"scheme": (str,), "host": (str,), "port": (int,), "method": (str,), "path": (str,), "param": (str, type(None))}
# Why plan refuses a finding its lane's hook calls replayable that lacks one of them, naming the finding and its lane alone.
NO_LOCATION = ("finding {fid} of lane {lane!r} is not replayed: the lane's findings lack the location fields knight verify groups and "
               "replays by (scheme, host, port, method, path and param)")
# A candidate of a lane whose row has a replay hook and brings no verify part of its own lane (findings.Verifying) is
# refused in these fixed words, naming the finding and its lane, so no lane is judged by another's judge and table.
NO_JUDGE = ("finding {fid} of lane {lane!r} is not judged: knight verify judges a lane's findings only with that lane's own judge "
            "and criteria table, and lane {lane!r} brings none of its own")


# What a dry run says of a candidate a callback confirms: it gets no replay call, so no call line names it.
CALLBACK_DRY = ("no replay call: only a callback confirms this rule, and knight verify judges it on one read of Knight's callback listener, "
                "which sends the target nothing")
# Why a callback candidate is not judged when the daemon its scan's listener runs on cannot be reached.
CALLBACK_NO_DAEMON = "the daemon Knight's callback listener runs on cannot be reached, so the listener was not read"


class VerifierError(Exception):
    """knight verify refuses before it makes any call."""


@dataclass
class NotMade:
    """A request's second or third call that was never made, since the first pass left a reason the second must not start."""

    why: str
    status: str = "not made"
    record: None = None


@dataclass
class Group:
    """One distinct request and the candidate findings seen at it by one source, ordered by id."""

    key: Key
    findings: list[dict[str, Any]]
    # The tool and profile whose work found them, and the signed approval for each call by ordinal, when it needs them.
    source: tuple[str, str] = web.BASELINE
    approvals: list[dict[str, Any]] | None = None
    # The control path its findings' row needs (web.control_for), or None: the first call then adds one control send.
    control: str | None = None

    @property
    def url(self) -> str:
        scheme, port, _method, path, host = self.key
        return f"{scheme}://{findings.host_header(host, scheme, port)}{path}"

    @property
    def signed_only(self) -> bool:
        """Whether its replay calls repeat work the gate allows only with a signed approval for each call."""
        entry = tools.catalog().get(self.source[0]) or {}
        return ((entry.get("profiles") or {}).get(self.source[1]) or entry.get("class")) == SIGNED_ONLY

    def names(self) -> list[str]:
        """The file name of each call's file and of its approval, by ordinal: the lowest finding id and the ordinal."""
        return [f"{self.findings[0]['id']}-{n}.json" for n in range(1, web.SENDS + 1)]

    def calls(self, engagement: str, run_id: str) -> list[dict[str, Any]]:
        """The group's calls, as its row's verify part shapes them: for web, three replay calls of one send each that
        name the group's lowest finding id, from which the harness builds the request, differing only in their ordinal
        and in the approval each carries, and for a web group whose row reads the reply's body the first call also asks
        for the one control send (controls 1), so its argument hash, and the approval that signs it, binds that send too;
        for mcp, one more inspect call of the server, which names no finding and no server, on the target as the
        finding's newest source call wrote it (the part's `target`). The second look at an MCP server is a new inspect
        call, never a replay of a finding's input, so it never goes through findings.request, which builds a web
        replay's request."""
        host = self.key[4]
        # A group holds findings of one lane (plan), and its row names the call and shapes its inputs.
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        # A web finding from ZAP's active scan replays through the non-proxied replay.active on knight-net; every other
        # web finding, and every ai or mcp finding, through its lane's one replay call.
        lane, tool, prof = findings.web_replay_call(*self.source) if row.name == "web" else row.replay_call
        # verify refuses a row whose part judges another lane before any call (NO_JUDGE); a plan may still shape its calls.
        part = row.verify if row.verify is not None else _part(row, self.findings[0])
        target = part.target(engagement, self.findings[0]) if part.target is not None else host
        signed = self.approvals or [None] * part.calls
        out: list[dict[str, Any]] = []
        for n in range(1, part.calls + 1):
            inputs = part.inputs(self.key, self.findings[0], n)
            # A web group whose row reads the reply's body asks for one control send on its first call (controls 1).
            if self.control is not None and n == 1:
                inputs = inputs | {"controls": web.CONTROLS}
            call: dict[str, Any] = {"engagement": engagement, "run_id": run_id, "lane": lane, "tool": tool,
                                    "profile": prof, "target": target, "inputs": inputs}
            # A replay of exploit class work runs each call only with its own signed approval.
            if signed[n - 1] is not None:
                call["approval"] = signed[n - 1]
            out.append(call)
        return out


def _part(row: findings.Lane, f: dict[str, Any]) -> findings.Verifying:
    """The row's verify part; a row with none, or one whose part judges another lane, is refused by name (NO_JUDGE)."""
    if row.verify is None or row.verify.lane != row.name:
        raise VerifierError(NO_JUDGE.format(fid=f["id"], lane=f.get("lane")))
    return row.verify


@dataclass
class Outcome:
    """What became of one finding: the result its verdict entry states, or `unrecorded` when no entry could be written."""

    finding: str
    result: str
    reason: str
    entry: dict[str, Any] | None = None


@dataclass
class Report:
    groups: list[Group]
    skipped: list[tuple[dict[str, Any], str]]
    results: list[run.Result] = field(default_factory=list)
    outcomes: list[Outcome] = field(default_factory=list)
    paused: str | None = None
    # The candidates only a callback confirms (callbacks): judged on one read of Knight's listener, never replayed.
    callbacks: list[dict[str, Any]] = field(default_factory=list)


def refusal(engagement: str) -> str | None:
    """Why nothing may be replayed now, or None. The chain is read whole and verified (records.counted)."""
    _head, entries = records.counted(engagement)
    return decision.claimed_work(entries)


def plan(engagement: str, only: list[str] | None = None) -> tuple[list[Group], list[tuple[dict[str, Any], str]]]:
    """The requests to replay, one group per distinct request, and each candidate that is not replayed with the reason.

    A lane that gives its row a `replayable` hook must give its findings the web location fields (scheme, host, port,
    method and path, and the param `_append` also reads) that this grouping, `_append` and `Group` read, or route those
    reads through its row first; a finding whose location lacks one of them, or holds one of another type, is refused
    by name (NO_LOCATION) before any group is made."""
    candidates = [f for f in findings.collect_complete(engagement) if f["status"] == "candidate"]
    if only:
        ids = {f["id"] for f in candidates}
        for fid in only:
            if fid not in ids:
                raise VerifierError(f"finding {fid} is not a candidate the audit chain vouches for in engagement {engagement}")
        candidates = [f for f in candidates if f["id"] in set(only)]
    groups: dict[tuple[str, Key, tuple[str, str], str | None], list[dict[str, Any]]] = {}
    skipped: list[tuple[dict[str, Any], str]] = []
    for f in candidates:
        if _by_callback(f):
            # A blind finding only a callback confirms gets no replay call: verify judges it on a read of the listener.
            continue
        hook = findings.lane_row(f.get("lane"), f"finding {f['id']}").replayable
        if hook is None:
            skipped.append((f, NO_HOOK.format(lane=f["lane"])))
            continue
        why = hook(f)
        if why is not None:
            skipped.append((f, why))
            continue
        loc = f.get("location")
        if not _located(loc):
            raise VerifierError(NO_LOCATION.format(fid=f["id"], lane=f["lane"]))
        by = f.get("found_by") or {}
        # One group per lane and request, so each group's calls are its own row's replay call. A replay call names the
        # work it repeats (replay_of), so one request seen by two sources is two groups. A web finding whose row reads
        # the body is judged against a control send of its own attacked parameter, so findings with another control,
        # or none, at the same request are another group; a finding of any other lane is refused by NO_JUDGE. A row's
        # verify part may name the request a finding is grouped by instead (the scout row groups by origin, as one
        # probe reads every path).
        part = findings.lane_row(f["lane"], f"finding {f['id']}").verify
        request: Key = part.group(f) if part is not None and part.group is not None else (loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"])
        control = web.control_for(f) if f["lane"] == JUDGED else None
        key = (f["lane"], request, (by.get("tool"), by.get("profile")), control)
        groups.setdefault(key, []).append(f)
    ordered = [Group(k, sorted(v, key=lambda f: str(f["id"])), source, control=control) for (_lane, k, source, control), v in groups.items()]
    return sorted(ordered, key=lambda g: str(g.findings[0]["id"])), skipped


def _by_callback(f: dict[str, Any]) -> bool:
    """Whether only a callback confirms this candidate: a web finding of a blind rule the table's callback section names."""
    return f.get("lane") == JUDGED and web.callback_confirmable(f) is None


def callbacks(engagement: str, only: list[str] | None = None) -> list[dict[str, Any]]:
    """The candidates only a callback confirms, ordered by id; with `only`, the ones named. plan leaves them out of its
    groups and its skips, since no call replays them, and has already refused a name in `only` that is no candidate."""
    found = [f for f in findings.collect_complete(engagement) if f["status"] == "candidate" and _by_callback(f)]
    if only:
        found = [f for f in found if f["id"] in set(only)]
    return sorted(found, key=lambda f: str(f["id"]))


def _located(loc: Any) -> bool:
    """Whether a finding's location holds every field of LOCATION with its type."""
    return isinstance(loc, dict) and all(k in loc and isinstance(loc[k], t) and not isinstance(loc[k], bool) for k, t in LOCATION.items())


def _judged(groups: list[Group]) -> None:
    """Refuse by name a group's finding whose lane row brings no verify part of its own lane (NO_JUDGE): its findings
    are judged with that part's judge and table (_judge_group, _append), so a hooked lane that brings none of its own is
    refused before the dry run returns, before any call, and before emit_calls writes a call."""
    for group in groups:
        for f in group.findings:
            _part(findings.lane_row(f.get("lane"), f"finding {f['id']}"), f)


def _signed(groups: list[Group], skipped: list[tuple[dict[str, Any], str]], approvals: Path | None) -> list[Group]:
    """The groups that may be replayed: each exploit-source group carries the approval for each of its calls from the
    `approvals` folder, or its findings join `skipped` with the reason. The gate checks each approval against its call."""
    kept = []
    for g in groups:
        if not g.signed_only:
            kept.append(g)
            continue
        said = f"found by {g.source[0]}/{g.source[1]}, {SIGNED_ONLY} class work, so it {NEEDS_APPROVALS}"
        why = said if approvals is None else None
        signed: list[dict[str, Any]] = []
        if approvals is not None:
            for n, name in enumerate(g.names(), 1):
                try:
                    signed.append(approval.load_json(approvals / name, "approval"))
                except approval.ApprovalError as exc:
                    why = f"{said}, and the approval for replay call {n} of {web.SENDS} cannot be read: {exc}"
                    break
        if why is not None:
            skipped += [(f, why) for f in g.findings]
            continue
        g.approvals = signed
        kept.append(g)
    return kept


def emit_calls(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path, folder: Path,
               only: list[str] | None = None) -> list[Path]:
    """Write the three replay calls of each exploit-source group to `folder`, one file per call named by the group's
    lowest finding id and the ordinal, for `knight approve --call`; the files written. Each holds the argument hash the
    harness takes for it, from a dry run that sends nothing and records nothing, and `knight verify --approvals` reads
    each signed file back under the same name."""
    groups, _skipped = plan(engagement, only)
    _judged(groups)
    files = []
    unverifiable: list[Group] = []
    for g in groups:
        if not g.signed_only:
            continue
        # replay.active has no trust source for an https certificate, so the gate refuses its replay before any
        # container (run.replay_request). Such a group can never be emitted; record its finding inconclusive
        # with that fixed reason, where knight verify's report reader sees it, and emit no call for it, rather than
        # failing emit_calls for the whole engagement. Every other group's calls are still written.
        if g.source == findings.REPLAY_ACTIVE_SOURCE and g.key[0] == "https":
            unverifiable.append(g)
            continue
        for name, call in zip(g.names(), g.calls(engagement, run_id), strict=True):
            dry = run.execute(dict(call), verified_scope, public_key, dry_run=True)
            if dry.status != "dry_run":
                raise VerifierError(f"replay call {call['inputs']['ordinal']} of finding {call['inputs']['finding']} does not build: {'; '.join(dry.reasons)}")
            files.append((folder / name, call | {"args_sha256": dry.call["args_sha256"]}))
    _record_unverifiable(engagement, run_id, verified_scope, public_key, unverifiable)
    folder.mkdir(parents=True, exist_ok=True)
    for path, call in files:
        path.write_text(json.dumps(call, indent=2) + "\n", encoding="utf-8")
    return [path for path, _call in files]


def _record_unverifiable(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path,
                         groups: list[Group]) -> None:
    """Record an inconclusive verdict for each finding of a group `emit_calls` cannot emit because the gate refuses its
    replay before any call (today only an https `replay.active` group, which has no trust source for the certificate).
    The finding keeps its candidate state and carries the gate's own fixed reason, read from a dry run that sends and
    records nothing, so the report reader names it inconclusive without a call ever running."""
    if not groups:
        return
    listed = _listed(engagement)
    if isinstance(listed, str):
        raise VerifierError(listed)
    for g in groups:
        dry = run.execute(dict(g.calls(engagement, run_id)[0]), verified_scope, public_key, dry_run=True)
        reason = "; ".join(dry.reasons)
        row = findings.lane_row(g.findings[0].get("lane"), f"finding {g.findings[0]['id']}")
        part = row.verify if row.verify is not None else _part(row, g.findings[0])
        for f in g.findings:
            _append(engagement, f, None, part.inconclusive(f, reason), {}, listed=listed)
            print(f"record {f['id']} inconclusive, not emitted: {reason}")


def verify(
    engagement: str,
    run_id: str,
    verified_scope: dict[str, Any],
    public_key: Path,
    only: list[str] | None = None,
    workers: int = dispatch.DEFAULT_WORKERS,
    recheck: Callable[[], dict[str, Any]] | None = None,
    prover: authorize.Prover | None = None,
    dry_run: bool = False,
    approvals: Path | None = None,
    allow_rootful: bool = False,
) -> Report:
    """Replay the engagement's replayable candidates and append a verdict for each finding; with `dry_run`, only plan.
    `approvals` is the folder of signed approvals for the calls of exploit-source groups (`emit_calls`). `allow_rootful`
    is the operator's override that lets a replay of exploit class work run on a rootful runtime (run.rootless_refusal),
    handed to every replay call and recorded on each one it lets run."""
    if not 1 <= workers <= dispatch.MAX_WORKERS:
        raise VerifierError(f"workers must be 1 to {dispatch.MAX_WORKERS}")
    if verified_scope.get("engagement") != engagement:
        raise VerifierError(f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}")
    # A halted engagement makes no call, so no verdict is written for a refusal the kill switch caused.
    if audit.halted(engagement):
        raise VerifierError(f"engagement {engagement!r} is halted; resume it before verifying")
    why = refusal(engagement)
    if why is not None:
        raise VerifierError(why)
    groups, skipped = plan(engagement, only)
    _judged(groups)
    groups = _signed(groups, skipped, approvals)
    report = Report(groups, skipped, callbacks=callbacks(engagement, only))
    if dry_run:
        report.skipped += [(f, CALLBACK_DRY) for f in report.callbacks]
        return report
    if not groups:
        # No request to replay; the candidates only a callback confirms are still judged, on one read of the listener.
        report.outcomes += _judge_callbacks(engagement, run_id, verified_scope, report.callbacks)
        return report
    planned = [g.calls(engagement, run_id) for g in groups]
    # Every call replays a finding: the root is unwrapped here, once, and the run loop reads through this reader.
    reader = records.open(engagement).unlock()

    def execute(calls: list[dict[str, Any]]) -> list[Any]:
        results = dispatch.execute_many(calls, verified_scope, public_key, workers=workers, per_target=min(dispatch.DEFAULT_PER_TARGET, workers),
                                        allow_rootful=allow_rootful, recheck=recheck, prover=prover, reader=reader)
        report.paused = report.paused or results.paused
        return list(results)

    # Ordinal 1 of every request first. Ordinals 2 and 3 go only for a request whose first call finished, so a request
    # the gate refuses counts once toward the injection pause, and one that failed or halted sends nothing more. A
    # group of one call (an MCP server's second inventory) is done after the first pass.
    firsts = execute([calls[0] for calls in planned])
    more = [n for n, result in enumerate(firsts) if result.status == "done" and len(planned[n]) > 1]
    held = _held(engagement, run_id, public_key, firsts, report.paused) if more else None
    rest = execute([c for n in more for c in planned[n][1:]]) if more and held is None else []
    made: list[list[Any]] = [[result, *[None] * (len(planned[n]) - 1)] for n, result in enumerate(firsts)]
    at = 0
    for n in more:
        k = len(planned[n]) - 1
        made[n][1:] = rest[at:at + k] if held is None else [NotMade(held) for _ in range(k)]
        at += k
    report.results = [r for three in made for r in three if r is not None and not isinstance(r, NotMade)]
    # Every call of the run as the chain holds it, and the records of the ones that ran, read back through the chain.
    by_record = _calls(engagement, run_id)
    _head, vouched = records.open(engagement).vouched_records(statuses=("done", "failed"), run_id=run_id)
    bodies = {data["record"]: body for _entry, data, body in vouched}
    for group, three in zip(groups, made, strict=True):
        report.outcomes += _judge_group(engagement, group, three, by_record, bodies)
    # After the replays, so a halt or a pause they met is already in the chain: a halted engagement reads no listener.
    report.outcomes += _judge_callbacks(engagement, run_id, verified_scope, report.callbacks)
    return report


def _read_listener(engagement: str, run_id: str, verified_scope: dict[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None, bytes | None, str | None]:
    """One read of Knight's callback listener for this verify run: the `callback_read` entry written for it, the
    interactions of its log and the log's bytes, which the judge checks begin with what the scan's harness read,
    or (None, None, None, why) when the listener could not be read as one well-formed listener with a
    whole log.

    The listener is found as the run loop finds it (lab.oast_listener_endpoint), on the daemon a web call of this scope
    runs on, and its whole log is read once (lab.oast_listener_log). The log is sealed whole as evidence
    (run.store_evidence) before the entry that names its hash is appended (audit.append), and that entry before any
    verdict that cites it: it names the listener by its container's id and its start time alone, never an address,
    with the count of interactions the log held and the log's SHA-256.
    """
    try:
        daemon = daemons.for_call(JUDGED, verified_scope)
    except daemons.DaemonError:
        return None, None, None, CALLBACK_NO_DAEMON
    endpoint = lab.oast_listener_endpoint(daemon)
    log = lab.oast_listener_log(daemon, endpoint) if endpoint is not None else None
    interactions = lab.oast_interactions(log) if log is not None else None
    if endpoint is None or log is None or interactions is None:
        return None, None, None, None
    digest = run.store_evidence(engagement, log)
    data = {"run_id": run_id, "container": endpoint.container, "started_at": endpoint.started_at, "interactions": len(interactions), "evidence_sha256": digest}
    try:
        return audit.append(engagement, findings.CALLBACK_READ, data), interactions, log, None
    except audit.AuditError as exc:
        return None, None, None, f"the read of Knight's callback listener could not be recorded in the audit chain, so nothing is judged on it: {exc}"


def _reached_listener(entries: list[dict[str, Any]], bound: int, listener_addr: Any) -> bool:
    """Whether any committed call of this engagement whose entry is above `bound` resolved to `listener_addr`, the
    listener address that scan's own record kept.

    The listener records no sender, so a callback in the window could be that call's and not the target's. Read from the
    engagement's own chain, so it holds for a scope that covers the listener by a range, by a name the gate never sees
    (one with no resolved record), or by a scope change after the scan, with no daemon read. `bound` is the scan's own
    start entry (its call_started seq, written at the scan's commit, after the snapshot read and the gate), not its
    final call entry: a call whose own outcome entry is recorded above the start entry is counted, so a call that
    reached the listener while the scan ran and whose outcome landed before the scan's own did is not missed, while a
    call whose outcome is at or below the start entry is wholly before the scan and is not counted. A call the gate
    refused never committed and so carries no start entry of its own; it never ran and planted nothing, so it is not
    counted.

    An older Knight read only a call's own outcome entry and its resolved address, so three races stayed open
    (the third needs the chain head recorded at the snapshot, run.py/boundary work): a call still in flight at verify time,
    whose call_started stands but whose outcome is not yet written; a call whose outcome carries no resolved address (an
    abandoned or an unrecorded one); and a call whose outcome landed in the gap between the scan's snapshot read and its
    start entry.

    The first two are closed: a call's `call_started` entry above the
    bound is counted by the address its guard opened (`address`, written by commit.entry_data before the tool starts),
    so a call still in flight and one abandoned with no closing address are seen by their start, when that start is
    above the bound. Two kinds stay open: the third race, an outcome in the gap before the scan's start entry, and a
    call that committed at or below the bound, reached the listener after the scan began and has not closed with an
    address, since only its start entry, below the bound, holds the address. Both addresses are read with an IPv4-mapped spelling unmapped,
    as zap-active/active.py's _is_allowed_listener reads one."""
    want = _unmapped(listener_addr)
    if want is None:
        return False
    for e in entries:
        if type(e.get("seq")) is not int or e["seq"] <= bound or not isinstance(e.get("data"), dict):
            continue
        if e.get("kind") == "call" and type(e["data"].get("start_entry")) is int:
            got = e["data"].get("resolved_address")
        elif e.get("kind") == audit.CALL_STARTED:
            got = e["data"].get("address")
        else:
            continue
        if _unmapped(got) == want:
            return True
    return False


def _unmapped(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """An address read from a record, an IPv4-mapped IPv6 spelling read as its IPv4 address; None for anything else."""
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


# A seed is a path and query the caller writes, so a call
# that starts after a scan can carry that scan's token, read from its record, to a target that fetches what a query
# names, and on to the listener, while it resolves to that target. Its seeds are in its start entry's change
# (changelog.change), so a finding whose token one holds, compared without case, is not confirmed. The reason quotes no
# seed and no token.
SEEDED_TOKEN = ("a call of this engagement that started after the scan began names a seed that holds a token of this "
                "finding, so a callback in the window could carry that seed and not the target's own request")


def _seed_holds_token(entries: list[dict[str, Any]], bound: int, tokens: tuple[str, ...]) -> bool:
    """Whether a `call_started` entry above `bound` names, in its change's seeds, a seed holding any of `tokens`,
    compared without case."""
    wanted = [t.lower() for t in tokens if isinstance(t, str) and t]
    if not wanted:
        return False
    for e in entries:
        if e.get("kind") != audit.CALL_STARTED or type(e.get("seq")) is not int or e["seq"] <= bound:
            continue
        data = e.get("data")
        change = data.get("change") if isinstance(data, dict) else None
        seeds = change.get("seeds") if isinstance(change, dict) else None
        if not isinstance(seeds, list):
            continue
        if any(isinstance(seed, str) and token in seed.lower() for seed in seeds for token in wanted):
            return True
    return False


def _judge_callbacks(engagement: str, run_id: str, verified_scope: dict[str, Any], found: list[dict[str, Any]]) -> list[Outcome]:
    """One verdict entry for each candidate only a callback confirms, judged on one read of Knight's listener.

    Nothing is sent to the target and no call is made. Each finding is judged against the last scan that reported it:
    that scan's own vouched record gives every token it sent at the finding's place (web.callback_tokens) and the snapshot of the
    listener's log taken just before it began, and the read gives the interactions above that snapshot
    (web.judge_callback_read). A halted engagement reads no listener and writes no verdict.
    """
    if not found:
        return []
    if audit.halted(engagement):
        return [Outcome(f["id"], "unrecorded", f"engagement {engagement!r} is halted, so Knight's callback listener was not read and no verdict is written") for f in found]
    # The findings and the chain as they stand now, at one head: a replay this run made added no source, and a scan
    # another process appended after this head is caught by the append's own check.
    head, entries = records.counted(engagement)
    at = head["seq"] if head is not None else -1
    try:
        listed = {f["id"]: f for f in findings.collect_complete(engagement, upto=at)} if head is not None else {}
    except findings.FindingError as exc:
        return [Outcome(f["id"], "unrecorded", f"findings.collect lists no finding at the head, so no verdict is written: {exc}") for f in found]
    reader = records.open(engagement).unlock()
    by_seq = {e["seq"]: e for e in entries}
    read, interactions, log, unread = _read_listener(engagement, run_id, verified_scope)
    # The chain again, after the listener's log: a call that reached the listener and appended its entry between the
    # read of `entries` above and the read of the log would otherwise be missed by _reached_listener. The
    # findings snapshot (listed, by_seq, at) stays at the counted head read above.
    reached = records.counted(engagement)[1]
    out = []
    for f in found:
        f = listed.get(f["id"], f)
        source = max(s["chain_seq"] for s in f["sources"])
        scan = by_seq.get(source)
        try:
            body = reader.read_record(scan["data"]) if scan is not None else {}
        except records.RecordError as exc:
            out.append(Outcome(f["id"], "unrecorded", f"the record of the scan that reported finding {f['id']} cannot be read, so no verdict is written: {exc}"))
            continue
        if read is None and unread is not None:
            verdict = web.CallbackVerdict("inconclusive", None, None, None, web.table().sha256, unread)
        else:
            verdict = web.judge_callback_read(f, body.get("alerts"), body.get("oast_listener"), read["data"] if read is not None else None,
                                              interactions, read["seq"] if read is not None else None, log=log)
        # A callback in the window could be a call of this engagement that reached the listener
        # itself, not the target, since the listener records no sender. When one did, after the scan began, the window
        # is not a clean confirmation, so the verdict is inconclusive whatever the read held. This closes the hole
        # for a scope that covers the listener by a name the gate never sees, or by a scope change.
        block = body.get("oast_listener")
        # Only a verdict that would confirm the finding is overridden: a call to the listener can only add interactions,
        # never remove the scan's own token from the window, so a true negative stays a negative. The bound
        # is the scan's own start entry, so a call whose outcome is recorded while the scan ran is not missed (the
        # races still open are named in _reached_listener); the scan's final entry is the fallback
        # for a record that kept no start entry.
        start = scan["data"].get("start_entry") if scan is not None and isinstance(scan.get("data"), dict) else None
        bound = start if type(start) is int else source
        if verdict.result == "reproduced" and _reached_listener(reached, bound, block.get("address") if isinstance(block, dict) else None):
            verdict = web.CallbackVerdict("inconclusive", None, None, None, web.table().sha256,
                                          "a call of this engagement after the scan began reached Knight's callback listener's address, so a callback in "
                                          "the window could be that call's and not the target's")
        # A later call's seed that holds a token of this finding could have carried it to the listener
        # through a target that fetches what a query names; that call resolves to the target, so the check above misses it.
        if verdict.result == "reproduced" and _seed_holds_token(reached, bound, web.callback_tokens(f, body.get("alerts"))):
            verdict = web.CallbackVerdict("inconclusive", None, None, None, web.table().sha256, SEEDED_TOKEN)
        # A verdict that names no interaction and gives no true negative cites no read: it rests on nothing the read held.
        cited = read if read is not None and verdict.result != "inconclusive" else None
        out.append(_append_callback(engagement, f, source, cited, verdict, run_id, listed, at))
    return out


def _append_callback(engagement: str, f: dict[str, Any], source: int, read: dict[str, Any] | None, verdict: web.CallbackVerdict, run_id: str,
                     listed: dict[str, dict[str, Any]], at: int) -> Outcome:
    """Append one verdict entry a callback gave, under a check that no verdict moved the finding first, that no scan
    that could have reported the finding again landed after entry `at`, the head the finding's sources were read at,
    that the read it cites is in the chain, and that the finding as the verdict would move it still fits its schema.

    The entry holds a `callback` block in place of a replay's fields: the scan's entry, the read's entry, and the index
    and hash of the interaction that confirmed it. An inconclusive verdict cites no read and moves nothing.
    """
    fid = f["id"]
    if fid not in listed:
        head, _entries = records.counted(engagement)
        return Outcome(fid, "unrecorded", f"finding {fid} is not one findings.collect lists at audit entry {head['seq'] if head else None}, so no verdict is written")
    rdata: dict[str, Any] = read["data"] if read is not None else {}
    cb = {"source_entry": source, "read_entry": read["seq"] if read is not None else None,
          "interaction_index": verdict.interaction_index, "interaction_sha256": verdict.interaction_sha256}
    data = {
        "finding": fid,
        "replay_entry": None,
        "run_id": run_id,
        "record": None,
        "record_sha256": None,
        "evidence_sha256": rdata.get("evidence_sha256"),
        "callback": cb,
        "result": verdict.result,
        "reason": verdict.reason,
        "table_sha256": verdict.criteria_sha256,
        "by": dict(findings.VERIFIER),
    }
    row = findings.lane_row(f.get("lane"), f"finding {fid}")

    def check(entries: list[dict[str, Any]]) -> str | None:
        moved = [e for e in entries if e.get("kind") in MOVES and isinstance(e.get("data"), dict) and e["data"].get("finding") == fid]
        if moved:
            # As for a replay verdict: only a drop a later scan reported again may be moved a second time.
            last = moved[-1]
            reopened = last.get("kind") == "finding_dropped" and any(s["chain_seq"] > last["seq"] for s in f["sources"])
            if not reopened:
                return f"finding {fid} was already moved by audit entry {last['seq']}, so no second verdict is written"
        if not any(e.get("seq") == source and e.get("kind") == "call" for e in entries):
            return f"source entry {source} for finding {fid} is not a call in the audit chain, so no verdict is written"
        if read is not None and not any(e.get("seq") == read["seq"] and e.get("kind") == findings.CALLBACK_READ and e.get("hash") == read.get("hash") for e in entries):
            return f"read entry {read['seq']} for finding {fid} is not in the audit chain, so no verdict is written"
        # The reader holds a callback verdict to the last scan that reported the finding before it. The finding's
        # sources were read at entry `at`, so a scan of its target that finished after that entry may be a newer source
        # this verdict was not judged against: it is not written, and the finding stays a candidate for the next run.
        later = row.reported_after(f, at, entries, None)
        if later is not None:
            return (f"finding {fid} may have been reported again by audit entry {later}, after its sources were read at entry {at}, so no verdict "
                    "is written; it stays a candidate for the next knight verify")
        to = [t[2] for t in findings.TRANSITIONS if t[:2] == (f["status"], KINDS[verdict.result])]
        if not to or read is None:
            return None
        seq = entries[-1]["seq"] + 1 if entries else 0
        reproduce, verification = findings.callback_blocks(cb, run_id, read["seq"], rdata.get("evidence_sha256"), verdict.result, verdict.reason, audit._now(), seq)
        wrong = findings.problems({**f, "status": to[0], "reproduce": reproduce, "verification": verification})
        if wrong:
            return f"finding {fid} would break {web.FINDING_SCHEMA} with this verdict ({wrong[0]}), so no verdict is written"
        return None

    try:
        written = audit.append(engagement, KINDS[verdict.result], data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, verdict.result, verdict.reason, written)


def _calls(engagement: str, run_id: str) -> dict[str, dict[str, Any]]:
    """Every `call` entry of the run, by the name of its run record, from a verified read of the chain (records.counted)."""
    _head, entries = records.counted(engagement)
    return {e["data"]["record"]: e for e in entries
            if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("run_id") == run_id and isinstance(e["data"].get("record"), str)}


def _held(engagement: str, run_id: str, public_key: Path, firsts: list[Any], paused: str | None) -> str | None:
    """Why the second pass must not start after the first calls, or None.

    Read in this order, each with its own reason: the engagement halted; the run id paused in the chain
    (run.pause_refusal: its credential revoked, or the injection pause); a lane a first call stopped at a flagged
    decoy; the pause the first dispatch reported; and refusals the run credential counts. Each dispatch keeps its own
    lane stops, its own count toward the injection pause and its own run credential, so a second one would forget a
    decoy, a pause or a refusal the first saw, and on a halted engagement it would only issue a credential the halt
    then refuses. The refusals are counted as the credential's renewal counts them (credential.refused_since): from
    each first call's chain entry, its marks included, so a first call with no entry counts none."""
    if audit.halted(engagement):
        return f"engagement {engagement!r} was halted before the second pass"
    pause = run.pause_refusal(engagement, run_id, public_key)
    if pause is not None:
        return f"the first calls left the run paused: {pause[0]}" if pause[1] else pause[0]
    if any(result.stop_lane for result in firsts):
        return "a first call reached a flagged decoy and stopped its lane"
    if paused:
        return f"the first calls left the run paused ({dispatch.PAUSED})"
    by_record = _calls(engagement, run_id)
    entries = [by_record.get(result.record.name) if getattr(result, "record", None) is not None else None for result in firsts]
    refused = sum(failure.counted(entry["data"]) for entry in entries if entry is not None)
    if refused:
        return f"{refused} of the first calls {'was' if refused == 1 else 'were'} refused, and a second pass would count its refusals afresh"
    return None


def _judge_group(engagement: str, group: Group, results: list[Any], by_record: dict[str, dict[str, Any]],
                 bodies: dict[str, dict[str, Any]]) -> list[Outcome]:
    """One verdict entry for each finding of the group, judged by its row's judge on the records of its calls together.

    `results` holds the group's calls by ordinal: None for a call not made since the first did not finish, and a
    NotMade for one the second pass did not make."""
    of = len(results)
    row = findings.lane_row(group.findings[0].get("lane"), f"finding {group.findings[0]['id']}")
    part = row.verify if row.verify is not None else _part(row, group.findings[0])
    entries: list[dict[str, Any] | None] = []
    for n, result in enumerate(results, 1):
        entry: dict[str, Any] | None = None
        if getattr(result, "record", None) is not None:
            entry = by_record.get(result.record.name)
            if entry is None:
                why = f"replay call {n} of {of} left record {result.record.name}, which has no entry in the audit chain, so no verdict is written"
                return [Outcome(f["id"], "unrecorded", why) for f in group.findings]
        entries.append(entry)
    # The findings collect lists at the head, read once for the group: a finding listed there stays listed, as the
    # chain only grows, so each verdict below is for a finding the reader can name.
    listed = _listed(engagement)
    if isinstance(listed, str):
        return [Outcome(f["id"], "unrecorded", listed) for f in group.findings]
    # The calls that reached the chain, in chain order: the verdict names them in that order.
    reached = sorted((e for e in entries if e is not None), key=lambda e: e["seq"])
    unfinished = [n for n, (r, e) in enumerate(zip(results, entries, strict=True)) if r is None or r.status != "done" or e is None]
    out = []
    if not unfinished:
        records_ = [bodies.get(e["data"].get("record", "")) or {} for e in reached]
        for f in group.findings:
            out.append(_append(engagement, f, reached[-1], part.judge(f, records_), {}, reached, listed=listed))
        return out
    # A call that did not finish leaves nothing to judge, so the finding stays a candidate whatever the cause; the
    # first such call names why, and records from fewer than all of a group's finished calls are never judged.
    n = unfinished[0]
    result, entry = results[n], entries[n]
    cdata: dict[str, Any] = entry["data"] if entry is not None else {}
    body = bodies.get(cdata.get("record", "")) or {}
    for f in group.findings:
        verdict = part.inconclusive(f, _why_not_done(result, cdata, body, n + 1, of, part))
        extra: dict[str, Any] = {"failure": body["failure"]} if body.get("failure") in run.FAILURES else {}
        failure_class = _failure_class(cdata, result)
        if failure_class is not None:
            extra["failure_class"] = failure_class
        out.append(_append(engagement, f, entry, verdict, extra, reached, listed=listed))
    return out


def _listed(engagement: str) -> dict[str, dict[str, Any]] | str:
    """The findings collect lists at the chain's head, by id, or why it lists none."""
    head, _entries = records.counted(engagement)
    try:
        return {f["id"]: f for f in findings.collect_complete(engagement, upto=head["seq"] if head is not None else None)}
    except findings.FindingError as exc:
        return f"findings.collect lists no finding at the head, so no verdict is written: {exc}"


def _why_not_done(result: Any, cdata: dict[str, Any], body: dict[str, Any], ordinal: int = 1, of: int = 1,
                  part: findings.Verifying = findings.WEB_VERIFY) -> str:
    which = part.which(ordinal, of)
    # A None slot never reaches here: it follows a first call that did not finish, which is named first.
    if isinstance(result, NotMade):
        return f"{which} was not made, so it gave no {part.gave} to judge: {result.why}"
    reasons = "; ".join(str(r) for r in result.reasons) or "no reason given"
    # A cause the call recorded (window_closed) is named beside its reasons.
    cause = cdata.get("cause", body.get("cause"))
    named = f" ({cause})" if isinstance(cause, str) else ""
    return f"{which} was {result.status}{named}, so it gave no {part.gave} to judge: {reasons}"


def _failure_class(data: dict[str, Any], result: Any) -> str | None:
    """The replay call's failure class: the entry's own or its first mark's (failure.of), else the result's, else None."""
    value = failure.of(data)
    if value is not None:
        return value
    value = getattr(result, "failure_class", None)
    return value if isinstance(value, str) else None


def _append(engagement: str, f: dict[str, Any], call: dict[str, Any] | None, verdict: Any, extra: dict[str, Any],
            replays: list[dict[str, Any]] | None = None, *, listed: dict[str, dict[str, Any]] | None = None) -> Outcome:
    """Append one verdict entry for a finding findings.collect lists at the head, under a check that no verdict moved
    the finding first, that each entry it cites is in the chain and is one of this finding's calls (for web, a replay
    of its request), that no later call reported the finding again after the first of its finished calls, and that
    the finding as the verdict would move it still fits its schema.

    `call` is the entry `replay_entry` names. `replays` lists every call entry of the group that reached the chain, in
    chain order, and the verdict cites them as `replay_entries`; without it the verdict cites `call` alone, in the shape a
    verdict on one call of three sends has. `listed` is collect's listing at the head, by id, read here when not given."""
    fid = f["id"]
    row = findings.lane_row(f.get("lane"), f"finding {fid}")
    part = row.verify if row.verify is not None else _part(row, f)
    cdata: dict[str, Any] = call["data"] if call is not None else {}
    ref = call["seq"] if call is not None else None
    if listed is None:
        got = _listed(engagement)
        if isinstance(got, str):
            return Outcome(fid, "unrecorded", got)
        listed = got
    if fid not in listed:
        # The reader refuses a verdict for a finding no vouched record reported, and the chain only grows, so such a
        # verdict would stop the engagement's listing for good. A finding listed at this head stays listed later.
        head, _entries = records.counted(engagement)
        return Outcome(fid, "unrecorded", f"finding {fid} is not one findings.collect lists at audit entry {head['seq'] if head else None}, so no verdict is written")
    stale = part.fresh(f, listed[fid], ref)
    if stale is not None:
        return Outcome(fid, "unrecorded", stale)
    cited = replays if replays is not None else [call] if call is not None else []
    data = {
        "finding": fid,
        "replay_entry": ref,
        "run_id": cdata.get("run_id"),
        "record": cdata.get("record"),
        "record_sha256": cdata.get("record_sha256"),
        "evidence_sha256": cdata.get("evidence_sha256"),
        **part.entry(f, verdict),
        "result": verdict.result,
        "reason": verdict.reason,
        "table_sha256": part.table_sha256(),
        "by": dict(findings.VERIFIER),
        **({"replay_entries": [e["seq"] for e in cited]} if replays is not None else {}),
        **extra,
    }
    by = f.get("found_by") or {}
    # A web active-scan finding's replays carry replay.active, not replay.request, so match this finding's own
    # replay call by its source; other lanes have one replay call.
    call_lane = findings.web_replay_call(by.get("tool"), by.get("profile")) if row.name == "web" else row.replay_call
    run_id = cdata.get("run_id")
    held_reader = records.open(engagement)

    def ours(e: dict[str, Any]) -> bool:
        # This run's own calls of the row's replay call: another server's second inventory on the same target is
        # never a source of this finding, so it does not overtake its verdict.
        d = e.get("data")
        return (e.get("kind") == "call" and isinstance(d, dict) and run_id is not None and d.get("run_id") == run_id
                and (d.get("lane"), d.get("tool"), d.get("profile")) == call_lane)

    def check(entries: list[dict[str, Any]]) -> str | None:
        moved = [e for e in entries if e.get("kind") in MOVES and isinstance(e.get("data"), dict) and e["data"].get("finding") == fid]
        if moved:
            # A drop that a later scan reported again is a candidate once more (findings._verdicts), so a fresh verdict
            # may move it; any other move stands, and only one verdict is ever written for it. The later scan is a
            # source of this finding newer than the drop, as the reader reopens on, and not any scan of its target.
            last = moved[-1]
            reopened = last.get("kind") == "finding_dropped" and any(s["chain_seq"] > last["seq"] for s in f["sources"])
            if not reopened:
                return f"finding {fid} was already moved by audit entry {last['seq']}, so no second verdict is written"
        for cite in cited:
            n = cite["seq"]
            named = [e for e in entries if e.get("seq") == n and e.get("kind") == "call" and isinstance(e.get("data"), dict)
                     and e["data"].get("record") == cite["data"].get("record")]
            if not named:
                return f"replay entry {n} for finding {fid} is not in the audit chain, so no verdict is written"
            wrong = part.cited(f, n, named[0]["data"])
            if wrong is not None:
                return wrong
        if ref is None:
            return None
        # The reader takes a verdict on finished calls only when no source of the finding is newer than the first of them.
        first = cited[0]["seq"] if cited else ref
        # A row may read a later call's record to tell whose it is (the mcp row reads its origin). Only a reader that
        # holds the key already reads under this lock, since unwrapping the root would read the chain the lock holds.
        later = row.reported_after(f, first, [e for e in entries if not ours(e)], held_reader.read_record if held_reader.unlocked else None) \
            if cdata.get("status") == "done" else None
        if later is not None:
            return (f"finding {fid} was reported again by audit entry {later}, after its replay entry {first}, so no verdict is written "
                    "on that replay; it stays a candidate for the next knight verify")
        held = None if replays is None else [{"chain_seq": e["seq"], "run_id": e["data"].get("run_id"), "evidence_sha256": e["data"].get("evidence_sha256"),
                                               "sends": CALL_SENDS} for e in replays]
        return _moved_problem(f, data, ref, entries, held)

    try:
        written = audit.append(engagement, KINDS[verdict.result], data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, verdict.result, verdict.reason, written)


def _moved_problem(f: dict[str, Any], data: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                   replays: list[dict[str, Any]] | None = None) -> str | None:
    """Why the finding, as a verdict that moves it would leave it, breaks the schema; None when it fits or nothing moves.

    findings.collect fills the same blocks when it reads the verdict, and stops the listing on a finding that breaks
    the schema, so a verdict that fails here would leave the engagement's findings unreadable for good.
    """
    kind = KINDS[data["result"]]
    to = [row[2] for row in findings.TRANSITIONS if row[:2] == (f["status"], kind)]
    if not to:
        return None
    seq = entries[-1]["seq"] + 1 if entries else 0
    row = findings.lane_row(f.get("lane"), f"finding {f['id']}")
    part = row.verify if row.verify is not None else _part(row, f)
    reproduce, verification = part.blocks(row, f, data, ref, audit._now(), seq, replays)
    wrong = findings.problems({**f, "status": to[0], "reproduce": reproduce, "verification": verification})
    if wrong:
        return f"finding {f['id']} would break {web.FINDING_SCHEMA} with this verdict ({wrong[0]}), so no verdict is written"
    return None
