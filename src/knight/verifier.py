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
   path, host), so one request's calls cover every finding seen at that
   request. A row's verify part may give the key instead (findings.Verifying
   `group`): a scout finding is grouped by its origin alone, since one second
   probe reads the whole fixed path list and names every platform there. A
   web request gets three replay calls of one send, ordinals 1 to 3, naming
   the lowest finding id of the group; an MCP server gets one more
   mcp-scan inspect call, of the target and port the finding's location
   names, its server set by the harness from the signed scope as for any
   call. The groups are ordered by their lowest finding id, so the same
   chain gives the same calls.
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

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from knight import audit, authorize, decision, dispatch, failure, findings, records, run
from knight.verify import web

# A request as a replay call resends it: scheme, port, method, path and the host the finding was seen on.
Key = tuple[str, int, str, str, str]
# The verdict kinds by the result each states, and the kinds that move a finding (findings.TRANSITIONS).
KINDS = {result: kind for kind, result in findings.VERDICTS.items()}
MOVES = frozenset(row[1] for row in findings.TRANSITIONS)
# The sends each web replay call asks for: a request's three calls of one send give the replies a verdict needs.
CALL_SENDS = findings.CALL_SENDS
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
    """One distinct request and the candidate findings seen at it, ordered by id."""

    key: Key
    findings: list[dict[str, Any]]

    @property
    def url(self) -> str:
        scheme, port, _method, path, host = self.key
        return f"{scheme}://{findings.host_header(host, scheme, port)}{path}"

    def calls(self, engagement: str, run_id: str) -> list[dict[str, Any]]:
        """The group's calls, as its row's verify part shapes them: for web, three replay calls of one send each that
        name the group's lowest finding id, from which the harness builds the request, differing only in their ordinal;
        for mcp, one more inspect call of the server, which names no finding and no server, on the target as the
        finding's newest source call wrote it (the part's `target`). The second look at an MCP server is a new inspect
        call, never a replay of a finding's input, so it never goes through findings.request, which builds a web
        replay's request."""
        host = self.key[4]
        # A group holds findings of one lane (plan), and its row names the call and shapes its inputs.
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        lane, tool, prof = row.replay_call
        # verify refuses a row whose part judges another lane before any call (NO_JUDGE); a plan may still shape its calls.
        part = row.verify if row.verify is not None else _part(row, self.findings[0])
        target = part.target(engagement, self.findings[0]) if part.target is not None else host
        return [{"engagement": engagement, "run_id": run_id, "lane": lane, "tool": tool, "profile": prof, "target": target,
                 "inputs": part.inputs(self.key, self.findings[0], n)} for n in range(1, part.calls + 1)]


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
    groups: dict[tuple[str, Key], list[dict[str, Any]]] = {}
    skipped: list[tuple[dict[str, Any], str]] = []
    for f in candidates:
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
        # One group per lane and request, so each group's calls are its own row's replay call. A row's verify part may
        # name the request a finding is grouped by (the scout row groups by origin, as one probe reads every path).
        part = findings.lane_row(f["lane"], f"finding {f['id']}").verify
        key: Key = part.group(f) if part is not None and part.group is not None else (loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"])
        groups.setdefault((f["lane"], key), []).append(f)
    ordered = [Group(k, sorted(v, key=lambda f: str(f["id"]))) for (_lane, k), v in groups.items()]
    return sorted(ordered, key=lambda g: str(g.findings[0]["id"])), skipped


def _located(loc: Any) -> bool:
    """Whether a finding's location holds every field of LOCATION with its type."""
    return isinstance(loc, dict) and all(k in loc and isinstance(loc[k], t) and not isinstance(loc[k], bool) for k, t in LOCATION.items())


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
) -> Report:
    """Replay the engagement's replayable candidates and append a verdict for each finding; with `dry_run`, only plan."""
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
    # Every group's findings are judged with their own row's judge and table (_judge_group, _append), so a hooked lane
    # that brings none of its own is refused here, before the dry run returns and before any call.
    for group in groups:
        for f in group.findings:
            _part(findings.lane_row(f.get("lane"), f"finding {f['id']}"), f)
    report = Report(groups, skipped)
    if dry_run or not groups:
        return report
    planned = [g.calls(engagement, run_id) for g in groups]
    # Every call replays a finding: the root is unwrapped here, once, and the run loop reads through this reader.
    reader = records.open(engagement).unlock()

    def execute(calls: list[dict[str, Any]]) -> list[Any]:
        results = dispatch.execute_many(calls, verified_scope, public_key, workers=workers, per_target=min(dispatch.DEFAULT_PER_TARGET, workers),
                                        recheck=recheck, prover=prover, reader=reader)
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
    return report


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
    run_id, call_lane = cdata.get("run_id"), row.replay_call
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
