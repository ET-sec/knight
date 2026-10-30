"""`knight verify`: replay each distinct request of an engagement's candidate findings once, and record a verdict for every finding it covers.

The steps, in order:

1. Refuse while the engagement is halted, so the kill switch never shows
   up as inconclusive verdicts, and while claimed work runs
   (decision.claimed_work), with the message `knight plan` gives, since a
   replay call and a verdict are both facts a running plan has not seen.
2. Take every `candidate` findings.collect lists, or only the ones named,
   and split them with verify.web.replayable: a finding the table cannot
   judge is skipped with its reason, and no chain entry records the skip.
3. Group the replayable ones by request (scheme, port, method, path, host),
   so one replay call covers every finding seen at that request. Each call
   names the lowest finding id of its group, and the calls are ordered by
   that id, so the same chain gives the same calls.
4. Run the calls through dispatch.execute_many, the path `knight run
   --calls` takes, with the run's prover and scope recheck. Each call sends
   its request three times; the gate, the guard and the argument hash judge
   it as any other call.
5. Read each call's record back through the records the chain vouches for,
   judge every finding of its group on the call's replies (verify.web.judge),
   and append one verdict entry per finding: `finding_replayed`,
   `finding_dropped` or `finding_replay_inconclusive`. The append's check
   refuses a verdict for a finding a verdict already moved, one whose replay
   entry is not in the chain or is a replay of another request, and one
   judged on a finished replay that a later scan call on the finding's target
   overtook (findings.reported_after), which the reader would not accept,
   and one that would leave the finding breaking its schema, which would stop
   the listing; that finding is reported unrecorded and stays a candidate.

A call that comes back refused, failed or halted gives each finding of its
group an inconclusive verdict naming the call's reasons and its `failure`
word (run.FAILURES), so infrastructure never drops a finding. findings.collect
judges every verdict again when it reads the chain, so a verdict entry
written here proves nothing on its own.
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


class VerifierError(Exception):
    """knight verify refuses before it makes any call."""


@dataclass
class Group:
    """One distinct request and the candidate findings seen at it, ordered by id."""

    key: Key
    findings: list[dict[str, Any]]

    @property
    def url(self) -> str:
        scheme, port, _method, path, host = self.key
        return f"{scheme}://{findings.host_header(host, scheme, port)}{path}"

    def call(self, engagement: str, run_id: str) -> dict[str, Any]:
        """The replay call for this request: it names the group's lowest finding id, and the harness builds the request from it."""
        scheme, port, _method, _path, host = self.key
        lane, tool, prof = findings.REPLAY_CALL
        return {"engagement": engagement, "run_id": run_id, "lane": lane, "tool": tool, "profile": prof, "target": host,
                "inputs": {"finding": self.findings[0]["id"], "scheme": scheme, "port": port}}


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
    """The replay calls to make, one per distinct request, and each candidate that is not replayed with the reason."""
    candidates = [f for f in findings.collect(engagement) if f["status"] == "candidate"]
    if only:
        ids = {f["id"] for f in candidates}
        for fid in only:
            if fid not in ids:
                raise VerifierError(f"finding {fid} is not a candidate the audit chain vouches for in engagement {engagement}")
        candidates = [f for f in candidates if f["id"] in set(only)]
    groups: dict[Key, list[dict[str, Any]]] = {}
    skipped: list[tuple[dict[str, Any], str]] = []
    for f in candidates:
        why = web.replayable(f)
        if why is not None:
            skipped.append((f, why))
            continue
        loc = f["location"]
        groups.setdefault((loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"]), []).append(f)
    ordered = [Group(k, sorted(v, key=lambda f: str(f["id"]))) for k, v in groups.items()]
    return sorted(ordered, key=lambda g: str(g.findings[0]["id"])), skipped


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
    report = Report(groups, skipped)
    if dry_run or not groups:
        return report
    calls = [g.call(engagement, run_id) for g in groups]
    # Every call replays a finding: the root is unwrapped here, once, and the run loop reads through this reader.
    results = dispatch.execute_many(calls, verified_scope, public_key, workers=workers, per_target=min(dispatch.DEFAULT_PER_TARGET, workers),
                                    recheck=recheck, prover=prover, reader=records.open(engagement).unlock())
    report.paused = results.paused
    # Every call of the run as the chain holds it, and the records of the ones that ran, read back through the chain.
    _head, entries = records.counted(engagement)
    by_record = {e["data"]["record"]: e for e in entries
                 if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("run_id") == run_id and isinstance(e["data"].get("record"), str)}
    _head, vouched = records.open(engagement).vouched_records(statuses=("done", "failed"), run_id=run_id)
    bodies = {data["record"]: body for _entry, data, body in vouched}
    for group, result in zip(groups, results, strict=True):
        report.results.append(result)
        report.outcomes += _judge_group(engagement, group, result, by_record, bodies)
    return report


def _judge_group(engagement: str, group: Group, result: Any, by_record: dict[str, dict[str, Any]], bodies: dict[str, dict[str, Any]]) -> list[Outcome]:
    """One verdict entry for each finding of the group, judged on the replies of the call that covered it."""
    entry: dict[str, Any] | None = None
    if getattr(result, "record", None) is not None:
        entry = by_record.get(result.record.name)
        if entry is None:
            why = f"the replay call's record {result.record.name} has no entry in the audit chain, so no verdict is written"
            return [Outcome(f["id"], "unrecorded", why) for f in group.findings]
    cdata: dict[str, Any] = entry["data"] if entry is not None else {}
    body = bodies.get(cdata.get("record", "")) or {}
    out = []
    for f in group.findings:
        if result.status == "done" and entry is not None:
            verdict = web.judge(f, body.get("responses") or [])
            extra: dict[str, Any] = {}
        else:
            # A refused, failed or halted call: no replies to judge, so the finding stays a candidate whatever the cause.
            verdict = web.Verdict("inconclusive", web.judge(f, []).criteria, [], _why_not_done(result, cdata, body))
            extra = {"failure": body["failure"]} if body.get("failure") in run.FAILURES else {}
            failure_class = _failure_class(cdata, result)
            if failure_class is not None:
                extra["failure_class"] = failure_class
        out.append(_append(engagement, f, entry, verdict, extra))
    return out


def _why_not_done(result: Any, cdata: dict[str, Any], body: dict[str, Any]) -> str:
    reasons = "; ".join(str(r) for r in result.reasons) or "no reason given"
    # A cause the call recorded (window_closed) is named beside its reasons.
    cause = cdata.get("cause", body.get("cause"))
    named = f" ({cause})" if isinstance(cause, str) else ""
    return f"the replay call was {result.status}{named}, so it gave no replies to judge: {reasons}"


def _failure_class(data: dict[str, Any], result: Any) -> str | None:
    """The replay call's failure class: the entry's own or its first mark's (failure.of), else the result's, else None."""
    value = failure.of(data)
    if value is not None:
        return value
    value = getattr(result, "failure_class", None)
    return value if isinstance(value, str) else None


def _append(engagement: str, f: dict[str, Any], call: dict[str, Any] | None, verdict: web.Verdict, extra: dict[str, Any]) -> Outcome:
    """Append one verdict entry, under a check that no verdict moved the finding first, that its replay entry is in the chain
    and replays this finding's request, that no scan reported the finding again after a finished replay, and that the
    finding as the verdict would move it still fits its schema."""
    loc, fid = f["location"], f["id"]
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    _bytes, sha256 = findings.request_bytes(loc["method"], loc["path"], header)
    cdata: dict[str, Any] = call["data"] if call is not None else {}
    ref = call["seq"] if call is not None else None
    data = {
        "finding": fid,
        "replay_entry": ref,
        "run_id": cdata.get("run_id"),
        "record": cdata.get("record"),
        "record_sha256": cdata.get("record_sha256"),
        "evidence_sha256": cdata.get("evidence_sha256"),
        "request": {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"], "request_sha256": sha256},
        "criteria": verdict.criteria,
        "met": verdict.met,
        "result": verdict.result,
        "reason": verdict.reason,
        "table_sha256": web.table().sha256,
        "by": dict(findings.VERIFIER),
        **extra,
    }

    def check(entries: list[dict[str, Any]]) -> str | None:
        for e in entries:
            d = e.get("data")
            if e.get("kind") in MOVES and isinstance(d, dict) and d.get("finding") == fid:
                return f"finding {fid} was already moved by audit entry {e['seq']}, so no second verdict is written"
        if ref is None:
            return None
        named = [e for e in entries if e.get("seq") == ref and e.get("kind") == "call" and isinstance(e.get("data"), dict)
                 and e["data"].get("record") == cdata.get("record")]
        if not named:
            return f"replay entry {ref} for finding {fid} is not in the audit chain, so no verdict is written"
        replay_of = named[0]["data"].get("replay_of")
        if not isinstance(replay_of, dict) or replay_of.get("request_sha256") != sha256:
            return f"replay entry {ref} is a replay of another request than finding {fid}'s, so no verdict is written"
        # The reader takes a verdict on a finished replay only when no source of the finding is newer than the replay.
        later = findings.reported_after(f, ref, entries) if cdata.get("status") == "done" else None
        if later is not None:
            return (f"finding {fid} was reported again by audit entry {later}, after its replay entry {ref}, so no verdict is written "
                    "on that replay; it stays a candidate for the next knight verify")
        return _moved_problem(f, data, ref, entries)

    try:
        written = audit.append(engagement, KINDS[verdict.result], data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, verdict.result, verdict.reason, written)


def _moved_problem(f: dict[str, Any], data: dict[str, Any], ref: int, entries: list[dict[str, Any]]) -> str | None:
    """Why the finding, as a verdict that moves it would leave it, breaks the schema; None when it fits or nothing moves.

    findings.collect fills the same blocks when it reads the verdict, and stops the listing on a finding that breaks
    the schema, so a verdict that fails here would leave the engagement's findings unreadable for good.
    """
    kind = KINDS[data["result"]]
    to = [row[2] for row in findings.TRANSITIONS if row[:2] == (f["status"], kind)]
    if not to:
        return None
    seq = entries[-1]["seq"] + 1 if entries else 0
    reproduce, verification = findings.blocks(data["request"], data["criteria"], data["run_id"], ref, data["evidence_sha256"], data["result"],
                                              data["reason"], audit._now(), seq)
    wrong = findings.problems({**f, "status": to[0], "reproduce": reproduce, "verification": verification})
    if wrong:
        return f"finding {f['id']} would break {web.FINDING_SCHEMA} with this verdict ({wrong[0]}), so no verdict is written"
    return None
