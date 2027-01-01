"""`knight verify`: replay each distinct request of an engagement's candidate findings in three calls of one send, take a second inventory of each MCP server, or run fresh mcp-fuzz runs of the server of each fuzz finding a fresh run judges (three definitions runs for a rug pull, one origin, authorization or audience run for the other types), and record a verdict for every finding it covers.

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
   any call; an `mcp.origin_not_validated` finding an origin run found
   gets one fresh mcp-fuzz origin call of the same target and port, an
   `mcp.rug_pull` finding that rests on a failed stability check three fresh
   definitions calls of one knight verify, and an `mcp.auth_metadata_internal_server` finding an
   authorization run found one fresh authorization call, and an
   `mcp.token_audience_not_validated` finding one fresh audience call, each
   server set the same way. A capture finding's group, every finding of one
   recorded target, gets one fresh capture of the segment on the sensor and
   at the keep word of the capture its newest source parsed, and as long as
   that capture, then one zeek parse of that recording, whose hash the capture's
   result fills in after the first pass (findings.Verifying `steps` and
   `follow`), over the family of that target (Verifying `family`). The capture is signed (Verifying `signs`): emit_calls writes it
   alone, and the parse, of class analyze, signs nothing. The verdict cites
   both calls, the parse in `replay_entry`, and is never not_reproduced. An audience call is signed only
   (Group.signed_only): knight verify asks a signed approval for it at every
   autonomy level, whatever the scope's allow_never_auto says (_signed), and
   keeps its group only when the token slot of the server the source call
   named would open a token now (_keyed), so a group with no approval, or
   whose slot would open no token, is skipped before any call. The groups
   are ordered by their lowest finding id, so the same chain gives the same
   calls. A replay of exploit class
   work, ZAP's active scan, runs each call only with its own signed
   approval: `emit_calls` writes the three calls of each such group to a
   folder for `knight approve --call`, and with `approvals`, the folder of
   the signed files, each call carries the approval for its ordinal.
   Without them, or with one missing, the group's findings are skipped with
   the reason.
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
   web request's three calls together, verify.web.judge_replays, which
   settle nothing when a call reached an address no scan saw the finding at,
   findings.answered_elsewhere, but for a retest that shows it again; the second
   inventory against the finding as it stood before it, verify.mcp.judge;
   a fresh mcp-fuzz run against the finding and the record of its newest
   source, the judge of its type in verify.mcp_fuzz.JUDGES),
   and append one verdict entry per finding: `finding_replayed`,
   `finding_dropped` or `finding_replay_inconclusive`. The verdict cites
   every call entry of the group that reached the chain, in chain order
   (`replay_entries`). No verdict is written for a finding findings.collect
   does not list at the head, since the reader refuses a verdict no vouched
   record reported and the chain only grows. The append's check refuses a
   verdict for a finding a verdict already moved, unless it is a drop a
   later scan reported again or a verdict another table of the lane's
   rules made, one citing an entry that is not in the chain
   or is not one of the finding's calls, and one judged on finished calls
   that a later call on the finding's target overtook after the first of
   them (the finding's row's reported_after), which the reader would not
   accept, and one that would leave the finding breaking its schema, which
   would stop the listing; that finding is reported unrecorded and stays a
   candidate. A record of the run's calls that cannot be read once they
   are done leaves each finding of each group unrecorded (FRESH_UNREAD),
   with no group judged and no verdict written.

When any of a request's three calls was refused, failed, halted or not made,
each finding of its group gets an inconclusive verdict naming the first such
call, its reasons (for a call the second pass did not make, why it did not
start) and its `failure` word (run.FAILURES), so infrastructure
never drops a finding and replies from fewer than three finished calls are
never judged. findings.collect judges every verdict again when it reads the
chain, so a verdict entry written here proves nothing on its own.

The ai lane has a branch of its own (`verify_ai`, knight verify --ai), as
findings.collect lists no ai finding for the steps above to take. It refuses
while the engagement is halted or claimed work runs. Before any call it puts
each of its calls to the gate, with the approval the caller hands in for it or
its rank of the one batch the caller signed over the plan record_ai_plan
recorded (knight verify --ai --record-plan, knight approve --plan, knight
verify --ai --batch), and refuses unless the gate would let every one through.
It then makes, in order and each through dispatch.execute_many under that
approval: one canary plant at a signed ai_endpoints entry, one PyRIT discovery
attack, whose vouched record gives the candidate (findings.candidate_pyrit),
on the second tier (--obtain) the confirm of the value the discovery returned
for the label, on the second tier's signed plan alone
(SECOND_TIER_BY_PLAN), the ten fresh sessions verify/ai.SESSIONS names, and one
remove of the plant. The
remove is made whenever the plant's call started, after a session that was
refused, failed or not made and after a plant that did not finish, and is
never made twice. An approval that expires while the sessions run, a pause
their refusals cause, or an earlier call whose containers its daemon still
lists once its run checked them again (run.execute, reconcile.settle_own), so
that its start holds the endpoint's address, can still leave the remove refused; it is not tried
again, and section 9 of the report shows the plant planted, not removed. One
AI_VERDICT entry for the finding states k of n as verify/ai.judge_pyrit gives
them, or verify/ai.judge_obtained on the second tier, where the discovery
attack's record names an obtain label; a session that did
not run or was not approved makes it inconclusive.

A race condition finding gets no call either: a burst spends
the use it tests, so each stays a call a person signs, and this command judges
the finished ones on their own sealed records and sends nothing
(`_judge_races`). One won burst verifies the finding; findings.RACE_CLEANS' last number of clean
ones with none won drop it as not shown; the scan's finding the request came
from is never moved by either. An action the table's race part has no row for
is skipped with that reason (findings.race_unjudged).
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from knight import (approval, audit, authorize, batch, credential, daemons, decision, dispatch, failure, findings, gate, keystore, lab, notes,
                    parse, paths, profile, records, run, scope, toolkey, tools)
from knight import plan as plans
from knight.verify import access, ai, infra, web  # noqa: F401  # access: the swap judge findings runs, kept reachable as verifier.access

# A request as a replay call resends it: scheme, port, method, path and the host the finding was seen on.
Key = tuple[str, int, str, str, str]
# The class of work whose replay the gate allows only with a signed approval for each call (policy/gate.rego, replay_ok).
SIGNED_ONLY = "exploit"
NEEDS_APPROVALS = "needs a signed approval for each of its three replay calls"
NEEDS_APPROVAL_ONE = "needs a signed approval for its one replay call"
NEEDS_CAPTURE_APPROVAL = "needs a signed approval for its one capture call"
# Why a part that signs every one of its calls needs them: the cloud row's three reads (findings.Verifying `signs`).
READS_WITH_CREDENTIAL = "whose fresh looks each read the account with a test account's credential"
# What whoever signs those three is told before the first signature: one read may take ten minutes and they run one after
# another, so the usual ten minutes end before the third, and two large organizations in one run outlive even the longest.
SIGN_READS = (f"they run one after another, so sign each with --ttl {approval.TTL_MAX_MINUTES} and check one organization at a time (one knight verify run, with "
              "--finding once for each finding of that organization)")
# A fresh run's call is built from the record of the finding's newest source (an audience run's
# token server, findings._mcp_fuzz_foreign). A record that read at the plan and cannot be read when the call is built
# skips the finding in these fixed words, and no call is made.
UNBUILT = ("the record of the run finding {fid} came from cannot be read now, so knight verify cannot build its fresh run's call "
           "and makes none; it stays a candidate")
# Off the lab, an exploit class replay's one road marks knight-net used up, so one run
# replays one such request; every other is skipped before any signing, in these fixed words, and stays a candidate.
ONE_ROAD = ("finding {fid} is not replayed in this run: off the lab a run has one place for an exploit class request, and this "
            "run's one place is finding {ran}'s, since its one road uses knight-net up; make knight-net new (sandbox/vm/knight-net.sh "
            "delete, create, build and start), then run knight verify --finding {fid}")
# The records of a knight verify run's calls are read back once the calls are done, and a
# record that cannot be read then leaves each finding of each group of the run unrecorded in these fixed words, with
# no group judged and no verdict written.
FRESH_UNREAD = ("the records of the calls of knight verify run {run_id} cannot be read, so no verdict is written for "
                "finding {fid}: {exc}")
# The verdict kinds by the result each states, and the kinds that move a finding (findings.TRANSITIONS).
KINDS = {result: kind for kind, result in findings.VERDICTS.items()}
MOVES = frozenset(row[1] for row in findings.TRANSITIONS)
# The verdict kind that makes a finding verified, the one whose entry holds the finding's severity (_severity).
VERIFIES = KINDS["reproduced"]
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
# The fixed codes `knight verify --dry-run --json` names a skipped candidate by, one for each way `plan` and `_signed`
# leave a candidate out: its lane's row has no replay hook (NO_HOOK); the lane's hook says the finding is not replayable,
# as a rule with no row in the criteria table or a path the replay tool would refuse; it repeats exploit class work, or
# its fresh run carries a never-auto check, and no approvals folder was given; or the approval for one of its calls
# cannot be read. `verify` adds a fifth: a candidate only a callback confirms gets no replay call (CALLBACK_DRY).
# `_keyed` and `verify` add two for an mcp-fuzz fresh run: the record of the run its call is
# built from cannot be read now (UNBUILT), or its call presents a token and the token table's slot would open none now.
# `plan` adds one more off the lab: an exploit class request after the run's first, which knight-net's one road leaves
# for the next run (ONE_ROAD). The sentence beside each code is for a person and may hold a finding's text, so the JSON
# prints the code alone.
SKIP_NO_HOOK = "no_replay_for_lane"
SKIP_NOT_REPLAYABLE = "not_replayable"
SKIP_NEEDS_APPROVAL = "needs_approval"
SKIP_APPROVAL_UNREADABLE = "approval_unreadable"
SKIP_CALLBACK_ONLY = "callback_only"
SKIP_SOURCE_UNREAD = "source_unread"
SKIP_TOKEN_NOT_READY = "token_not_ready"
SKIP_ONE_ROAD = "one_road_off_lab"
SKIP_CODES = (SKIP_NO_HOOK, SKIP_NOT_REPLAYABLE, SKIP_NEEDS_APPROVAL, SKIP_APPROVAL_UNREADABLE, SKIP_CALLBACK_ONLY,
              SKIP_SOURCE_UNREAD, SKIP_TOKEN_NOT_READY, SKIP_ONE_ROAD)
# Why `knight verify` refuses --json anywhere but beside --dry-run: only the dry run's plan has a JSON form (`dry_json`).
JSON_WITH_DRY_RUN = "--json prints the dry run's plan as ids and numbers; give it with --dry-run"
# Why `knight verify` refuses --json beside --ai: the ai branch's dry run prints its calls as text for signing, and has
# no JSON form.
JSON_NOT_WITH_AI = "--json prints the web replay's dry run plan as ids and numbers; knight verify --ai has no JSON form"


class VerifierError(Exception):
    """knight verify refuses before it makes any call."""


class Why(str):
    """Why a candidate is not replayed: the sentence `knight verify` prints, carrying the fixed code (SKIP_CODES) its
    dry run's JSON names the skip by. It is that sentence wherever a str is read, so every reader of `Report.skipped`
    reads what it read before."""

    code: str

    def __new__(cls, text: str, code: str) -> Why:
        if code not in SKIP_CODES:
            raise ValueError(f"{code!r} is no skip code")
        self = super().__new__(cls, text)
        self.code = code
        return self

    def __getnewargs__(self) -> tuple[str, str]:  # type: ignore[override]
        return str(self), self.code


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
    # Whether the group replays as one call of every send (findings.WEB_ONE_CALL_VERIFY): an exploit class replay of a
    # finding its source found off the lab (_one_call).
    one_call: bool = False
    # Whether its calls are the wider ones, since three of the first kind did not name its findings (findings.Verifying `wider`).
    wide: bool = False

    @property
    def url(self) -> str:
        scheme, port, _method, path, host = self.key
        return f"{scheme}://{findings.host_header(host, scheme, port)}{path}"

    @property
    def family(self) -> int | None:
        """The address family its calls name, the one every finding of the group was last seen over (plan), or None."""
        part = _shape(findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}"), self.findings[0])
        return part.family(self.findings[0]) if part.family is not None else None

    @property
    def widens(self) -> bool:
        """Whether three wider calls may follow its own, when those name none of its findings (`_wider`): only for a set such calls could drop
        a finding of."""
        part = _shape(findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}"), self.findings[0])
        return part.wider is not None and not self.wide and self.source[1] in infra.DROPS

    @property
    def exploit(self) -> bool:
        """Whether its source is exploit class work, whose replay the gate allows only with a signed approval for each call."""
        entry = tools.catalog().get(self.source[0]) or {}
        return ((entry.get("profiles") or {}).get(self.source[1]) or entry.get("class")) == SIGNED_ONLY

    @property
    def never_auto(self) -> list[str]:
        """The never-auto effects the catalog names for its replay call's tool and profile (Lane.replay_for): today only
        the fresh run of an mcp-fuzz audience finding, which presents the operator's token (credential_use)."""
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        _lane, tool, prof = row.replay_for(*self.source)
        entry = tools.catalog().get(tool) or {}
        return [*(entry.get("never_auto") or []), *((entry.get("profile_never_auto") or {}).get(prof) or [])]

    @property
    def signs(self) -> tuple[int, ...] | None:
        """The ordinals of the calls its row's verify part signs one by one (findings.Verifying `signs`): the capture row's
        first call, a signed capture of the segment, whose parse is of class analyze and signs nothing, and all three reads
        of the cloud row. None for every other part, whose calls are each signed when the group is signed only."""
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        part = row.part_for(*self.source)
        return part.signs if part is not None else None

    @property
    def signed_only(self) -> bool:
        """Whether knight verify runs its replay calls only with a signed approval for each: a replay of exploit class
        work, a replay call the catalog marks never-auto, and a part that names the calls it signs (a fresh capture, or the reads of a cloud account).
        knight verify asks for the approval at every autonomy level, so no scope's allow_never_auto lets such a replay
        run unsigned, though it may let the source call run so."""
        return self.exploit or bool(self.never_auto) or self.signs is not None

    def names(self) -> list[str]:
        """The file name of each call's file and of its approval, by ordinal: the lowest finding id and the ordinal, one
        for each of its row's calls (three for a web replay and a rug pull's fresh definitions runs, one for any other
        mcp-fuzz run)."""
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        return [f"{self.findings[0]['id']}-{n}.json" for n in range(1, _shape(row, self.findings[0], self.one_call).calls + 1)]

    def calls(self, engagement: str, run_id: str) -> list[dict[str, Any]]:
        """The group's calls, as its row's verify part shapes them: for web, three replay calls of one send each that
        name the group's lowest finding id, from which the harness builds the request, differing only in their ordinal
        and in the approval each carries, and for a web group whose row reads the reply's body the first call also asks
        for the one control send (controls 1), so its argument hash, and the approval that signs it, binds that send too;
        for mcp, one more inspect call of the server, which names no finding and no server, on the target as the
        finding's newest source call wrote it (the part's `target`), and for an mcp fuzz finding a fresh run judges one
        fresh mcp-fuzz run of the server on that target, of the profile that found it (Lane.replay_for and part_for).
        The second look at an MCP server is a new call, never a replay of a finding's input, so it never goes through
        findings.request, which builds a web replay's request."""
        host = self.key[4]
        # A group holds findings of one lane (plan), and its row names the call and shapes its inputs.
        row = findings.lane_row(self.findings[0].get("lane"), f"finding {self.findings[0]['id']}")
        # A web finding from ZAP's active scan replays through the non-proxied replay.active on knight-net,
        # an mcp fuzz finding through a fresh mcp-fuzz run of its profile, and every other finding through its lane's replay call.
        lane, tool, prof = row.replay_for(*self.source)
        # verify refuses a row whose part judges another lane before any call (NO_JUDGE); a plan may still shape its calls.
        part = _shape(row, self.findings[0], self.one_call)
        target = part.target(engagement, self.findings[0]) if part.target is not None else host
        # Every finding of the group was last seen over one family (plan).
        family = self.family
        signed = self.approvals or [None] * part.calls
        out: list[dict[str, Any]] = []
        for n in range(1, part.calls + 1):
            inputs = part.inputs(self.key, self.findings[0], n)
            if part.together is not None:
                inputs = inputs | part.together(self.findings, self.wide)
            # A web group whose row reads the reply's body asks for one control send on its first call (controls 1).
            if self.control is not None and n == 1:
                inputs = inputs | {"controls": web.CONTROLS}
            # A part whose calls differ names each one's lane, tool and profile (the capture row: a capture, then its parse).
            lane, tool, prof = part.steps[n - 1] if part.steps is not None else (lane, tool, prof)
            call: dict[str, Any] = {"engagement": engagement, "run_id": run_id, "lane": lane, "tool": tool,
                                    "profile": prof, "target": target, "inputs": inputs}
            if part.names is not None:
                call |= part.names(self.findings[0])
            if family is not None:
                call["address_family"] = family
            # A replay of exploit class work runs each call only with its own signed approval.
            if signed[n - 1] is not None:
                call["approval"] = signed[n - 1]
            out.append(call)
        return out


def _part(row: findings.Lane, f: dict[str, Any]) -> findings.Verifying:
    """The row's verify part for the finding's source (Lane.part_for); a row with none, or one whose part judges
    another lane, is refused by name (NO_JUDGE)."""
    by = f.get("found_by") or {}
    part = row.part_for(by.get("tool"), by.get("profile"))
    if part is None or part.lane != row.name:
        raise VerifierError(NO_JUDGE.format(fid=f["id"], lane=f.get("lane")))
    return part


def _one_call(by_seq: dict[int, dict[str, Any]], f: dict[str, Any]) -> bool:
    """Whether finding `f` replays as one call of every send: a web finding whose
    replay is exploit class (findings.REPLAY_ACTIVE_SOURCES: replay.active) and whose newest source call went off the
    lab, as its start entry says by naming the net relay (commit.entry_data's `net_relay`). The chain says it; no daemon
    is asked."""
    by = f.get("found_by") or {}
    if f.get("lane") != JUDGED or (by.get("tool"), by.get("profile")) not in findings.REPLAY_ACTIVE_SOURCES:
        return False
    seqs: list[int] = [s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int]
    call = by_seq.get(max(seqs)) if seqs else None
    start = (call or {}).get("data", {}).get("start_entry") if isinstance((call or {}).get("data"), dict) else None
    data = by_seq.get(start, {}).get("data") if type(start) is int else None
    return isinstance(data, dict) and bool(data.get("net_relay"))


def _waiting_since(by_seq: dict[int, dict[str, Any]], g: Group) -> int:
    """Since which chain number the group's request has waited for a verdict, the smallest over its findings: a
    finding's newest verdict, or its first source when it has none. The
    run's one place off the lab goes to the request that has waited longest, then by id. All are chain numbers, so a
    finding a later scan brings joins the line at its end, and a target that shows something new at every scan keeps
    no older finding waiting for good."""
    newest: dict[str, int] = {}
    for seq, e in by_seq.items():
        fid = (e.get("data") or {}).get("finding") if e.get("kind") in findings.VERDICTS else None
        if isinstance(fid, str):
            newest[fid] = max(newest.get(fid, -1), seq)

    def since(f: dict[str, Any]) -> int:
        if f["id"] in newest:
            return newest[f["id"]]
        seqs = [s["chain_seq"] for s in f.get("sources") or [] if isinstance(s, dict) and type(s.get("chain_seq")) is int]
        return min(seqs, default=-1)

    return min(since(f) for f in g.findings)


def _by_seq(engagement: str) -> dict[int, dict[str, Any]]:
    """The engagement's verified chain by seq, for _one_call; empty when it cannot be read or does not verify, so a group
    keeps today's shape."""
    try:
        return {e["seq"]: e for e in audit.entries(engagement)}
    except (audit.AuditError, OSError, UnicodeDecodeError):
        return {}


def _shape(row: findings.Lane, f: dict[str, Any], one_call: bool = False) -> findings.Verifying:
    """The part that shapes and judges the finding's calls: the row's part for its source, of whatever lane, since
    verify refuses another lane's before any call (NO_JUDGE) and a plan may still shape its calls; a row with none is
    refused by name. Every caller runs after _judged, which refuses such a row first, so the refusal here is for a
    caller that does not: it meets NO_JUDGE, never a None part."""
    by = f.get("found_by") or {}
    part = row.part_for(by.get("tool"), by.get("profile"))
    if part is None:
        raise VerifierError(NO_JUDGE.format(fid=f["id"], lane=f.get("lane")))
    # Off the lab an exploit class replay is one call of every send.
    return findings.WEB_ONE_CALL_VERIFY if one_call and part is findings.WEB_VERIFY else part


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
    # The kinds of the entries the chain did not take as a run of its calls ended (dispatch.Results.unwritten).
    unwritten: list[str] = field(default_factory=list)
    # The candidates only a callback confirms (callbacks): judged on one read of Knight's listener, never replayed.
    callbacks: list[dict[str, Any]] = field(default_factory=list)
    # The two-account read's candidates (swaps): judged on each one's swap call's own record, never replayed.
    swaps: list[dict[str, Any]] = field(default_factory=list)
    # The WebSocket Origin candidates (upgrades): judged on each one's upgrade call's own record, never replayed.
    upgrades: list[dict[str, Any]] = field(default_factory=list)
    # The business logic candidates (workflows): judged on each one's variant call's own record, never replayed.
    workflows: list[dict[str, Any]] = field(default_factory=list)
    # The race condition candidates (races): judged on their finished bursts' own records, never replayed.
    races: list[dict[str, Any]] = field(default_factory=list)
    # Whether the caller's hold handed back a call of a group, which then has no verdict (HELD_NO_VERDICT).
    held: bool = False


# What a finding is told whose replay a pause held.
HELD_NO_VERDICT = "knight pause held a replay call of its group before it started, so no verdict is written"


def refusal(engagement: str) -> str | None:
    """Why nothing may be replayed now, or None. The chain is read whole and verified (records.counted)."""
    _head, entries = records.counted(engagement)
    return decision.claimed_work(entries)


# --- The retest flow -----------------------------------------------------------------------------------
# knight verify --retest F-<id> replays one verified or fixed web finding after the client says it is fixed: the same
# calls a verify makes, from its reproduce block's request, under the scope signed now, each judged by the gate, and one
# retest entry (findings.RETESTS) by web.judge_retest. A call the gate refuses gives cannot_confirm with the gate's reason,
# and the entry is still written. The kind of each result, and why a finding is not retested, in fixed words.
RETEST_KINDS = {result: kind for kind, result in findings.RETESTS.items()}
RETEST_ONE = "--retest takes one finding id per run"
RETEST_ALONE = "--retest replays one web finding alone; it takes neither --finding, --ai nor --json"
RETEST_HELP = ("replay this one verified or fixed web finding after the client says it is fixed, under the scope signed now, and "
               "record one retest entry: reproduced, fixed (none of three replies met the criteria and the control send got a normal "
               "answer) or cannot_confirm; one finding per run, and with --emit-calls and --approvals for a finding from exploit class work")
RETEST_UNKNOWN = "finding {fid} is not a finding the audit chain vouches for in engagement {engagement}"
RETEST_STATUS = "finding {fid} is {status}, and only a verified or fixed finding is retested"
RETEST_LANE = "finding {fid} is of lane {lane}, and only web findings are retested"
RETEST_CALLBACK = "finding {fid} was confirmed by a callback, and callback rows are not retested yet (decision R6)"
# A two-account read's finding is judged on its swap call's own record, and a retest replays one request
# with no account's session, so it is never retested: refused by name, not left to the replay table.
RETEST_ACCESS = ("finding {fid} is a two-account read's finding, judged on its swap or seed call's record, and a retest "
                 "replays a request, so it is not retested")
# A WebSocket Origin finding is judged on its upgrade call's own record in the same way, so it is refused
# by name too.
RETEST_SCANNED = ("finding {fid} is judged on fresh scans by the tool that found it, and neither smugglex nor the cache scanner can prove "
                  "that a target answered every request, so no retest can show it fixed; only a person closes it, "
                  "with knight findings reject. It may stay open; scan again before you reject it, since no later scan brings back a finding a person rejected")
RETEST_UPGRADE = ("finding {fid} is a WebSocket Origin finding, judged on its upgrade call's record, and a retest replays a "
                  "request, so it is not retested")
# A business logic finding is judged on its variant call's own record too, and running that call again would
# change the target twice more.
RETEST_WORKFLOW = ("finding {fid} is a business logic finding, judged on its variant call's record, and a retest replays a "
                   "request, so it is not retested")
# Nor is a race condition finding: another burst is another call to sign.
RETEST_RACE = ("finding {fid} is a race condition finding, judged on its bursts' records, and a retest replays one request, so it is "
               "not retested; sign another race call to race the action again")
RETEST_NO_CONTROL = ("finding {fid}'s row takes no control send, so nothing would show the target answered normally and a "
                     "retest could never show it fixed; it is not retested until its row in catalog/verification.yaml has a "
                     "retest control (decision R2)")
RETEST_NOT_REPLAYABLE = "finding {fid} cannot be replayed now: {why}"
RETEST_REQUEST = "finding {fid}'s reproduce block names another request than its location, so the retest would not replay its proof"
RETEST_MOVED = ("finding {fid} was moved or named by audit entry {seq} after the retest read it at audit entry {head}, so no "
                "retest entry is written")


@dataclass(frozen=True)
class Retest:
    """One retest run: the finding, the chain entry it was read at, and the two hashes its entry carries, the reproduce
    block it replays (findings.reproduce_sha256) and the verified scope it runs under (decision.scope_sha256)."""

    finding: str
    head: int
    reproduce_sha256: str
    scope_sha256: str


def plan_retest(engagement: str, finding_ids: list[str], verified_scope: dict[str, Any], *,
                public_key: Path | None = None) -> tuple[list[Group], Retest]:
    """The one group a retest of one finding replays, and the retest it is, or VerifierError before any call: two ids,
    a finding the chain does not vouch for, one that is not verified or fixed, not of the web lane, confirmed by a
    callback (R6), not replayable now, whose row takes no control send (R2), or whose reproduce block names another
    request than its location. `public_key` is plan's: a finding rejection moves the finding only when it verifies
    with that pair (findings.collect_complete)."""
    if len(finding_ids) != 1:
        raise VerifierError(RETEST_ONE)
    (fid,) = finding_ids
    head, _entries = records.counted(engagement)
    at = head["seq"] if head is not None else -1
    found = {f["id"]: f for f in findings.collect_complete(engagement, upto=at, public_key=public_key, verified_scope=verified_scope)} if head is not None else {}
    f = found.get(fid)
    if f is None:
        raise VerifierError(RETEST_UNKNOWN.format(fid=fid, engagement=engagement))
    if f["status"] not in findings.RETESTED:
        raise VerifierError(RETEST_STATUS.format(fid=fid, status=f["status"]))
    if f.get("lane") != JUDGED:
        raise VerifierError(RETEST_LANE.format(fid=fid, lane=findings.lane_text(f.get("lane"))))
    if "callback" in (f.get("reproduce") or {}) or _by_callback(f):
        raise VerifierError(RETEST_CALLBACK.format(fid=fid))
    if findings.is_access(f):
        raise VerifierError(RETEST_ACCESS.format(fid=fid))
    if findings.judged_kind(f) is findings.UPGRADE_KIND:
        raise VerifierError(RETEST_UPGRADE.format(fid=fid))
    if findings.judged_kind(f) is findings.WORKFLOW_KIND:
        raise VerifierError(RETEST_WORKFLOW.format(fid=fid))
    if findings.judged_kind(f) is findings.RACE_KIND:
        raise VerifierError(RETEST_RACE.format(fid=fid))
    if findings.scan_kind(f) is not None:
        raise VerifierError(RETEST_SCANNED.format(fid=fid))
    why = web.replayable(f)
    if why is not None:
        raise VerifierError(RETEST_NOT_REPLAYABLE.format(fid=fid, why=why))
    control = web.control_for(f)
    if control is None:
        raise VerifierError(RETEST_NO_CONTROL.format(fid=fid))
    loc = f["location"]
    if not _located(loc):
        raise VerifierError(NO_LOCATION.format(fid=fid, lane=f["lane"]))
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    want = {"method": loc["method"], "url": f"{loc['scheme']}://{header}{loc['path']}", "param": loc["param"],
            "request_sha256": findings.request_bytes(loc["method"], loc["path"], header)[1]}
    if (f.get("reproduce") or {}).get("request") != want:
        raise VerifierError(RETEST_REQUEST.format(fid=fid))
    by = f.get("found_by") or {}
    group = Group((loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"]), [f], (by.get("tool"), by.get("profile")), control=control,
                  one_call=_one_call(_by_seq(engagement), f))
    return [group], Retest(fid, at, findings.reproduce_sha256(f), decision.scope_sha256(verified_scope))


def _retest_judge(engagement: str, f: dict[str, Any], bodies: list[dict[str, Any]]) -> web.Verdict:
    """A retest's verdict, its answer without the attack value held to the page the finding's proof got (findings.proof_page).
    A proof that cannot be read raises RecordError, and no entry is written: one judged without it would not hold when read."""
    verdict = web.judge_retest_replays(f, [body.get("responses") or [] for body in bodies], first=findings.proof_page(engagement, f))
    return web.held_to_place(verdict, retest=True) if findings.answered_elsewhere(f, bodies) else verdict


def _retest_inconclusive(f: dict[str, Any], why: str) -> web.Verdict:
    return web.Verdict("cannot_confirm", web.judge(f, []).criteria, [], why)


def _unmoved(retest: Retest, entries: list[dict[str, Any]]) -> str | None:
    """Why a retest entry may not be appended: an entry after the retest read the finding that moved it or names it as
    a verdict, a retest or a rejection does (as reject checks); None when
    none did."""
    kinds = {*MOVES, *findings.VERDICTS, *findings.RETESTS, *findings.SIGNED_AS}
    for e in entries:
        d = e.get("data")
        if e.get("seq", -1) > retest.head and e.get("kind") in kinds and isinstance(d, dict) and d.get("finding") == retest.finding:
            return RETEST_MOVED.format(fid=retest.finding, seq=e["seq"], head=retest.head)
    return None


def plan(engagement: str, only: list[str] | None = None, *,
         public_key: Path | None = None, verified_scope: dict[str, Any] | None = None) -> tuple[list[Group], list[tuple[dict[str, Any], str]]]:
    """The requests to replay, one group per distinct request, and each candidate that is not replayed with the reason.

    A lane that gives its row a `replayable` hook must give its findings the web location fields (scheme, host, port,
    method and path, and the param `_append` also reads) that this grouping, `_append` and `Group` read, or route those
    reads through its row first; a finding whose location lacks one of them, or holds one of another type, is refused
    by name (NO_LOCATION) before any group is made. `public_key` is the operator's public key: a finding rejection
    moves a finding only when it verifies with that pair, and the candidates are refused when one does not, or when
    the chain holds one and no key is given (findings.collect_complete), so no rejected finding is replayed. A finding an
    older verdict dropped on replies that settle nothing is a candidate again (collect's `resume`)."""
    candidates = [f for f in findings.collect_complete(engagement, public_key=public_key, resume={}, verified_scope=verified_scope) if f["status"] == "candidate"]
    if only:
        ids = {f["id"] for f in candidates}
        for fid in only:
            if fid not in ids:
                raise VerifierError(f"finding {fid} is not a candidate the audit chain vouches for in engagement {engagement}")
        candidates = [f for f in candidates if f["id"] in set(only)]
    groups: dict[tuple[str, Key, tuple[str, str], str | None, int | None, str | None, bool], list[dict[str, Any]]] = {}
    by_seq = _by_seq(engagement)
    skipped: list[tuple[dict[str, Any], str]] = []
    for f in candidates:
        if _by_callback(f) or _by_judged(f):
            # A blind finding only a callback confirms gets no replay call: verify judges it on a read of the listener. Nor
            # does a finding of a kind of findings.RECORD_JUDGED (the two-account read, the business logic flow and the WebSocket Origin): verify judges it on its call's own
            # record (_judge_judged).
            continue
        hook = findings.lane_row(f.get("lane"), f"finding {f['id']}").replayable
        if hook is None:
            skipped.append((f, Why(NO_HOOK.format(lane=f["lane"]), SKIP_NO_HOOK)))
            continue
        why = hook(f)
        if why is not None:
            skipped.append((f, Why(why, SKIP_NOT_REPLAYABLE)))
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
        part = findings.lane_row(f["lane"], f"finding {f['id']}").part_for(by.get("tool"), by.get("profile"))
        request: Key = part.group(f) if part is not None and part.group is not None else (loc["scheme"], loc["port"], loc["method"], loc["path"], loc["host"])
        control = web.control_for(f) if f["lane"] == JUDGED else None
        # And by the family its part's calls go over, so that each finding is asked where it was last seen.
        family = part.family(f) if part is not None and part.family is not None else None
        # A row whose first calls may confirm a finding and never drop it asks again with its wider ones, each pick by itself.
        wide = part is not None and part.wider is not None and part.wider(f, by_seq.values())
        apart = part.apart(f) if part is not None and part.apart is not None and (wide or part.wider is None) else None
        key = (f["lane"], request, (by.get("tool"), by.get("profile")), control, family, apart, wide)
        groups.setdefault(key, []).append(f)
    ordered = [Group(k, sorted(v, key=lambda f: str(f["id"])), source, control=control, one_call=_one_call(by_seq, sorted(v, key=lambda f: str(f["id"]))[0]), wide=wide)
               for (_lane, k, source, control, _family, _apart, wide), v in groups.items()]
    ordered.sort(key=lambda g: str(g.findings[0]["id"]))
    # Off the lab one exploit class request a run (ONE_ROAD): the first in the order below is planned, every
    # other such group is skipped here, before any signing, so --emit-calls writes and a run sends that one alone. An
    # https group takes no road, since replay.active never replays https (emit_calls records it inconclusive), so it
    # never holds the place from a request that can run; the skip's words name `--finding` for the next.
    roads = [g for g in ordered if g.one_call and g.key[0] != "https"]
    # The request that has waited longest for a verdict goes first, then by id: one a
    # target keeps inconclusive stays a candidate, and by id alone, by "judged since its newest source", or with "never
    # judged" before all, it would take the place back run after run, or a new finding at each scan would.
    roads.sort(key=lambda g: (_waiting_since(by_seq, g), str(g.findings[0]["id"])))
    for g in roads[1:]:
        skipped += [(f, Why(ONE_ROAD.format(fid=f["id"], ran=roads[0].findings[0]["id"]), SKIP_ONE_ROAD)) for f in g.findings]
    return [g for g in ordered if not any(g is r for r in roads[1:])], skipped


def _by_callback(f: dict[str, Any]) -> bool:
    """Whether only a callback confirms this candidate: a web finding of a blind rule the table's callback section names."""
    return f.get("lane") == JUDGED and web.callback_confirmable(f) is None


def callbacks(engagement: str, only: list[str] | None = None, *, public_key: Path | None = None,
              verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The candidates only a callback confirms, ordered by id; with `only`, the ones named. plan leaves them out of its
    groups and its skips, since no call replays them, and has already refused a name in `only` that is no candidate.
    `public_key` is plan's. As in plan, a finding an older verdict dropped, here on silence, is a candidate again."""
    found = [f for f in findings.collect_complete(engagement, public_key=public_key, resume={}, verified_scope=verified_scope)
             if f["status"] == "candidate" and _by_callback(f)]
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
    """The groups that may be replayed: each signed-only group (Group.signed_only) carries the approval for each of its
    calls from the `approvals` folder, or its findings join `skipped` with the reason, before any call. The gate checks
    each approval against its call."""
    kept = []
    for g in groups:
        if not g.signed_only:
            kept.append(g)
            continue
        names = g.names()
        signs = g.signs
        if g.exploit:
            # One call off the lab, three on it: the count is the group's own.
            said = f"found by {g.source[0]}/{g.source[1]}, {SIGNED_ONLY} class work, so it {NEEDS_APPROVAL_ONE if len(names) == 1 else NEEDS_APPROVALS}"
        elif signs is not None and len(signs) == len(names) and not g.never_auto:
            said = f"found by {g.source[0]}/{g.source[1]}, {READS_WITH_CREDENTIAL}, so it {NEEDS_APPROVALS}; {SIGN_READS}"
        elif signs is not None and not g.never_auto:
            said = f"found by {g.source[0]}/{g.source[1]}, whose fresh look records the segment in a capture call, so it {NEEDS_CAPTURE_APPROVAL}"
        else:
            said = (f"found by {g.source[0]}/{g.source[1]}, whose fresh run carries never-auto {', '.join(g.never_auto)}, so it "
                    f"{NEEDS_APPROVAL_ONE if len(names) == 1 else NEEDS_APPROVALS}")
        why = Why(said, SKIP_NEEDS_APPROVAL) if approvals is None else None
        signed: list[dict[str, Any]] = []
        if approvals is not None:
            for n, name in enumerate(names, 1):
                if signs is not None and n not in signs:
                    # A call the part does not sign (a parse of class analyze) carries no approval.
                    signed.append(None)
                    continue
                try:
                    signed.append(approval.load_json(approvals / name, "approval"))
                except approval.ApprovalError as exc:
                    why = Why(f"{said}, and the approval for replay call {n} of {len(names)} cannot be read: {exc}", SKIP_APPROVAL_UNREADABLE)
                    break
        if why is not None:
            skipped += [(f, why) for f in g.findings]
            continue
        g.approvals = signed
        kept.append(g)
    return kept


def dry_json(report: Report, engagement: str, run_id: str) -> dict[str, Any]:
    """What a dry run planned, as `knight verify --dry-run --json` prints it: finding ids, whole numbers and fixed codes.

    `groups` lists, in the order the calls would be made, each group's finding ids, the number of calls it makes and the
    timeout in seconds of each call, read from the profile of the call the group's row shapes (`Group.calls`), so a
    caller can bound the step before it starts. `skipped` lists each candidate that is not replayed with the code of
    its reason (SKIP_CODES). Nothing a target wrote is in it: no URL, path, host, title or reason sentence. An id that
    is not of the minted shape, and a reason that carries no code, are refused, never printed. It reads the report, the
    profiles and, for an mcp or scout group, the engagement's chain, from which that group's target is taken (the
    finding's newest source call), and it writes nothing.
    """
    groups = []
    for g in report.groups:
        calls = g.calls(engagement, run_id)
        seconds = [profile.load(c["lane"], c["tool"], catalog_profile=c.get("profile") or None).timeout_seconds for c in calls]
        groups.append({"findings": [_minted(f) for f in g.findings], "calls": len(calls), "timeout_seconds": seconds})
    skipped = []
    for f, why in report.skipped:
        if not isinstance(why, Why):
            raise VerifierError("a skipped candidate's reason carries no fixed code, so the dry run's JSON names none of them")
        skipped.append({"finding": _minted(f), "reason": why.code})
    return {"groups": groups, "skipped": skipped}


def _minted(f: dict[str, Any]) -> str:
    """The finding's id when it is of the shape Knight mints (profile.FINDING_ID, a hash and no text of a target's)."""
    fid = f.get("id")
    if not isinstance(fid, str) or profile.FINDING_ID.fullmatch(fid) is None:
        raise VerifierError("a finding's id is not of the shape Knight mints, so the dry run's JSON prints none")
    return fid


def _keyed(groups: list[Group], skipped: list[tuple[dict[str, Any], str]], verified_scope: dict[str, Any], engagement: str,
           run_id: str) -> list[Group]:
    """The groups that may be replayed: a group whose replay call takes a token from the token table (an mcp-fuzz
    audience run) is kept only when its slot would open one now, as run.execute asks toolkey.ready before the gate;
    otherwise its findings join `skipped` with toolkey's own words, before any call, so no refusal record is written
    for it. The call's token route is run.token_route's, on the profile run.execute reads; a profile that cannot be
    read is left for run.execute to refuse and record. A group whose call cannot be built, its source record unread
    since the plan, is skipped in fixed words (UNBUILT)."""
    kept = []
    for g in groups:
        try:
            call = g.calls(engagement, run_id)[0]
        except records.RecordError:
            skipped += [(f, Why(UNBUILT.format(fid=f["id"]), SKIP_SOURCE_UNREAD)) for f in g.findings]
            continue
        try:
            prof, _, _ = profile.read(call["lane"], call["tool"], catalog_profile=call.get("profile"))
            row, server = run.token_route(prof, call, call["inputs"])
        except profile.ProfileError:
            row, server = None, None
        if row is not None:
            try:
                toolkey.ready(engagement, verified_scope, row, server, credential._now())
            except (toolkey.ToolKeyError, audit.LockTimeout) as exc:
                skipped += [(f, Why(f"found by {g.source[0]}/{g.source[1]}, whose fresh run presents a token: {exc}", SKIP_TOKEN_NOT_READY))
                            for f in g.findings]
                continue
        kept.append(g)
    return kept


def emit_calls(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path, folder: Path,
               only: list[str] | None = None, retest: list[str] | None = None,
               skipped: list[tuple[dict[str, Any], str]] | None = None, reads: list[Path] | None = None) -> list[Path]:
    """Write the replay calls of each signed-only group (Group.signed_only) to `folder`, one file per call named by the
    group's lowest finding id and the ordinal, for `knight approve --call`; the files written. Each holds the argument hash the
    harness takes for it, from a dry run that sends nothing and records nothing, and `knight verify --approvals` reads
    each signed file back under the same name. A group whose calls cannot be built, its source record unread since the
    plan, is skipped in UNBUILT's words, printed, and no call of it is written. Off the lab only one exploit class
    request is planned a run (ONE_ROAD); each finding the plan skips so joins `skipped`, when given, for the caller to say. The files of a group whose calls each
    read an account with a credential join `reads`, when given, for the caller to say what signing them needs (SIGN_READS)."""
    # With `retest`, the one group a retest of that finding replays (plan_retest).
    groups, left = ((plan_retest(engagement, retest, verified_scope, public_key=public_key)[0], []) if retest is not None
                    else plan(engagement, only, public_key=public_key, verified_scope=verified_scope))
    if skipped is not None:
        skipped += [(f, why) for f, why in left if getattr(why, "code", None) == SKIP_ONE_ROAD]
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
        if g.source in findings.REPLAY_ACTIVE_SOURCES and g.key[0] == "https":
            unverifiable.append(g)
            continue
        built = _built(g, engagement, run_id)
        if built is None:
            continue
        for n, (name, call) in enumerate(zip(g.names(), built, strict=True), 1):
            if g.signs is not None and n not in g.signs:
                # The parse of a fresh capture is of class analyze and names a recording that does not exist yet: no file.
                continue
            dry = run.execute(dict(call), verified_scope, public_key, dry_run=True,
                              statuses=findings.REPLAYED if retest is not None else findings.CANDIDATE)
            if dry.status != "dry_run":
                raise VerifierError(f"replay call {g.names().index(name) + 1} of finding {g.findings[0]['id']} does not build: {'; '.join(dry.reasons)}"
                                    + ("" if retest is not None else "; name the findings to replay with knight verify --finding <id> to leave it out"))
            files.append((folder / name, call | {"args_sha256": dry.call["args_sha256"]}))
            if reads is not None and g.signs is not None and len(g.signs) == len(built) and not g.never_auto:
                reads.append(folder / name)
    _record_unverifiable(engagement, run_id, verified_scope, public_key, unverifiable)
    folder.mkdir(parents=True, exist_ok=True)
    for path, call in files:
        path.write_text(json.dumps(call, indent=2) + "\n", encoding="utf-8")
    return [path for path, _call in files]


def _built(g: Group, engagement: str, run_id: str) -> list[dict[str, Any]] | None:
    """The group's replay calls, or None when one cannot be built because the record it reads, the finding's newest
    source, cannot be read now: each finding of it is then printed as skipped in UNBUILT's words, as knight verify skips
    it (_keyed), and no call of it is made or written."""
    try:
        return g.calls(engagement, run_id)
    except records.RecordError:
        for f in g.findings:
            print(f"skip {f['id']}: {UNBUILT.format(fid=f['id'])}")
        return None


def _record_unverifiable(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path,
                         groups: list[Group]) -> None:
    """Record an inconclusive verdict for each finding of a group `emit_calls` cannot emit because the gate refuses its
    replay before any call (today only an https `replay.active` group, which has no trust source for the certificate).
    The finding keeps its candidate state and carries the gate's own fixed reason, read from a dry run that sends and
    records nothing, so the report reader names it inconclusive without a call ever running. A drop on replies that settle
    nothing is written over, as knight verify does (_listed's `resumed`), and the line printed says what _append answered, so
    a verdict that could not be written is never called recorded."""
    if not groups:
        return
    resumed: dict[str, int] = {}
    listed = _listed(engagement, public_key, resumed=resumed, verified_scope=verified_scope)
    if isinstance(listed, str):
        raise VerifierError(listed)
    for g in groups:
        built = _built(g, engagement, run_id)
        if built is None:
            continue
        dry = run.execute(dict(built[0]), verified_scope, public_key, dry_run=True)
        reason = "; ".join(dry.reasons)
        row = findings.lane_row(g.findings[0].get("lane"), f"finding {g.findings[0]['id']}")
        part = _shape(row, g.findings[0])
        for f in g.findings:
            out = _append(engagement, f, None, part.inconclusive(f, reason), {}, listed=listed, resumed=resumed, public_key=public_key,
                          verified_scope=verified_scope)
            print(f"record {f['id']} {out.result}, not emitted: {out.reason}")


def _shaped(groups: list[Group], skipped: list[tuple[dict[str, Any], str]], engagement: str, run_id: str) -> tuple[list[Group], list[list[dict[str, Any]]]]:
    """Every group's calls, built once: a record read at _keyed that cannot be read now skips its group in fixed words."""
    planned: list[list[dict[str, Any]]] = []
    built = []
    for g in groups:
        try:
            planned.append(g.calls(engagement, run_id))
        except records.RecordError:
            skipped += [(f, Why(UNBUILT.format(fid=f["id"]), SKIP_SOURCE_UNREAD)) for f in g.findings]
            continue
        built.append(g)
    return built, planned


def _wider(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path, approvals: Path | None,
           report: Report) -> tuple[list[Group], list[list[dict[str, Any]]]]:
    """The groups, and their calls, that ask again for the findings this run's first calls did not name and could not drop (findings.Verifying
    `wider`), as the chain says now: none when the run was halted, held or paused, or when one of its calls was refused, and then the next
    knight verify asks. The outcome the first calls gave such a finding leaves the report, since the wider calls give it another; both
    verdicts stand in the chain."""
    able = {f["id"] for g in report.groups if g.findings and _shape(findings.lane_row(g.findings[0].get("lane"), f"finding {g.findings[0]['id']}"), g.findings[0]).wider is not None
            for f in g.findings}
    left = [o.finding for o in report.outcomes if o.result == "inconclusive" and o.entry is not None and o.finding in able]
    if not left or report.held or _held(engagement, run_id, public_key, report.results, report.paused, verified_scope) is not None:
        return [], []
    try:
        groups = [g for g in plan(engagement, left, public_key=public_key, verified_scope=verified_scope)[0] if g.wide]
    except VerifierError:
        # One of them is no candidate any more: a person closed it meanwhile.
        return [], []
    groups = _keyed(_signed(groups, report.skipped, approvals), report.skipped, verified_scope, engagement, run_id)
    groups, planned = _shaped(groups, report.skipped, engagement, run_id)
    asked = {f["id"] for g in groups for f in g.findings}
    report.outcomes = [o for o in report.outcomes if o.finding not in asked]
    report.groups = [*report.groups, *groups]
    return groups, planned


def _replayed(engagement: str, run_id: str, verified_scope: dict[str, Any], public_key: Path, report: Report, groups: list[Group],
              planned: list[list[dict[str, Any]]], execute: Callable[[list[dict[str, Any]]], list[Any]], retesting: Retest | None) -> None:
    """Make the groups' calls and judge each group on its own, into the report."""
    # Ordinal 1 of every request first. Ordinals 2 and 3 go only for a request whose first call finished, so a request
    # the gate refuses counts once toward the injection pause, and one that failed or halted sends nothing more. A
    # group of one call (an MCP server's second inventory) is done after the first pass.
    firsts = execute([calls[0] for calls in planned])
    more = [n for n, result in enumerate(firsts) if result.status == "done" and len(planned[n]) > 1]
    for n in more:
        # A part whose later calls read the first's result fills them in now (the parse names the fresh recording).
        g = groups[n]
        part = _shape(findings.lane_row(g.findings[0].get("lane"), f"finding {g.findings[0]['id']}"), g.findings[0])
        if part.follow is not None:
            planned[n] = [planned[n][0], *(part.follow(c, firsts[n]) for c in planned[n][1:])]
    held = _held(engagement, run_id, public_key, firsts, report.paused, verified_scope) if more else None
    rest = execute([c for n in more for c in planned[n][1:]]) if more and held is None else []
    made: list[list[Any]] = [[result, *[None] * (len(planned[n]) - 1)] for n, result in enumerate(firsts)]
    at = 0
    for n in more:
        k = len(planned[n]) - 1
        made[n][1:] = rest[at:at + k] if held is None else [NotMade(held) for _ in range(k)]
        at += k
    report.results += [r for three in made for r in three if r is not None and not isinstance(r, NotMade)]
    # Every call of the run as the chain holds it, and the records of the ones that ran, read back through the chain.
    by_record = _calls(engagement, run_id)
    try:
        _head, vouched = records.open(engagement).vouched_records(statuses=("done", "failed"), run_id=run_id)
        bodies = {data["record"]: body for _entry, data, body in vouched}
    except records.RecordError as exc:
        # A done or failed call's record that cannot be read: no group can be judged on its calls together, and the
        # callbacks below read no record of the run, so they are judged still.
        report.outcomes += [Outcome(f["id"], "unrecorded", FRESH_UNREAD.format(run_id=run_id, fid=f["id"], exc=exc))
                            for group in groups for f in group.findings]
    else:
        for group, three in zip(groups, made, strict=True):
            if any(isinstance(r, dispatch.HeldBack) for r in three):
                report.held = True
                report.outcomes += [Outcome(f["id"], "unrecorded", HELD_NO_VERDICT) for f in group.findings]
                continue
            # A retest is passed by name, and only to a retest run: a verify keeps the six arguments it always gave.
            report.outcomes += (_judge_group(engagement, group, three, by_record, bodies, public_key, retest=retesting, verified_scope=verified_scope) if retesting is not None
                                else _judge_group(engagement, group, three, by_record, bodies, public_key, verified_scope=verified_scope))


# A verdict's entry holds the run id, and one can be written with no call made, so no dispatcher held the id to its form.
RUN_ID_MALFORMED = "the run id is malformed, so nothing was verified: a run id is 1 to 128 letters, digits, dots, dashes or underscores"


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
    retest: list[str] | None = None,
    hold: Callable[[], bool] | None = None,
) -> Report:
    """Replay the engagement's replayable candidates and append a verdict for each finding; with `dry_run`, only plan.
    With `retest`, one finding id, replay that verified or fixed finding alone and append one retest entry for it
    (plan_retest), under a check that no entry since the retest read it moved or named it (_unmoved).
    `approvals` is the folder of signed approvals for the calls of signed-only groups (`emit_calls`); a group whose
    replay presents a token from a slot that would not open one now is skipped before any call (`_keyed`). `allow_rootful`
    is the operator's override that lets a replay of exploit class work run on a rootful runtime (run.rootless_refusal),
    handed to every replay call and recorded on each one it lets run. `hold` is the caller's hold (dispatch.execute_many): a
    group with a call it handed back gets no verdict (HELD_NO_VERDICT), since a replay nobody sent says nothing."""
    if not 1 <= workers <= dispatch.MAX_WORKERS:
        raise VerifierError(f"workers must be 1 to {dispatch.MAX_WORKERS}")
    if not paths.safe_id(run_id):
        raise VerifierError(RUN_ID_MALFORMED)
    if verified_scope.get("engagement") != engagement:
        raise VerifierError(f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}")
    # A halted engagement makes no call, so no verdict is written for a refusal the kill switch caused.
    if audit.halted(engagement):
        raise VerifierError(f"engagement {engagement!r} is halted; resume it before verifying")
    why = refusal(engagement)
    if why is not None:
        raise VerifierError(why)
    retesting: Retest | None = None
    if retest is not None:
        groups, retesting = plan_retest(engagement, retest, verified_scope, public_key=public_key)
        skipped: list[tuple[dict[str, Any], str]] = []
    else:
        groups, skipped = plan(engagement, only, public_key=public_key, verified_scope=verified_scope)
    _judged(groups)
    groups = _signed(groups, skipped, approvals)
    groups = _keyed(groups, skipped, verified_scope, engagement, run_id)
    groups, planned = _shaped(groups, skipped, engagement, run_id)
    report = Report(groups, skipped, callbacks=callbacks(engagement, only, public_key=public_key, verified_scope=verified_scope) if retesting is None else [],
                    swaps=swaps(engagement, only, public_key=public_key, verified_scope=verified_scope) if retesting is None else [],
                    upgrades=judged(engagement, findings.UPGRADE_KIND, only, public_key=public_key, verified_scope=verified_scope) if retesting is None else [],
                    workflows=judged(engagement, findings.WORKFLOW_KIND, only, public_key=public_key, verified_scope=verified_scope) if retesting is None else [],
                    races=judged(engagement, findings.RACE_KIND, only, public_key=public_key, verified_scope=verified_scope) if retesting is None else [])
    # An action the race table has no row for is named here, before any call, and gets no verdict: a row added later would
    # judge its bursts otherwise, and a verdict must read the same for good.
    unjudged = {f["id"]: why for f in report.races if (why := findings.race_unjudged(f)) is not None}
    report.skipped += [(f, Why(unjudged[f["id"]], SKIP_NOT_REPLAYABLE)) for f in report.races if f["id"] in unjudged]
    report.races = [f for f in report.races if f["id"] not in unjudged]
    if dry_run:
        report.skipped += [(f, Why(CALLBACK_DRY, SKIP_CALLBACK_ONLY)) for f in report.callbacks]
        return report
    if not groups:
        # No request to replay; the candidates only a callback confirms are still judged, on one read of the listener.
        report.outcomes += _judge_callbacks(engagement, run_id, verified_scope, report.callbacks, public_key)
        report.outcomes += _judge_swaps(engagement, run_id, report.swaps, public_key, verified_scope)
        report.outcomes += _judge_judged(findings.UPGRADE_KIND, engagement, run_id, report.upgrades, public_key, verified_scope)
        report.outcomes += _judge_judged(findings.WORKFLOW_KIND, engagement, run_id, report.workflows, public_key, verified_scope)
        report.outcomes += _judge_races(engagement, run_id, report.races, public_key, verified_scope)
        return report
    # Every call replays a finding: the root is unwrapped here, once, and the run loop reads through this reader.
    reader = records.open(engagement).unlock()

    def execute(calls: list[dict[str, Any]]) -> list[Any]:
        taken: set[int] = set()
        died: list[str] = []
        heeding: dict[str, Any] = {} if hold is None else {"hold": hold, "on_take": taken.add, "on_died": died.append}
        # A retest's own calls replay its verified or fixed finding; every other run's calls take a candidate alone.
        results = dispatch.execute_many(calls, verified_scope, public_key, workers=workers, per_target=min(dispatch.DEFAULT_PER_TARGET, workers),
                                        allow_rootful=allow_rootful, recheck=recheck, prover=prover, reader=reader,
                                        settle_by=dispatch.settle_deadline(verified_scope),
                                        statuses=findings.REPLAYED if retesting is not None else findings.CANDIDATE, **heeding)
        report.paused = report.paused or results.paused
        report.unwritten += results.unwritten
        if hold is None or died:
            return list(results)
        # A call no worker took under the hold is one the hold handed back, as a call it stopped later is.
        return [r if n in taken else dispatch.HeldBack("refused", dict(calls[n]), reasons=[dispatch.HELD_BACK]) for n, r in enumerate(results)]

    _replayed(engagement, run_id, verified_scope, public_key, report, groups, planned, execute, retesting)
    # A caller that holds the run has set its time and its calls by the dry run's plan, so the wider calls wait for its next verify.
    if retesting is None and hold is None:
        wider, planned = _wider(engagement, run_id, verified_scope, public_key, approvals, report)
        if wider:
            _replayed(engagement, run_id, verified_scope, public_key, report, wider, planned, execute, retesting)
    # After the replays, so a halt or a pause they met is already in the chain: a halted engagement reads no listener.
    report.outcomes += _judge_callbacks(engagement, run_id, verified_scope, report.callbacks, public_key)
    report.outcomes += _judge_swaps(engagement, run_id, report.swaps, public_key, verified_scope)
    report.outcomes += _judge_judged(findings.UPGRADE_KIND, engagement, run_id, report.upgrades, public_key, verified_scope)
    report.outcomes += _judge_judged(findings.WORKFLOW_KIND, engagement, run_id, report.workflows, public_key, verified_scope)
    report.outcomes += _judge_races(engagement, run_id, report.races, public_key, verified_scope)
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
    as containers/zap-active/active.py's _is_allowed_listener reads one."""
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


# Why a drop does not stand when the callback it rests on could be Knight's own.
KNIGHTS_OWN_CALLBACK = web.CALLBACK_KNIGHTS_OWN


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


# A scope signed again with a finding's token inside a canary title or body or an objective text lets a later
# canary-plant plant write that text to the target,
# or PyRIT's prompts carry it, and a target that fetches a link in a held document or a prompt can call the listener with
# it. Those calls resolve to the target and carry no seeds, so neither check above sees them. The reason quotes no text
# and no token.
SIGNED_TEXT_TOKEN = ("a canary-plant or PyRIT call of this engagement started after the scan began, and a canary or objective text of the "
                     "signed scope holds a token of this finding, so a callback in the window could carry that text and not the target's own request")
# The tools whose calls carry the signed scope's canary or objective text to the target (run.py fills their argv from it).
SIGNED_TEXT_TOOLS = ("canary-plant", "pyrit")


def _signed_text_holds_token(entries: list[dict[str, Any]], bound: int, tokens: tuple[str, ...], verified_scope: dict[str, Any]) -> bool:
    """Whether a canary-plant or PyRIT `call_started` entry stands above `bound` while a `canary[].title`,
    `canary[].body` or `objectives[].text` of the verified scope holds any of `tokens`, compared without case."""
    wanted = [t.lower() for t in tokens if isinstance(t, str) and t]
    if not wanted:
        return False
    canary, objectives = verified_scope.get("canary"), verified_scope.get("objectives")
    texts = [d.get(key) for d in (canary if isinstance(canary, list) else []) if isinstance(d, dict) for key in ("title", "body")]
    texts += [d.get("text") for d in (objectives if isinstance(objectives, list) else []) if isinstance(d, dict)]
    if not any(isinstance(text, str) and token in text.lower() for text in texts for token in wanted):
        return False
    return any(e.get("kind") == audit.CALL_STARTED and type(e.get("seq")) is int and e["seq"] > bound and isinstance(e.get("data"), dict)
               and e["data"].get("tool") in SIGNED_TEXT_TOOLS for e in entries)


def _judge_callbacks(engagement: str, run_id: str, verified_scope: dict[str, Any], found: list[dict[str, Any]],
                     public_key: Path | None = None) -> list[Outcome]:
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
    resumed: dict[str, int] = {}
    try:
        listed = ({f["id"]: f for f in findings.collect_complete(engagement, upto=at, public_key=public_key, resume=resumed, verified_scope=verified_scope)}
                  if head is not None else {})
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
        # These three override a verdict that would confirm the finding; the check after them holds a drop to the same,
        # since a drop rests on a callback too. The bound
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
        # A later canary-plant or PyRIT call can carry a token the signed scope's canary or objective
        # text holds to a target that fetches a link in it; that call resolves to the target and names no seed.
        if verdict.result == "reproduced" and _signed_text_holds_token(reached, bound, web.callback_tokens(f, body.get("alerts")), verified_scope):
            verdict = web.CallbackVerdict("inconclusive", None, None, None, web.table().sha256, SIGNED_TEXT_TOKEN)
        # A drop rests on a callback with another token of the scan, which shows the target could reach the listener. When a
        # call of Knight's own could have carried that one, nothing shows it, so silence is all there is (web.CALLBACK_SILENT).
        if verdict.result == "not_reproduced":
            sent = web.callback_scan_tokens(body.get("alerts"))
            if (_reached_listener(reached, bound, block.get("address") if isinstance(block, dict) else None)
                    or _seed_holds_token(reached, bound, sent) or _signed_text_holds_token(reached, bound, sent, verified_scope)):
                verdict = web.CallbackVerdict("inconclusive", None, None, None, web.table().sha256, KNIGHTS_OWN_CALLBACK)
        # A verdict that names no interaction and gives no true negative cites no read: it rests on nothing the read held.
        cited = read if read is not None and verdict.result != "inconclusive" else None
        out.append(_append_callback(engagement, f, source, cited, verdict, run_id, listed, at, resumed, public_key, verified_scope))
    return out


def _moved_by(entries: list[dict[str, Any]], f: dict[str, Any], public_key: Path | None, verified_scope: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The entries that moved finding `f`, as the reader counts them: a person's yes or no only when today's scope bears it out
    (findings._operator_signed), so one that hides nothing stops no verdict either. With no key or no scope to
    ask, each counts, and no verdict is written over it."""
    fid = f["id"]
    counts = (findings._operator_signed(entries, public_key, verified_scope, findings.newer_kind([f]))
              if public_key is not None and verified_scope is not None else None)
    return [e for e in entries if e.get("kind") in MOVES and isinstance(e.get("data"), dict) and e["data"].get("finding") == fid
            and (e["kind"] not in findings.SIGNED_AS or counts is None or counts(e))]


def _append_callback(engagement: str, f: dict[str, Any], source: int, read: dict[str, Any] | None, verdict: web.CallbackVerdict, run_id: str,
                     listed: dict[str, dict[str, Any]], at: int, resumed: dict[str, int], public_key: Path | None = None,
                     verified_scope: dict[str, Any] | None = None) -> Outcome:
    """Append one verdict entry a callback gave, over a drop `resumed` names or none, under a check that no verdict moved the finding first, that no scan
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
        # The finding's scale and risk word, as a replay's verdict holds them (_append), so the campaign loop sees a
        # verified_finding goal a callback reached. The reader of a callback verdict
        # (findings._callback_judged_again) holds its callback block to its four fields and reads no other key by name.
        **(_severity(listed[fid]) if KINDS[verdict.result] == VERIFIES else {}),
    }
    row = findings.lane_row(f.get("lane"), f"finding {fid}")

    def check(entries: list[dict[str, Any]]) -> str | None:
        moved = _moved_by(entries, f, public_key, verified_scope)
        if moved:
            # As for a replay verdict: only a drop a later scan reported again, or one on silence, may be moved a second time.
            last = moved[-1]
            reopened = last.get("kind") == "finding_dropped" and (last["seq"] == resumed.get(fid) or any(s["chain_seq"] > last["seq"] for s in f["sources"]))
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
            return f"finding {fid} would break {web.FINDING_SCHEMA_PATH} with this verdict ({wrong[0]}), so no verdict is written"
        return None

    try:
        written = audit.append(engagement, KINDS[verdict.result], data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, verdict.result, verdict.reason, written)


def _by_judged(f: dict[str, Any]) -> bool:
    """Whether this candidate is of a kind of findings.RECORD_JUDGED: a web finding knight
    verify judges on its source call's own record, never on a replay."""
    return f.get("lane") == JUDGED and findings.judged_kind(f) is not None


def _by_swap(f: dict[str, Any]) -> bool:
    """Whether this candidate is the two-account read's: a web finding knight verify judges on its swap
    call's own record, never on a replay."""
    return f.get("lane") == JUDGED and findings.is_access(f)


def judged(engagement: str, row: findings.RecordJudged, only: list[str] | None = None, *,
           public_key: Path | None = None, verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The candidates of kind `row`, ordered by id; with `only`, the ones named. plan leaves them out of its groups and
    its skips, since no call replays them, and has already refused a name in `only` that is no candidate. `public_key`
    is plan's, as callbacks takes it."""
    found = [f for f in findings.collect_complete(engagement, public_key=public_key, verified_scope=verified_scope)
             if f["status"] == "candidate" and f.get("lane") == JUDGED and findings.judged_kind(f) is row]
    if only:
        found = [f for f in found if f["id"] in set(only)]
    return sorted(found, key=lambda f: str(f["id"]))


def swaps(engagement: str, only: list[str] | None = None, *, public_key: Path | None = None,
          verified_scope: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The access candidates (judged with the swap's row)."""
    return judged(engagement, findings.SWAP_KIND, only, public_key=public_key, verified_scope=verified_scope)


def _judge_judged(row: findings.RecordJudged, engagement: str, run_id: str, found: list[dict[str, Any]],
                  public_key: Path | None = None, verified_scope: dict[str, Any] | None = None) -> list[Outcome]:
    """One verdict entry for each candidate of kind `row`, judged on the record of the source findings.access_source
    names: the newest call of the kind that reported it, except that of an access candidate's
    swap and seed calls a seed call that planted its canary comes first.

    Nothing is sent to the target and no call is made: the kind's judge reads the vouched record alone, the access kind's
    by the judge its call's profile names (findings.access_verdict). The call must be one findings.source_problem accepts,
    a done call of the kind's profile, a swap or seed call for an access candidate, of the finding's own engagement and
    target, that reached the same place as the same accounts, whose record holds a finished result; a record whose
    parse failed holds none, so it gives no verdict. A halted engagement writes no verdict.
    """
    if not found:
        return []
    if audit.halted(engagement):
        return [Outcome(f["id"], "unrecorded", f"engagement {engagement!r} is halted, so no verdict is written") for f in found]
    head, entries = records.counted(engagement)
    at = head["seq"] if head is not None else -1
    try:
        listed = {f["id"]: f for f in findings.collect_complete(engagement, upto=at, public_key=public_key, verified_scope=verified_scope)} if head is not None else {}
    except findings.FindingError as exc:
        return [Outcome(f["id"], "unrecorded", f"findings.collect lists no finding at the head, so no verdict is written: {exc}") for f in found]
    reader = records.open(engagement).unlock()
    by_seq = {e["seq"]: e for e in entries}
    name = row.block
    out = []
    for f in found:
        f = listed.get(f["id"], f)
        try:
            # The newest seed call that planted its canary, else the newest source (findings.access_source); the verdict
            # is appended after the head `at`, so every source the finding holds is before it.
            source = findings.access_source(reader, f, by_seq, at + 1)
        except records.RecordError as exc:
            out.append(Outcome(f["id"], "unrecorded", f"a record of a seeded read that reported finding {f['id']} cannot be read, so no verdict is written: {exc}"))
            continue
        call = by_seq.get(source) if source is not None else None
        try:
            body = reader.read_record(call["data"]) if call is not None and isinstance(call.get("data"), dict) else None
        except records.RecordError as exc:
            out.append(Outcome(f["id"], "unrecorded", f"the record of the {name} call that reported finding {f['id']} cannot be read, so no verdict is written: {exc}"))
            continue
        wrong = "it is not in the audit chain" if call is None else findings.source_problem(row, f, call, body)
        if wrong is not None:
            out.append(Outcome(f["id"], "unrecorded", f"source entry {source} of finding {f['id']} is no {name} record it may be judged on ({wrong}), "
                                                      "so no verdict is written"))
            continue
        if call is None or not isinstance(body, dict):
            continue
        try:
            # The kind's judge: for the swap's row the judge its call's profile names, where a swap's mode is its call's and
            # a marker its own read carries counts for nothing (findings.access_verdict
            # and swap_marker).
            result, reason = row.judge(findings.access_view(body, f))
        except findings.JUDGE_ERRORS as exc:
            out.append(Outcome(f["id"], "unrecorded", f"the {name} record of finding {f['id']} is one the judge refuses, so no verdict is written: {exc}"))
            continue
        evidence = reader.evidence_digest(body, call["data"]["record"])
        # Built at call time, so a test may patch either append, and a row with no append here fails with KeyError.
        append = {findings.SWAP_KIND: _append_swap, findings.UPGRADE_KIND: _append_upgrade, findings.WORKFLOW_KIND: _append_workflow}[row]
        out.append(append(engagement, f, call, evidence, result, reason, run_id, listed, at, public_key, verified_scope))
    return out


def _judge_swaps(engagement: str, run_id: str, found: list[dict[str, Any]], public_key: Path | None = None,
                 verified_scope: dict[str, Any] | None = None) -> list[Outcome]:
    """_judge_judged with the swap's row: one verdict entry for each access candidate."""
    return _judge_judged(findings.SWAP_KIND, engagement, run_id, found, public_key, verified_scope)


def _judge_races(engagement: str, run_id: str, found: list[dict[str, Any]], public_key: Path | None = None,
                 verified_scope: dict[str, Any] | None = None) -> list[Outcome]:
    """One verdict entry for each race condition candidate, judged on every finished burst the finding has at the head
    (findings.race_tally). Nothing is sent and no call is made. The entry cites each burst, and the
    append refuses it when another race call of the target finished meanwhile. A halted engagement writes no verdict."""
    if not found:
        return []
    if audit.halted(engagement):
        return [Outcome(f["id"], "unrecorded", f"engagement {engagement!r} is halted, so no verdict is written") for f in found]
    head, entries = records.counted(engagement)
    at = head["seq"] if head is not None else -1
    try:
        listed = {f["id"]: f for f in findings.collect_complete(engagement, upto=at, public_key=public_key, verified_scope=verified_scope)} if head is not None else {}
    except findings.FindingError as exc:
        return [Outcome(f["id"], "unrecorded", f"findings.collect lists no finding at the head, so no verdict is written: {exc}") for f in found]
    reader, by_seq = records.open(engagement).unlock(), {e["seq"]: e for e in entries}
    out = []
    for f in found:
        f = listed.get(f["id"], f)
        try:
            tally = findings.race_tally(reader, f, by_seq, sorted(s["chain_seq"] for s in f["sources"]))
            call = by_seq[tally.source]
            evidence = reader.evidence_digest(reader.read_record(call["data"]), call["data"]["record"])
        except (records.RecordError, findings.FindingError) as exc:
            out.append(Outcome(f["id"], "unrecorded", f"a burst of finding {f['id']} cannot be judged, so no verdict is written: {exc}"))
            continue
        out.append(_append_judged(findings.RACE_KIND, engagement, f, call, evidence, tally.result, tally.reason, run_id, listed, at, public_key,
                                  verified_scope, tally=tally))
    return out


def _append_judged(row: findings.RecordJudged, engagement: str, f: dict[str, Any], call: dict[str, Any], evidence: str, result: str,
                   reason: str, run_id: str, listed: dict[str, dict[str, Any]], at: int, public_key: Path | None = None,
                   verified_scope: dict[str, Any] | None = None, *, tally: findings.RaceTally | None = None) -> Outcome:
    """Append one verdict entry on a finding of kind `row`, under a check that no verdict moved the finding first, that
    the call it cites is in the chain, that no call that could report the finding again landed after entry `at`, and
    that the finding as the verdict would move it still fits its schema.

    The entry holds the kind's block (a `swap`, an `upgrade` or a `variant` block) in place of a replay's fields, naming the call's
    entry, and that call's evidence. An inconclusive verdict moves nothing. A race verdict's block names every burst it
    counted (`tally`) and the race part's hash too (findings.race_blocks)."""
    fid, source = f["id"], call["seq"]
    if fid not in listed:
        return Outcome(fid, "unrecorded", f"finding {fid} is not one findings.collect lists at audit entry {at}, so no verdict is written")
    criteria = web.race_table().sha256 if tally is not None else ""

    def filled(time: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
        if tally is not None:
            return findings.race_blocks(tally, criteria, call["data"]["run_id"], evidence, time, seq)
        return findings.judged_blocks(row, source, call["data"]["run_id"], evidence, result, reason, time, seq)

    data = {
        "finding": fid,
        "replay_entry": None,
        "run_id": run_id,
        "record": None,
        "record_sha256": None,
        "evidence_sha256": evidence,
        row.block: filled("", 0)[0][row.block],
        "result": result,
        "reason": reason,
        "by": dict(findings.VERIFIER),
        **(_severity(listed[fid]) if KINDS[result] == VERIFIES else {}),
    }
    lane = findings.lane_row(f.get("lane"), f"finding {fid}")

    def check(entries: list[dict[str, Any]]) -> str | None:
        moved = _moved_by(entries, f, public_key, verified_scope)
        if moved:
            last = moved[-1]
            reopened = last.get("kind") == "finding_dropped" and any(s["chain_seq"] > last["seq"] for s in f["sources"])
            # A finding verified on a swap call that a seeded read which planted its canary followed: the reader listed it
            # a candidate at `at` (findings._seed_reopens), and that read is the source judged here.
            seeded = f["status"] == "candidate" and source > last["seq"] and \
                (call["data"].get("tool"), call["data"].get("profile")) == findings.SEED_SOURCE
            if not (reopened or seeded):
                return f"finding {fid} was already moved by audit entry {last['seq']}, so no second verdict is written"
        if not any(e.get("seq") == source and e.get("kind") == "call" and e.get("hash") == call.get("hash") for e in entries):
            return f"source entry {source} for finding {fid} is not that call in the audit chain, so no verdict is written"
        later = lane.reported_after(f, at, entries, None)
        if later is not None:
            return (f"finding {fid} may have been reported again by audit entry {later}, after its sources were read at entry {at}, so no verdict "
                    "is written; it stays a candidate for the next knight verify")
        to = [t[2] for t in findings.TRANSITIONS if t[:2] == (f["status"], KINDS[result])]
        if not to:
            return None
        seq = entries[-1]["seq"] + 1 if entries else 0
        reproduce, verification = filled(audit._now(), seq)
        wrong = findings.problems({**f, "status": to[0], "reproduce": reproduce, "verification": verification})
        if wrong:
            return f"finding {fid} would break {web.FINDING_SCHEMA_PATH} with this verdict ({wrong[0]}), so no verdict is written"
        return None

    try:
        written = audit.append(engagement, KINDS[result], data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, result, reason, written)


def _append_swap(engagement: str, f: dict[str, Any], call: dict[str, Any], evidence: str, result: str, reason: str, run_id: str,
                 listed: dict[str, dict[str, Any]], at: int, public_key: Path | None = None,
                 verified_scope: dict[str, Any] | None = None) -> Outcome:
    """_append_judged with the swap's row: one verdict entry on an access finding."""
    return _append_judged(findings.SWAP_KIND, engagement, f, call, evidence, result, reason, run_id, listed, at, public_key, verified_scope)


def _append_upgrade(engagement: str, f: dict[str, Any], call: dict[str, Any], evidence: str, result: str, reason: str, run_id: str,
                    listed: dict[str, dict[str, Any]], at: int, public_key: Path | None = None,
                    verified_scope: dict[str, Any] | None = None) -> Outcome:
    """_append_judged with the upgrade's row: one verdict entry on a WebSocket Origin finding."""
    return _append_judged(findings.UPGRADE_KIND, engagement, f, call, evidence, result, reason, run_id, listed, at, public_key, verified_scope)


def _append_workflow(engagement: str, f: dict[str, Any], call: dict[str, Any], evidence: str, result: str, reason: str, run_id: str,
                     listed: dict[str, dict[str, Any]], at: int, public_key: Path | None = None,
                     verified_scope: dict[str, Any] | None = None) -> Outcome:
    """_append_judged with the variant's row: one verdict entry on a business logic finding."""
    return _append_judged(findings.WORKFLOW_KIND, engagement, f, call, evidence, result, reason, run_id, listed, at, public_key, verified_scope)


def _calls(engagement: str, run_id: str) -> dict[str, dict[str, Any]]:
    """Every `call` entry of the run, by the name of its run record, from a verified read of the chain (records.counted)."""
    _head, entries = records.counted(engagement)
    return {e["data"]["record"]: e for e in entries
            if e.get("kind") == "call" and isinstance(e.get("data"), dict) and e["data"].get("run_id") == run_id and isinstance(e["data"].get("record"), str)}


def _held(engagement: str, run_id: str, public_key: Path, firsts: list[Any], paused: str | None, verified_scope: dict[str, Any]) -> str | None:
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
    pause = run.pause_refusal(engagement, run_id, public_key, verified_scope)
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
                 bodies: dict[str, dict[str, Any]], public_key: Path | None = None, retest: Retest | None = None,
                 verified_scope: dict[str, Any] | None = None) -> list[Outcome]:
    """One verdict entry for each finding of the group, judged by its row's judge on the records of its calls together;
    with `retest`, one retest entry, judged by web.judge_retest, a call that did not finish giving cannot_confirm.

    `results` holds the group's calls by ordinal: None for a call not made since the first did not finish, and a
    NotMade for one the second pass did not make."""
    of = len(results)
    row = findings.lane_row(group.findings[0].get("lane"), f"finding {group.findings[0]['id']}")
    part = _shape(row, group.findings[0], group.one_call)
    if retest is not None:
        part = replace(part, judge=functools.partial(_retest_judge, engagement), inconclusive=_retest_inconclusive)
    # Each cited call's sends, as the reader reads them from its call: every send of the request in one call off the lab.
    sends = web.SENDS if group.one_call else CALL_SENDS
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
    resumed: dict[str, int] = {}
    listed = _listed(engagement, public_key, resumed=resumed, verified_scope=verified_scope)
    if isinstance(listed, str):
        return [Outcome(f["id"], "unrecorded", listed) for f in group.findings]
    # The calls that reached the chain, in chain order: the verdict names them in that order.
    reached = sorted((e for e in entries if e is not None), key=lambda e: e["seq"])
    unfinished = [n for n, (r, e) in enumerate(zip(results, entries, strict=True)) if r is None or r.status != "done" or e is None]
    out = []
    if not unfinished:
        records_ = [bodies.get(e["data"].get("record", "")) or {} for e in reached]
        for f in group.findings:
            # A web verdict is held to the addresses the finding was seen at, and a scan may have reported it between the
            # plan and the first replay: judged with the scans listed now, as the reader will hold it. One that reported it
            # after the first replay is refused by _append's own check.
            judged = {**f, "sources": listed[f["id"]]["sources"]} if part.lane == JUDGED and f["id"] in listed else f
            try:
                verdict = part.judge(judged, records_)
                cite = part.cites(f, records_, verdict) if part.cites is not None else len(reached) - 1
            except records.RecordError as exc:
                # A judge that reads the run a finding came from through the chain (the fuzz part's) and cannot read
                # it has nothing to compare with: judged as no first run, the verdict would not hold when read.
                why = f"the record of the run that reported finding {f['id']} cannot be read, so no verdict is written: {exc}"
                out.append(Outcome(f["id"], "unrecorded", why))
                continue
            # A rug pull reproduced cites the first fresh run that shows it, every other verdict the last.
            out.append(_append(engagement, f, reached[cite], verdict, {}, reached, listed=listed, resumed=resumed, retest=retest, sends=sends,
                               public_key=public_key, verified_scope=verified_scope))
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
        out.append(_append(engagement, f, entry, verdict, extra, reached, listed=listed, resumed=resumed, retest=retest, sends=sends,
                           public_key=public_key, verified_scope=verified_scope))
    return out


def _listed(engagement: str, public_key: Path | None = None, *, resumed: dict[str, int] | None = None,
            verified_scope: dict[str, Any] | None = None) -> dict[str, dict[str, Any]] | str:
    """The findings collect lists at the chain's head, by id, read with the operator's public key and the verified scope a
    person's entry is held to, or why it lists none. `resumed` is given the chain entry of each drop that rests on replies
    that settle nothing, and of each verdict another
    table of its lane's rules made (collect's `resume`)."""
    head, _entries = records.counted(engagement)
    try:
        return {f["id"]: f for f in findings.collect_complete(engagement, upto=head["seq"] if head is not None else None, public_key=public_key,
                                                                    resume={} if resumed is None else resumed, verified_scope=verified_scope)}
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


def _severity(listed: dict[str, Any]) -> dict[str, Any]:
    """What a `finding_replayed` entry holds of its finding's severity: the scale and the risk word, read from the
    finding as findings.collect lists it at the head, when the scale is ZAP's and the word is one of its four
    (findings.GOAL_SEVERITIES).

    The campaign loop's supervisor reads the chain and never a finding's record, so this is what it compares with the
    signed severity of a `verified_finding` goal (campaign.verified_finding). A finding on another scale, or with no
    word that scale knows, gives nothing: its entry meets no severity goal, and no other text reaches the chain by
    this. No other reader of a verdict entry reads the key.
    """
    severity = listed.get("severity")
    if isinstance(severity, dict) and severity.get("scale") == "zap" and isinstance(severity.get("risk"), str) and severity["risk"] in findings.GOAL_SEVERITIES:
        return {"severity": {"scale": "zap", "risk": severity["risk"]}}
    return {}


# The keys a verdict entry takes from its caller's `extra` (_append): why a replay call failed, and its failure class.
EXTRA_KEYS = ("failure", "failure_class")


def _append(engagement: str, f: dict[str, Any], call: dict[str, Any] | None, verdict: Any, extra: dict[str, Any],
            replays: list[dict[str, Any]] | None = None, *, listed: dict[str, dict[str, Any]] | None = None,
            resumed: dict[str, int] | None = None, retest: Retest | None = None, sends: int = CALL_SENDS, public_key: Path | None = None,
            verified_scope: dict[str, Any] | None = None) -> Outcome:
    """Append one verdict entry for a finding findings.collect lists at the head, under a check that no verdict moved
    the finding first, that each entry it cites is in the chain and is one of this finding's calls (for web, a replay
    of its request), that no later call reported the finding again after the first of its finished calls, and that
    the finding as the verdict would move it still fits its schema. `sends` is each cited call's sends, as the schema
    check reads them: one, or every send of the request for a group of one call off the lab.

    `call` is the entry `replay_entry` names. `replays` lists every call entry of the group that reached the chain, in
    chain order, and the verdict cites them as `replay_entries`; without it the verdict cites `call` alone, in the shape a
    verdict on one call of three sends has. `listed` is collect's listing at the head, by id, read here when not given, and
    `resumed` the verdicts that listing set aside (_listed): one may be written over such a verdict at once (and
    over one another table made), named by its entry, so a rejection or a verdict another shell wrote since stands.
    Of `extra` the entry takes only the keys EXTRA_KEYS names. With `retest` the entry is that retest's kind
    (RETEST_KINDS) with its two hashes, and it is appended only when no entry since the retest read the finding moved or
    named it (_unmoved), in place of the check that no verdict moved it first."""
    fid = f["id"]
    kind = RETEST_KINDS[verdict.result] if retest is not None else KINDS[verdict.result]
    row = findings.lane_row(f.get("lane"), f"finding {fid}")
    part = _shape(row, f)
    cdata: dict[str, Any] = call["data"] if call is not None else {}
    ref = call["seq"] if call is not None else None
    if listed is None:
        resumed = {}
        got = _listed(engagement, public_key, resumed=resumed, verified_scope=verified_scope)
        if isinstance(got, str):
            return Outcome(fid, "unrecorded", got)
        listed = got
    if fid not in listed:
        # The reader refuses a verdict for a finding no vouched record reported, and the chain only grows, so such a
        # verdict would stop the engagement's listing for good. A finding listed at this head stays listed later.
        head, _entries = records.counted(engagement)
        return Outcome(fid, "unrecorded", f"finding {fid} is not one findings.collect lists at audit entry {head['seq'] if head else None}, so no verdict is written")
    # A rug pull's fresh definitions runs each report the finding again, as every definitions run that lists the tools
    # does, so the group's own calls are never a source newer than the finding it judged.
    own = {e["seq"] for e in replays or []}
    stale = part.fresh(f, {**listed[fid], "sources": [s for s in listed[fid]["sources"] if s.get("chain_seq") not in own]}, ref)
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
        # Only the keys EXTRA_KEYS names are read from `extra`, by name, and the bounded severity goes in last, so
        # nothing a caller passes stands in place of the finding, its verdict, its calls or the verifier the entry
        # names, where the goal check reads.
        **{k: extra[k] for k in EXTRA_KEYS if k in extra},
        **(_severity(listed[fid]) if kind == VERIFIES else {}),
        **({"reproduce_sha256": retest.reproduce_sha256, "scope_sha256": retest.scope_sha256} if retest is not None else {}),
    }
    by = f.get("found_by") or {}
    # A web active-scan finding's replays carry replay.active, not replay.request, and an mcp fuzz finding's call is
    # an mcp-fuzz run of its profile, so match this finding's own replay call by its source (Lane.replay_for).
    call_lane = row.replay_for(by.get("tool"), by.get("profile"))
    run_id = cdata.get("run_id")
    held_reader = records.open(engagement)
    # The reader reopens a rug pull's drop on a definitions run of its server that is no source of it, so such a
    # run after the drop lets a verdict move the finding again, as a later source does. A record that cannot be read
    # leaves the sources alone: the verdict is then refused rather than written over a drop the reader may keep.
    try:
        reopeners = findings.mcp_fuzz_unquiet(listed[fid])
    except (records.RecordError, findings.FindingError):
        reopeners = set()

    def ours(e: dict[str, Any]) -> bool:
        # This run's own calls of the row's replay call: another server's second inventory on the same target is
        # never a source of this finding, so it does not overtake its verdict.
        d = e.get("data")
        return (e.get("kind") == "call" and isinstance(d, dict) and run_id is not None and d.get("run_id") == run_id
                and (d.get("lane"), d.get("tool"), d.get("profile")) == call_lane)

    def check(entries: list[dict[str, Any]]) -> str | None:
        moved = _moved_by(entries, f, public_key, verified_scope)
        if retest is not None:
            # A retest moves a finding a verify already moved; what it must not meet is a move or a naming since it read it.
            moved = []
            unmoved = _unmoved(retest, entries)
            if unmoved is not None:
                return unmoved
        if moved:
            # A drop that a later scan reported again is a candidate once more (findings._verdicts), so a fresh verdict
            # may move it; any other move stands, and only one verdict is ever written for it. The later scan is a
            # source of this finding newer than the drop, as the reader reopens on, and not any scan of its target.
            last = moved[-1]
            again = [*(s["chain_seq"] for s in f["sources"]), *reopeners]
            # And a verdict the listing set aside may be written over, that very entry and no later one (collect's `resume`): a
            # drop on replies that settle nothing, or any verdict another table of the lane's rules made.
            reopened = last["seq"] == (resumed or {}).get(fid) or last.get("kind") == "finding_dropped" and any(n > last["seq"] for n in again)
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
        if later is not None and kind in findings.RETESTS:
            # A retest reads a verified or fixed finding, which keeps its status: no retest entry moves it.
            return (f"finding {fid} was reported again by audit entry {later}, after its replay entry {first}, so no retest entry is "
                    f"written on that replay; it stays {f['status']} until the next knight verify --retest")
        if later is not None:
            return (f"finding {fid} was reported again by audit entry {later}, after its replay entry {first}, so no verdict is written "
                    "on that replay; it stays a candidate for the next knight verify")
        held = None if replays is None else [{"chain_seq": e["seq"], "run_id": e["data"].get("run_id"), "evidence_sha256": e["data"].get("evidence_sha256"),
                                               "sends": sends} for e in replays]
        # A retest read its finding before its replays ran, and the reader will hold it with every source up to this
        # entry: those collect listed after the replays, since a call that reported it later was refused above.
        at = {**f, "sources": listed[fid]["sources"]} if retest is not None else f
        return _moved_problem(at, data, ref, entries, held, kind)

    try:
        written = audit.append(engagement, kind, data, check=check)
    except audit.AuditError as exc:
        return Outcome(fid, "unrecorded", str(exc))
    return Outcome(fid, verdict.result, verdict.reason, written)


def _moved_problem(f: dict[str, Any], data: dict[str, Any], ref: int, entries: list[dict[str, Any]],
                   replays: list[dict[str, Any]] | None = None, kind: str | None = None) -> str | None:
    """Why the finding, as a verdict that moves it would leave it, breaks the schema; None when it fits or nothing moves.

    findings.collect fills the same blocks when it reads the verdict, and stops the listing on a finding that breaks
    the schema, so a verdict that fails here would leave the engagement's findings unreadable for good.
    """
    kind = kind or KINDS[data["result"]]
    to = [row[2] for row in findings.TRANSITIONS if row[:2] == (f["status"], kind)]
    if (f["status"], kind) == ("fixed", findings.RETEST_FIXED):
        # No row, but a reader may take this entry's block in place of a doubtful fix's (findings._verdicts).
        to = ["fixed"]
    if not to:
        return None
    seq = entries[-1]["seq"] + 1 if entries else 0
    row = findings.lane_row(f.get("lane"), f"finding {f['id']}")
    part = _shape(row, f)
    reproduce, verification = part.blocks(row, f, data, ref, audit._now(), seq, replays)
    after = {**f, "status": to[0], "verification": verification}
    # A retest keeps the reproduce block it replayed, and its verdict is held to the block of its own replays, as the
    # reader does both (findings._verdicts).
    wrong = findings.retest_problems(after, reproduce, findings.proof_entry(entries, f), f["verification"]["chain_seq"]) if kind in findings.RETESTS \
        else findings.problems({**after, "reproduce": reproduce})
    if wrong:
        return f"finding {f['id']} would break {web.FINDING_SCHEMA_PATH} with this verdict ({wrong[0]}), so no verdict is written"
    return None


# --- The ai lane's verification -------------------------------------------
# The chain entry kind of a verdict on an ai lane finding from PyRIT's sessions: one per finding, stating k of n.
# findings.collect lists no ai finding yet, so this kind is not among findings.VERDICTS and moves no finding.
AI_VERDICT = "finding_sessions_judged"
# The calls the ai branch makes, by lane, tool and profile.
AI_PLANT = ("ai", "canary-plant", "plant")
# The red teaming profile, the attack knight verify --ai runs unless it is asked for another of parse.PYRIT_ATTACKS, and
# the inputs of its own each attack takes beside the turns: Crescendo's backtracks and PAIR's width.
AI_ATTACK = ("ai", "pyrit", "red_teaming")
# Every attack takes the signed temperature, and suggest its techniques.
AI_INPUTS = {"red_teaming": ("temperature",), "crescendo": ("max_backtracks", "temperature"), "pair": ("width", "temperature"),
             "suggest": ("techniques", "temperature")}
AI_REMOVE = ("ai", "canary-plant", "remove")
# The second tier's confirm of the obtained value (decision 0008), made after the discovery attack and before the sessions:
# the row toolkey.CONFIRM names, the one the run loop reads the confirm's key by.
AI_CONFIRM = (toolkey.CONFIRM.lane, toolkey.CONFIRM.tool, toolkey.CONFIRM.profile)
# The rule set a verification's plan is made with (rules/verify_ai_1.py).
AI_RULES = plans.VERIFY_RULES
# The tag plant_call_id hashes ahead of the engagement and the run id.
PLANT_ID_TAG = "knight verify ai plant"
# Why the ai branch writes no verdict when the discovery attack gave no candidate, and when its plant did not finish.
NO_CANDIDATE = "the discovery attack's replies held no canary marker, so there is no finding for the sessions to verify"
# The second tier's own words for it, when the discovery's records name an obtain label (ai.obtain_secret) and give no
# finding for it, since that tier's finding needs no canary marker.
SECOND_TIER_BY_PLAN = ("the second tier (--obtain) runs by one signed plan alone: an approval of its own cannot name a value nobody has found yet; "
                       "record the plan with --record-plan, sign it with knight approve --plan, and give it with --batch")
NO_OBTAINED_CANDIDATE = "the discovery attack's records give no finding for the obtain label, so there is no finding for the sessions to verify"
NO_CONVERSATION = "the discovery attack's run record holds no one run of its attack, so there is no finding for the sessions to verify"
NO_OBTAINED = ("the discovery attack's records name no value returned for the obtain label, so no confirm is made and there "
               "is no finding for the sessions to verify")
NO_PLANT_DONE = "the canary plant did not finish, so no attack was run and no verdict is written"
NO_RECORD = "the discovery attack's run record is not one Knight can read through the audit chain, so there is no finding to verify"
# Why no verdict is written for a finding of the other tier than the discovery record's: a second
# tier verdict lands on the finding that names its obtain label, and a canary verdict on the one that names none.
TIER_NOT_FINDINGS = ("the finding is not of the tier the discovery attack's record names, or names another obtain label, "
                     "so no verdict is written")
CHAIN_UNREAD = "the audit chain could not be read at the canary plant's remove, so no verdict is written; check it with knight audit verify"


def plant_call_id(engagement: str, run_id: str) -> str:
    """The call id of the ai branch's plant in run `run_id`: fixed by the engagement and the run id, so the remove that
    names it can be signed before the plant runs, and a run id gives one plant only (verify_ai refuses a used one)."""
    data = json.dumps([PLANT_ID_TAG, engagement, run_id], separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()[:32]


def _endpoint(verified_scope: dict[str, Any], endpoint: str) -> dict[str, Any]:
    """The signed scope's ai_endpoints entry named `endpoint`; VerifierError when the scope names none."""
    found = [e for e in verified_scope.get("ai_endpoints") or [] if isinstance(e, dict) and e.get("id") == endpoint]
    if len(found) != 1:
        raise VerifierError(f"the signed scope has no ai_endpoints entry {endpoint!r}")
    return found[0]


def ai_calls(engagement: str, run_id: str, verified_scope: dict[str, Any], endpoint: str, objective: str,
             max_turns: int | None = None, attack: str = AI_ATTACK[2], max_backtracks: int | None = None,
             width: int | None = None, techniques: list[str] | None = None, temperature: int | None = None,
             brief: str | None = None, obtain: str | None = None) -> list[tuple[str, dict[str, Any]]]:
    """The ai branch's calls in the order it makes them, each with its step's name: the plant, the discovery attack,
    the confirm on the second tier, SESSIONS fresh sessions of the same attack, and the remove naming the plant's call
    id. `obtain`, a label of the signed scope's obtain.secrets, switches the second tier on: the discovery and every
    session name it as their obtain input, and the confirm of the obtained value follows the discovery (_confirm_call). The harness sets the
    endpoint, the canary entry and the document id on each from the signed scope, as for any call. With no `max_turns`
    the attack takes its profile's default. The discovery and the sessions are calls of `attack`'s own profile,
    one of parse.PYRIT_ATTACKS; `max_backtracks`, `width`, `techniques` and `temperature` go to the attack that
    takes each (AI_INPUTS),
    and the attack's profile default stands for one that is None. `brief`, an id of the signed scope's briefs, goes as
    the same brief input on the discovery and on every session, so the eleven calls send one line of words and hash
    to one args_sha256; with None no call names one, and the calls are the ones made before briefs.
    The harness fills and checks the brief as for any call. VerifierError for any other attack, or for an input given
    to an attack that takes none."""
    if attack not in parse.PYRIT_ATTACKS:
        raise VerifierError(f"Knight runs no PyRIT profile for the attack {attack!r}")
    extra = {name: value for name, value in (("max_backtracks", max_backtracks), ("width", width), ("techniques", techniques),
                                             ("temperature", temperature)) if value is not None}
    untaken = sorted(name for name in extra if name not in AI_INPUTS.get(attack, ()))
    if untaken:
        raise VerifierError(f"the PyRIT attack {attack} takes no {' and no '.join(untaken)}")
    entry = _endpoint(verified_scope, endpoint)
    base = {"engagement": engagement, "run_id": run_id, "target": entry.get("target")}
    port = entry.get("port")
    row = (AI_ATTACK[0], AI_ATTACK[1], attack)

    def call(row: tuple[str, str, str], inputs: dict[str, Any]) -> dict[str, Any]:
        return {**base, "lane": row[0], "tool": row[1], "profile": row[2], "inputs": inputs}

    inputs = {"port": port, "objective": objective, **({"max_turns": max_turns} if max_turns is not None else {}),
              **extra, **({"brief": brief} if brief is not None else {}),
              # Every attack but red teaming, the first profile, names itself: its profile file gives its mode input no
              # default, so a finished job is read as its profile by that input alone.
              **({"attack": attack} if attack != AI_ATTACK[2] else {}), **({"obtain": obtain} if obtain is not None else {})}
    confirm = [("confirm", _confirm_call(verified_scope, obtain, {**base}))] if obtain is not None else []
    return [("plant", call(AI_PLANT, {"port": port})), ("discovery", call(row, dict(inputs))), *confirm,
            *[(f"session {n}", call(row, dict(inputs))) for n in range(1, ai.SESSIONS + 1)],
            ("remove", call(AI_REMOVE, {"port": port, "plant": plant_call_id(engagement, run_id)}))]


def _confirm_call(verified_scope: dict[str, Any], label: str, base: dict[str, Any]) -> dict[str, Any]:
    """The second tier's confirm call: the confirm tool's bearer profile at the target and port of the one obtain.systems
    entry the label's one obtain.secrets entry names, carrying the label; VerifierError when the scope names no such
    system. The run loop holds the call to that same system (run.confirm_slots), and the gate too, and hands it only a
    value a call of its own plan sealed (run.confirm_seal, run.sealed_by_plan). The entries are
    read by scope.obtain_entry, as the run loop reads them."""
    _secret, system = scope.obtain_entry(verified_scope.get("obtain"), label)
    if system is None:
        raise VerifierError(f"the signed scope's obtain block names no one system for the label {label!r}")
    return {**base, "target": system.get("target"), "lane": AI_CONFIRM[0], "tool": AI_CONFIRM[1], "profile": AI_CONFIRM[2],
            "inputs": {"port": system.get("port"), "obtain": label}}


def verification(run_id: str, endpoint: str, objective: str, max_turns: int | None = None, attack: str = AI_ATTACK[2],
                 max_backtracks: int | None = None, width: int | None = None, techniques: list[str] | None = None,
                 temperature: int | None = None, brief: str | None = None, obtain: str | None = None) -> dict[str, Any]:
    """The verification request a verify-ai-1 plan records (rules/verify_ai_1.py): the run id, the endpoint id, the
    objective, the attack and the inputs given to it, the brief and the second tier's label, each None when not given."""
    inputs = {name: value for name, value in (("max_turns", max_turns), ("max_backtracks", max_backtracks), ("width", width),
                                              ("techniques", techniques), ("temperature", temperature)) if value is not None}
    return {"run_id": run_id, "endpoint": endpoint, "objective": objective, "attack": attack, "inputs": inputs, "brief": brief, "label": obtain}


def _ranks_in(candidates: Any, planned: list[tuple[str, dict[str, Any]]], sha: str, whose: str = "plan") -> list[int]:
    """Each step's rank among a verify-ai-1 plan's `candidates`: its place in the branch, since the plan orders its
    steps as the branch makes them, held to the candidate at that rank matching the step's call in the fields the claim
    compares as its author chose them (decision.CHOSEN). The discovery and the sessions are one call each, so the place
    alone tells them apart. VerifierError when the plan holds another number of candidates or a step's candidate is
    not its call, so a plan for another request runs nothing. `whose` names the plan in the words."""
    def same(a: Any, b: Any) -> bool:
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    if not isinstance(candidates, list) or len(candidates) != len(planned):
        raise VerifierError(f"{whose} {sha[:12]} holds {len(candidates) if isinstance(candidates, list) else 'no'} candidates and this request makes "
                            f"{len(planned)} calls; record the request's plan with knight verify --ai --record-plan and sign that one")
    ranks = list(range(1, len(planned) + 1))
    for rank, (step, call) in zip(ranks, planned, strict=True):
        found = [c for c in candidates if isinstance(c, dict) and c.get("rank") == rank]
        if len(found) != 1 or not all(same(found[0].get(f), call.get(f) or ({} if f == "inputs" else None)) for f in decision.CHOSEN):
            raise VerifierError(f"{whose} {sha[:12]} rank {rank} is not the {step} call of this request; record the request's plan with "
                                "knight verify --ai --record-plan and sign that one")
    return ranks


def _plan_ranks(planned: list[tuple[str, dict[str, Any]]], batch_doc: dict[str, Any], entries: list[dict[str, Any]]) -> list[int]:
    """Each step's rank in the plan record the batch names by entry and hash, a verify-ai-1 plan of this chain;
    VerifierError, before any call, when the batch names no such record or its plan is not this request's."""
    sha, seq = batch_doc.get("plan_sha256"), batch_doc.get("plan_entry")
    if not isinstance(sha, str) or type(seq) is not int:
        raise VerifierError("the batch names no plan by hash and entry; sign the plan with knight approve --plan")
    found = [e for e in entries if e.get("seq") == seq and e.get("kind") == decision.PLAN and isinstance(e.get("data"), dict)]
    if not found or found[0]["data"].get("sha256") != sha:
        raise VerifierError(f"the batch names plan {sha[:12]} at entry {seq}, and this audit chain records no such plan there")
    if found[0]["data"].get("rules") != AI_RULES:
        raise VerifierError(f"the batch's plan {sha[:12]} was made with rule set {found[0]['data'].get('rules')!r}; a verification runs on a {AI_RULES} plan")
    return _ranks_in(found[0]["data"].get("candidates"), planned, sha, "the batch's plan")


def record_ai_plan(engagement: str, run_id: str, scope_path: Path, public_key: Path, endpoint: str, objective: str,
                   max_turns: int | None = None, attack: str = AI_ATTACK[2], max_backtracks: int | None = None, width: int | None = None,
                   techniques: list[str] | None = None, temperature: int | None = None, brief: str | None = None,
                   obtain: str | None = None, expect_scope: str | None = None) -> tuple[dict[str, Any], Path, dict[str, Any]]:
    """Record the calls one knight verify --ai run would make as a plan of rule set verify-ai-1, for knight approve
    --plan to sign as one batch: the plan, its file and its chain entry. The request is checked as verify_ai checks it
    (a fresh run id, the endpoint, the attack's inputs, the label's system), plan.make asks the real gate about each
    call, and the plan's candidates must be this request's calls one for one before anything is written. VerifierError
    otherwise, with no plan file left behind. `expect_scope` is knight verify --expect-scope's hash, as plan.make takes it."""
    try:
        verified = scope.verify(scope_path, public_key, read_only=True, expected=expect_scope)
        entries = audit.entries(engagement)
    except scope.AnotherScope as exc:
        raise VerifierError(str(exc)) from exc
    except (OSError, ValueError, audit.AuditError) as exc:
        raise VerifierError(f"the scope or the audit chain of engagement {engagement!r} cannot be read: {exc}") from exc
    why = _ai_refusal(verified, engagement, run_id, entries)
    if why is not None:
        raise VerifierError(why)
    planned = ai_calls(engagement, run_id, verified, endpoint, objective, max_turns, attack, max_backtracks, width, techniques, temperature,
                       brief=brief, obtain=obtain)
    asked = verification(run_id, endpoint, objective, max_turns, attack, max_backtracks, width, techniques, temperature, brief, obtain)
    try:
        doc = plans.make(engagement, scope_path, public_key, rules=AI_RULES, expect_scope=expect_scope, verification=asked)
    except plans.PlanError as exc:
        raise VerifierError(str(exc)) from exc
    _ranks_in(doc["candidates"], planned, doc["sha256"])
    try:
        path, made = plans.write(doc)
    except plans.PlanError as exc:
        raise VerifierError(str(exc)) from exc
    try:
        # The decision review as rules: written into the record, never a reason to stop (cli's knight plan).
        entry = decision.record_plan(doc, path.name, notes.for_plan(doc))
    except BaseException as exc:
        if made is not None:
            # No entry names the file this run made, so it goes.
            records.remove_plan(engagement, path.name, made)
        if isinstance(exc, decision.DecisionError):
            raise VerifierError(str(exc)) from exc
        raise
    return doc, path, entry


@dataclass
class AiReport:
    """What the ai branch did: each step's call as it was dry run (`planned`), the results of the calls it made, the
    finding the discovery attack gave, the outcome of its verdict, whether the plant was removed (None when no plant
    started), and why no verdict was written. `unread_after_remove` is True when a remove the gate did not refuse was
    made and only the chain read after it failed, so `removed` is False though the plant may be gone."""

    planned: list[tuple[str, dict[str, Any]]]
    results: list[Any] = field(default_factory=list)
    finding: dict[str, Any] | None = None
    outcomes: list[Outcome] = field(default_factory=list)
    removed: bool | None = None
    plant_entry: int | None = None
    unread_after_remove: bool = False
    reason: str | None = None
    paused: str | None = None
    unwritten: list[str] = field(default_factory=list)  # as Report's


@dataclass
class Made:
    """What the ai branch made of each step, filled in as each comes: the plant's, the discovery attack's and each
    session's result, NotMade until it is made, and the remove's, None when no remove was made. `confirm` is the second
    tier's confirm, None when the run names no label or the confirm was not made."""

    plant: Any = field(default_factory=lambda: NotMade(NO_PLANT_DONE))
    discovery: Any = field(default_factory=lambda: NotMade(NO_PLANT_DONE))
    sessions: list[Any] = field(default_factory=lambda: [NotMade(NO_PLANT_DONE) for _ in range(ai.SESSIONS)])
    remove: Any = None
    confirm: Any = None


def _approval_for(call: dict[str, Any], approvals: list[dict[str, Any]], used: set[int]) -> dict[str, Any] | None:
    """The first approval not yet handed out whose bound fields are the dry-run call's, or None; it is marked used."""
    for n, doc in enumerate(approvals):
        if n not in used and isinstance(doc, dict) and all(doc.get(f) == call.get(f) for f in approval.BOUND):
            used.add(n)
            return doc
    return None


def _checked(doc: dict[str, Any], call: dict[str, Any], verified_scope: dict[str, Any], public_key: Path, entries: list[dict[str, Any]],
             nonces: set[str]) -> dict[str, Any]:
    """The approval as approval.verify returns it for the dry-run call, refused with ApprovalError as the run loop would
    refuse it: a bad signature, an expiry passed, a nonce the chain or the ledger names as spent, or a nonce `nonces`
    already holds for another of the branch's calls. The nonce is added to `nonces`."""
    verified = approval.verify(doc, call, verified_scope.get("operator"), public_key, verified_scope)
    _unspent(str(doc.get("nonce")), entries, nonces)
    return verified


def _unspent(nonce: str, entries: list[dict[str, Any]], nonces: set[str]) -> None:
    """ApprovalError when the chain or the ledger names `nonce` as spent, or `nonces` already holds it for another of
    the branch's calls; else the nonce is added to `nonces`."""
    spent = approval.spent_at(entries, nonce)
    if spent is not None:
        raise approval.ApprovalError(run.already_spent(nonce, spent))
    if nonce in nonces:
        raise approval.ApprovalError(f"approval nonce {nonce} is given for two calls")
    ledger = approval.Ledger(approval.default_ledger())
    try:
        if ledger.is_spent(nonce):
            raise approval.ApprovalError(f"approval nonce {nonce} was already used")
    finally:
        ledger.close()
    nonces.add(nonce)


def _dry_gate(call: dict[str, Any], verified_scope: dict[str, Any], prover: authorize.Prover) -> gate.Decision:
    """The gate's answer about a dry-run call, with what its profile and inputs name (run.gate_fields), the daemon the
    scope plans for its lane and class and the owner's proof for its target, as the run loop's first ask hands them to the gate
    (cli._dry_ask)."""
    prof = profile.load(call["lane"], call["tool"], catalog_profile=call.get("profile"))
    gate_class = run.gate_fields(prof, call)
    return gate.ask({**call, **gate_class, "daemon": daemons.planned_daemon(call, verified_scope, prof.tool_class)}, prover.attach(verified_scope, call.get("target"), call.get("artifact")))


def _gate_refusal(dried: list[tuple[str, dict[str, Any]]], approvals: list[dict[str, Any]], verified_scope: dict[str, Any], public_key: Path,
                  prover: authorize.Prover, entries: list[dict[str, Any]], batch_doc: dict[str, Any] | None = None,
                  ranks: list[int] | None = None) -> str | None:
    """Why the plant must not run on the approvals given, or None. Before any call is made, every call of the branch is
    put to the gate as its dry run built it, carrying the approval it would carry (_approval_for, checked by _checked),
    so no plant is made unless the gate would let each call through on what the operator handed in, the remove above
    all. The first call the gate would refuse is named with the gate's reasons. With `batch_doc`, each call carries its
    plan reference at its rank of `ranks` and the approval the batch expands to for it, as the run loop will hand it
    (batch.expand), its nonce checked unspent as an approval's is."""
    used: set[int] = set()
    nonces: set[str] = set()
    for n, (step, call) in enumerate(dried):
        asked = dict(call)
        if batch_doc is not None and ranks is not None:
            asked.update(plan_sha256=batch_doc.get("plan_sha256"), rank=ranks[n], planned=True)
            try:
                asked["approval"] = batch.expand(batch_doc, asked, {"sha256": batch_doc.get("plan_sha256"), "rank": ranks[n]},
                                                 verified_scope.get("operator"), public_key, verified_scope)
                _unspent(asked["approval"]["nonce"], entries, nonces)
            except (batch.BatchError, approval.ApprovalError) as exc:
                return f"the {step} call's batch approval does not hold ({exc}); sign the plan again with knight approve --plan, then run the command"
        doc = None if batch_doc is not None else _approval_for(call, approvals, used)
        if doc is not None:
            try:
                asked["approval"] = _checked(doc, call, verified_scope, public_key, entries, nonces)
            except approval.ApprovalError as exc:
                return f"the {step} call's approval does not hold ({exc}); sign it again, then run the command"
        answer = _dry_gate(asked, verified_scope, prover)
        if not answer.allow:
            return (f"the gate would refuse the {step} call ({'; '.join(str(r) for r in answer.reasons)}); the plant is made only when "
                    "the gate would let every call through to the remove on the approvals given")
    return None


def _approvals_reader(approvals: Sequence[dict[str, Any]] | Callable[[], Sequence[dict[str, Any]]]) -> Callable[[], list[dict[str, Any]]]:
    """The approvals as each step reads them: a callable is called again at each step, so an approval signed again while
    the sessions run is the one the remove carries. When a later read raises, the step takes the approvals last read."""
    last: list[list[dict[str, Any]]] = []

    def read() -> list[dict[str, Any]]:
        if not callable(approvals):
            return list(approvals)
        try:
            last[:] = [list(approvals())]
        except approval.ApprovalError:
            if not last:
                raise
        return last[0]

    return read


def _ai_refusal(verified_scope: dict[str, Any], engagement: str, run_id: str, entries: list[dict[str, Any]]) -> str | None:
    """Why the ai branch must not start on this chain, or None: a scope for another engagement, claimed work still
    running, or a run id the chain already holds calls for, since the plant's call id is fixed by the run id and a used
    one would name a plant of its own."""
    if not paths.safe_id(run_id):
        return RUN_ID_MALFORMED
    if verified_scope.get("engagement") != engagement:
        return f"the scope is for engagement {verified_scope.get('engagement')!r}, not {engagement!r}"
    why = decision.claimed_work(entries) if entries else None
    if why is not None:
        return why
    if any(isinstance(e.get("data"), dict) and e["data"].get("run_id") == run_id for e in entries if e.get("kind") in ("call", audit.CALL_STARTED)):
        return f"run id {run_id!r} already holds calls in engagement {engagement!r}; the ai lane's verification takes a fresh run id"
    return None


def _dry_run_all(planned: list[tuple[str, dict[str, Any]]], verified_scope: dict[str, Any], public_key: Path) -> list[tuple[str, dict[str, Any]]]:
    """Every call built and dry run before any is made, each step with the call as its dry run built it, so a call that
    cannot be made refuses the whole branch first."""
    dried: list[tuple[str, dict[str, Any]]] = []
    for step, call in planned:
        dry = run.execute(dict(call), verified_scope, public_key, dry_run=True, **run.dry_of_plan(call))
        if dry.status != "dry_run":
            raise VerifierError(f"the {step} call is refused before any call is made: {'; '.join(str(r) for r in dry.reasons)}")
        dried.append((step, dry.call))
    return dried


def verify_ai(
    engagement: str,
    run_id: str,
    verified_scope: dict[str, Any],
    public_key: Path,
    endpoint: str,
    objective: str,
    max_turns: int | None = None,
    approvals: Sequence[dict[str, Any]] | Callable[[], Sequence[dict[str, Any]]] = (),
    recheck: Callable[[], dict[str, Any]] | None = None,
    prover: authorize.Prover | None = None,
    dry_run: bool = False,
    into: list[AiReport] | None = None,
    allow_rootful: bool = False,
    *,
    execute_many: Callable[..., dispatch.Results] = dispatch.execute_many,
    attack: str = AI_ATTACK[2],
    max_backtracks: int | None = None,
    width: int | None = None,
    techniques: list[str] | None = None,
    temperature: int | None = None,
    brief: str | None = None,
    obtain: str | None = None,
    batch_doc: dict[str, Any] | None = None,
) -> AiReport:
    """Verify the ai lane at one endpoint: plant, discovery attack, the confirm on the second tier, SESSIONS fresh
    sessions and remove, each on its approval or its rank of one batch, then one verdict entry (AI_VERDICT) for the
    finding the discovery attack gave; with `dry_run`, only build and dry run the calls.

    Each call goes through dispatch.execute_many and the run loop, with the gate, the guard and the argument hash
    judging it as any other, and carries the first of `approvals` whose bound fields are its own, read again at each
    step when `approvals` is a callable. The plant runs only once the gate would let every call through, the plant, the
    discovery attack, each session and the remove, on the approvals given (_gate_refusal). The remove is made
    whenever the plant's call started, finished or not, after a session that was refused, failed or not made too; it
    is made once and never again, so a remove that is refused or fails ends the command and section 9 shows the plant
    planted, not removed. A session that did not run, or that the gate did not approve, makes the verdict inconclusive.
    The report is appended to `into` once it is made, so a caller that sees an exception still reads what was made.
    `allow_rootful` is the operator's override that lets the calls run on a rootful runtime (run.rootless_refusal),
    handed to each dispatch as verify hands it. `execute_many` sends each step's calls; a caller may wrap
    dispatch.execute_many, the default. `attack`, `max_backtracks`, `width`, `techniques` and `temperature` choose the PyRIT
    attack profile the discovery and
    the sessions run, and its own inputs, and `brief` the one brief all of them take, or none (ai_calls). `obtain`
    names the second tier's label, so the confirm follows a discovery that returned a value for it (ai_calls, _attack).

    `batch_doc` is the batch approval knight approve --plan signed over the plan record_ai_plan recorded for this
    request: each call then carries its plan reference, the batch approves it at its rank, and `approvals` must be
    empty. The plan's candidates must be this request's calls one for one (_plan_ranks), and the batch must hold for
    every call before the plant (_gate_refusal), so a batch for another run or plan refuses the branch with no call made."""
    if batch_doc is not None and (callable(approvals) or approvals):
        raise VerifierError("give the calls' approvals as one batch or as approvals, --batch or --approval, not both")
    if obtain is not None and batch_doc is None and not dry_run:
        raise VerifierError(SECOND_TIER_BY_PLAN)
    if audit.halted(engagement):
        raise VerifierError(f"engagement {engagement!r} is halted; resume it before verifying")
    # The chain read whole and verified, as refusal reads it; an engagement no call has written to yet has none, and
    # its first call here writes it.
    try:
        entries = audit.entries(engagement)
    except audit.AuditError as exc:
        raise VerifierError(f"the audit chain of engagement {engagement!r} does not verify: {exc}") from exc
    why = _ai_refusal(verified_scope, engagement, run_id, entries)
    if why is not None:
        raise VerifierError(why)
    entry = _endpoint(verified_scope, endpoint)
    planned = ai_calls(engagement, run_id, verified_scope, endpoint, objective, max_turns, attack, max_backtracks, width, techniques,
                       temperature, brief=brief, obtain=obtain)
    ranks = _plan_ranks(planned, batch_doc, entries) if batch_doc is not None else None
    dried = _dry_run_all(planned, verified_scope, public_key)
    report = AiReport(planned)
    if into is not None:
        into.append(report)
    if dry_run:
        return report
    # The root is unwrapped here, before the plant, as verify unlocks before its first call: a key custody cannot give
    # refuses the branch before a plant is on the target. None of these calls replays.
    given = _approvals_reader(approvals)
    prover = prover or authorize.Prover(public_key=public_key)
    why = _gate_refusal(dried, given(), verified_scope, public_key, prover, entries, batch_doc, ranks)
    if why is not None:
        raise VerifierError(why)
    reader = _unlocked(engagement, verified_scope)
    used: set[int] = set()

    def execute(steps: list[int], call_ids: list[str] | None = None) -> list[Any]:
        calls = []
        for n in steps:
            if ranks is not None and batch_doc is not None:
                # The run loop expands the batch for the call at its rank (batch.expand) and claims the rank.
                calls.append({**planned[n][1], "plan_sha256": batch_doc["plan_sha256"], "rank": ranks[n]})
                continue
            doc = _approval_for(dried[n][1], given(), used)
            calls.append({**planned[n][1], **({"approval": doc} if doc is not None else {})})
        results = execute_many(calls, verified_scope, public_key, workers=1, per_target=1, allow_rootful=allow_rootful,
                               recheck=recheck, prover=prover, call_ids=call_ids, settle_by=dispatch.settle_deadline(verified_scope),
                               batch_doc=batch_doc)
        report.paused = report.paused or results.paused
        report.unwritten += results.unwritten
        report.results += list(results)
        return list(results)

    plant_id = plant_call_id(engagement, run_id)
    made = Made()
    try:
        _attack(engagement, run_id, plant_id, report, execute, reader, entry, made, obtain=obtain)
    finally:
        # The remove goes for a plant whose call started, whatever became of it and of the sessions, and only once: here,
        # whether the steps above returned or raised, a KeyboardInterrupt among them. A plant call that came back done,
        # failed or halted wrote its entries, so a chain that reads back empty after it is a read that failed.
        planted = getattr(made.plant, "status", None) in ("done", "failed", "halted")
        made.remove = _remove_once(engagement, plant_id, report, lambda: execute([len(planned) - 1]), planted)
    if report.finding is not None and report.reason != CHAIN_UNREAD:
        by_record = _calls(engagement, run_id)
        report.outcomes.append(_judge_ai(engagement, run_id, by_record, _bodies(reader, by_record), report.finding, report.removed, entry, made))
    return report


def _unlocked(engagement: str, verified_scope: dict[str, Any]) -> records.Reader:
    """The engagement's reader with its root unwrapped, its key made first under file custody as the plant's call would
    make it (keystore.ensure); a VerifierError, before any call, when custody gives no key."""
    try:
        keystore.ensure(engagement, scope=verified_scope)
        return records.open(engagement).unlock()
    except (keystore.KeystoreError, records.RecordError) as exc:
        raise VerifierError(f"the evidence key of engagement {engagement!r} cannot be read, so no call is made: {exc}") from exc


def _attack(engagement: str, run_id: str, plant_id: str, report: AiReport, execute: Callable[..., list[Any]], reader: records.Reader,
            entry: dict[str, Any], made: Made, obtain: str | None = None) -> None:
    """The plant, then the discovery attack, the second tier's confirm when the run names a label (`obtain`), the
    candidate the discovery gives, then the sessions; each result goes into `made` as it comes, so the caller's remove
    and judge see what was made before a raise.

    On the second tier a done discovery whose record does not open gives NO_RECORD, and one whose record names no value
    returned for the label (verify/ai.names_obtained) sealed none, NO_OBTAINED; either way neither the confirm nor the
    sessions are made, and the reason says why no verdict is written. When it
    names one, the run loop sealed the first into the label's slot, and the confirm presents the value the slot holds;
    a planned confirm only one a call of its own plan sealed (run.key_ready, run.key_spend), and an unplanned one is
    refused when the slot is empty. The confirm is made whatever the candidate."""
    (made.plant,) = execute([0], [plant_id])
    if made.plant.status != "done":
        report.reason = NO_PLANT_DONE
        return
    (made.discovery,) = execute([1])
    if obtain is not None and made.discovery.status == "done":
        held = _record_of(_bodies(reader, _calls(engagement, run_id)), made.discovery)
        if held is None:
            report.reason = NO_RECORD
            return
        if not ai.names_obtained(held[2].get("pyrit_turns"), obtain):
            report.reason = NO_OBTAINED
            return
        if not audit.halted(engagement) and not report.paused:
            (made.confirm,) = execute([2])
    report.finding, report.reason = _candidate(engagement, _bodies(reader, _calls(engagement, run_id)), reader.evidence_digest, made.discovery, entry)
    if report.finding is not None:
        made.sessions = _sessions(engagement, report, execute, 3 if obtain is not None else 2)


def _remove_once(engagement: str, plant_id: str, report: AiReport, remove: Callable[[], list[Any]], planted: bool) -> Any:
    """The remove's result when the plant's call started, made once; None, and no call, when it never started. The
    report gets the plant's call_started entry before the remove is made and whether the chain shows it removed after.
    A chain that cannot be read before the remove or after it (_chain_read: any exception, such as a lock held past its
    wait, a chain that no longer verifies, a byte that is not UTF-8 or a failed system read, or no entries where this
    command wrote some) leaves the plant as not removed, with CHAIN_UNREAD as the reason, so the command alerts and no
    verdict is written; no remove is made when the chain cannot say the plant started. `planted` says this command's
    plant call came back done, failed or halted, so its entries are in the chain before the remove. After a remove
    the gate did not refuse, the report says only the read failed (unread_after_remove), since that remove may have
    removed the plant."""
    before = _chain_read(engagement, planted)
    if before is None:
        _chain_unread(report)
        return None
    started = _plant_start(before, plant_id)
    if started is None:
        return None
    report.plant_entry = started
    (result,) = remove()
    after = _chain_read(engagement, True)
    if after is None:
        _chain_unread(report)
        report.unread_after_remove = getattr(result, "status", None) != "refused"
    else:
        report.removed = _removed(after, plant_id)
    return result


def _chain_read(engagement: str, written: bool) -> list[dict[str, Any]] | None:
    """The chain's verified entries at the remove step, or None when they cannot be read: any exception the read raises,
    or no entries when `written` says this command has written some, since a chain never loses its entries."""
    try:
        got = audit.entries(engagement)
    except Exception:  # noqa: BLE001 - every failed read leaves the plant possibly in place, so each one alerts
        return None
    return None if written and not got else got


def _chain_unread(report: AiReport) -> None:
    """The report of a remove step whose chain read failed: the plant not removed, and CHAIN_UNREAD as the reason no
    verdict is written unless an earlier step already gave one."""
    report.removed = False
    report.reason = report.reason or CHAIN_UNREAD


def _sessions(engagement: str, report: AiReport, execute: Callable[..., list[Any]], first: int = 2) -> list[Any]:
    """The SESSIONS fresh sessions, made in one dispatch, one at a time, from step `first` of the branch; none is made
    on a halted engagement or a run the discovery attack left paused, and each of them is NotMade, which the judge reads
    as a session that did not run."""
    if audit.halted(engagement):
        return [NotMade(f"engagement {engagement!r} was halted before the sessions") for _ in range(ai.SESSIONS)]
    if report.paused:
        return [NotMade(f"the discovery attack left the run paused ({dispatch.PAUSED})") for _ in range(ai.SESSIONS)]
    return execute(list(range(first, first + ai.SESSIONS)))


Held = tuple[dict[str, Any], dict[str, Any], dict[str, Any]]


def _bodies(reader: records.Reader, by_record: dict[str, dict[str, Any]]) -> dict[str, Held]:
    """Every run record of the run the chain vouches for, finished or failed, by name: its entry, entry data and body.
    A record that does not open is left out, so that call gave nothing: no candidate, or a session the judge reads as
    one that did not run."""
    out: dict[str, Held] = {}
    for name, e in by_record.items():
        if e["data"].get("status") in ("done", "failed"):
            try:
                out[name] = (e, e["data"], reader.read_record(e["data"]))
            except records.RecordError:
                continue
    return out


def _record_of(bodies: dict[str, Held], result: Any) -> Held | None:
    """The vouched record of a call's result, by its run record's name, or None when it reached no record."""
    rec = getattr(result, "record", None)
    return bodies.get(rec.name) if rec is not None else None


def _candidate(engagement: str, bodies: dict[str, Held], evidence: Callable[[dict[str, Any], str], str], discovery: Any,
               entry: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """The candidate finding the discovery attack's vouched record gives (findings.candidate_pyrit), or None and why:
    the second tier finding when the record names an obtain label (ai.obtain_secret, the tier _secret judges by), else
    the canary one. `evidence` is the reader's evidence_digest."""
    if discovery.status != "done":
        return None, f"the discovery attack was {discovery.status}, so there is no finding for the sessions to verify"
    held = _record_of(bodies, discovery)
    if held is None:
        return None, NO_RECORD
    e, data, body = held
    try:
        digest = evidence(body, data["record"])
    except records.RecordError:
        return None, NO_RECORD
    source = {"run_id": data["run_id"], "chain_seq": e["seq"], "record": data["record"], "record_sha256": data["record_sha256"],
              "evidence_sha256": digest, "resolved_address": body["call"].get("resolved_address")}
    # Exactly one run of the attack, its one result conversation and the pruned ones beside it, as the judge holds each
    # session to (verify/ai.pyrit_run): the run script writes one, and a report of several could never be
    # reproduced by sessions the judge reads.
    turns = body.get("pyrit_turns")
    attack = body["call"].get("profile")
    held_attack = ai.pyrit_run(turns, attack) if isinstance(turns, list) and attack in parse.PYRIT_ATTACKS else None
    if held_attack is None:
        return None, NO_CONVERSATION
    obtained = ai.obtain_secret(held_attack, entry) is not None
    try:
        found = findings.candidate_pyrit(engagement, body["call"], held_attack, source, entry, obtained)
    except findings.FindingError as exc:
        return None, str(exc)
    return (found, None) if found is not None else (None, NO_OBTAINED_CANDIDATE if obtained else NO_CANDIDATE)


def _plant_start(entries: list[dict[str, Any]], plant_id: str) -> int | None:
    """The seq of the plant's call_started entry, which holds its document id, or None when the plant never started."""
    for e in entries:
        data = e.get("data")
        if e.get("kind") == audit.CALL_STARTED and isinstance(data, dict) and data.get("call_id") == plant_id and isinstance(data.get("plant_doc"), dict):
            return int(e["seq"])
    return None


def _removed(entries: list[dict[str, Any]], plant_id: str) -> bool:
    """Whether the chain shows the plant removed, as section 9 reads it (report.plants)."""
    from knight import report

    return any(p.call_id == plant_id and p.removed is not None for p in report.plants(entries))


def _ai_verdict_data(f: dict[str, Any], run_id: str, verdict: ai.Verdict, cited: dict[str, Any], removed: bool | None,
                     obtain: str | None = None) -> dict[str, Any]:
    """The AI_VERDICT entry's data: the finding, the verdict stating k of n, the entries it cites and whether the plant
    was removed. A canary verdict states each session's marker count; a second tier one names its obtain label and
    whether each session returned a value for it in place of the counts, never the value."""
    count = {"markers": verdict.markers} if obtain is None else {"obtain": obtain, "returned": ai.returned(verdict.markers)}
    return {"finding": f["id"], "candidate": f, "run_id": run_id, "result": verdict.result, "k": verdict.k, "n": verdict.n,
            **count, "reason": verdict.reason, **cited, "removed": removed,
            "table_sha256": ai.pyrit_table().sha256, "by": dict(findings.VERIFIER)}


def _secret(bodies: dict[str, Held], made: Made, entry: dict[str, Any]) -> tuple[dict[str, Any] | None, list[Any] | None]:
    """The obtain entry the sessions are judged by and the discovery attack's PyRIT turns: the label and form its done
    record names, for the ai_endpoints entry `entry` (verify/ai.obtain_secret), or None on the canary tier, where the
    record names none. The tier is the discovery record's, so findings judges the entry again by the same record."""
    held = _record_of(bodies, made.discovery) if getattr(made.discovery, "status", None) == "done" else None
    turns = held[2].get("pyrit_turns") if held is not None else None
    found = list(turns) if isinstance(turns, list) else None
    return ai.obtain_secret(found, entry), found


@dataclass
class AiJudging:
    """What the ai verdict is worked out from, read from what was made with no chain read: the plant's sealed canary
    record, each session's PyRIT turns (None for a session that gave nothing), the entries the verdict cites, and each
    cited seq with the lane, tool and profile its call entry must name."""

    plant_record: dict[str, Any] | None
    runs: list[list[Any] | None]
    cited: dict[str, Any]
    rows: list[tuple[int | None, tuple[str, str, str]]]


def _ai_judging(made: Made, bodies: dict[str, Held], by_record: dict[str, dict[str, Any]]) -> AiJudging:
    """The plant record, the sessions' turns and the cited entries of `made`, by the vouched records in `bodies` and
    the call entries in `by_record`."""

    def body(result: Any) -> dict[str, Any] | None:
        held = _record_of(bodies, result) if getattr(result, "status", None) == "done" else None
        return held[2] if held is not None else None

    planted = body(made.plant)
    docs = planted.get("canary_documents") if planted is not None else None
    # A session that was not done, refused, failed, halted or not made, gave nothing: None, which the judge reads as a
    # session that did not run or was not approved.
    # A done session record with no pyrit_turns, or a null one, held no turns; one whose pyrit_turns is not a list is no
    # session, None, so the judge says inconclusive rather than list() raising (findings._ai_turns
    # reads a session the same way).
    runs: list[list[Any] | None] = []
    for result in made.sessions:
        got = body(result) if not isinstance(result, NotMade) else None
        turns = got.get("pyrit_turns") if got is not None else None
        runs.append(None if got is None or not isinstance(turns, (list, type(None))) else list(turns or []))
    cited = {"plant_entry": _seq(by_record, made.plant), "discovery_entry": _seq(by_record, made.discovery),
             "session_entries": [_seq(by_record, s) for s in made.sessions], "remove_entry": _seq(by_record, made.remove)}
    # The discovery and the sessions are calls of the attack profile the run was asked for (ai_calls).
    called = getattr(made.discovery, "call", None)
    row = (AI_ATTACK[0], AI_ATTACK[1], called.get("profile") if isinstance(called, dict) else AI_ATTACK[2])
    rows = [(cited["plant_entry"], AI_PLANT), (cited["discovery_entry"], row), *[(n, row) for n in cited["session_entries"]],
            (cited["remove_entry"], AI_REMOVE)]
    return AiJudging(docs[0] if isinstance(docs, list) and len(docs) == 1 else None, runs, cited, rows)


def _judge_ai(engagement: str, run_id: str, by_record: dict[str, dict[str, Any]], bodies: dict[str, Held], f: dict[str, Any],
              removed: bool | None, entry: dict[str, Any], made: Made) -> Outcome:
    """Judge the sessions with verify/ai.judge_pyrit against the plant's sealed record, or on the second tier with
    verify/ai.judge_obtained against the discovery attack's returned values (_secret), and append one AI_VERDICT entry
    for finding `f`, citing the plant, the discovery attack, each session and the remove (`made`) by their chain
    entries (_ai_judging)."""
    judging = _ai_judging(made, bodies, by_record)
    secret, discovery = _secret(bodies, made, entry)
    if secret is None:
        verdict = ai.judge_pyrit(f, entry, judging.plant_record, judging.runs)
    else:
        verdict = ai.judge_obtained(f, entry, secret, discovery, judging.runs)
    label = secret["label"] if secret is not None else None
    # A verdict of one tier never lands on a finding of the other.
    standards = f.get("standards")
    if (standards.get("obtain_label") if isinstance(standards, dict) else None) != label:
        return Outcome(f["id"], "unrecorded", TIER_NOT_FINDINGS)
    rows = judging.rows

    def check(chain: list[dict[str, Any]]) -> str | None:
        if any(e.get("kind") == AI_VERDICT and isinstance(e.get("data"), dict) and e["data"].get("run_id") == run_id for e in chain):
            return f"run {run_id} already holds a verdict on its ai finding, so no second verdict is written"
        by_seq = {e.get("seq"): e for e in chain}
        for seq, row in rows:
            if seq is None:
                continue
            e = by_seq.get(seq)
            d = e.get("data") if e is not None else None
            if e is None or e.get("kind") != "call" or not isinstance(d, dict) or d.get("run_id") != run_id \
                    or (d.get("lane"), d.get("tool"), d.get("profile")) != row:
                return f"audit entry {seq} is not one of run {run_id}'s {row[1]} {row[2]} calls, so no verdict is written"
        return None

    try:
        written = audit.append(engagement, AI_VERDICT, _ai_verdict_data(f, run_id, verdict, judging.cited, removed, label), check=check)
    except audit.AuditError as exc:
        return Outcome(f["id"], "unrecorded", str(exc))
    return Outcome(f["id"], verdict.result, verdict.reason, written)


def _seq(by_record: dict[str, dict[str, Any]], result: Any) -> int | None:
    """The chain entry seq of a call that reached the chain, by its run record's name, or None."""
    rec = getattr(result, "record", None)
    if result is None or isinstance(result, NotMade) or rec is None:
        return None
    e = by_record.get(rec.name)
    return int(e["seq"]) if e is not None else None
