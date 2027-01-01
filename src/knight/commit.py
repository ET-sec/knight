"""The commit point: one checked chain entry that holds a call's claim, its approval spend and its start.

With an older Knight a call wrote three entries at three times, all before
its first container: a `plan_claim` for a planned call, a `call_started`,
and an `approval_spent` for an approved one. A call refused or killed in
between had spent its plan rank or its approval on work that never ran.
Now the run loop writes one `call_started` entry, its commit, once the
tool's egress guard is up and the stop check has been asked again, just
before the tool starts (run.py, container.Docker.run). Nothing a call
spends is written before it.

`check` reads the verified chain under the chain's write lock (audit.append
with `check=`) and says why the commit must not be written, in this order:
a halt file; a halt the chain records that landed after the call began,
lifted or not (the call's stop generation: the count of `halt` entries the
pause check read at its start, `halts`); an engagement window that has
ended; an approval whose `expires` has passed; an approval nonce the chain
already names in either shape (approval.spends); the plan claim
(decision.claim_check); then the address slot. The caller reads the halt file and the clocks under
the same lock and hands them in, so `check` itself stays a function of what
it is given. It never appends to the chain and never calls anything that
does: the check runs under the chain's own lock, so an append from inside
it would wait on that lock for ever. That is why the stop check, which can
revoke the run credential and write that, is asked before the commit and
never inside it, and asked once more after it, just before the tool
(container.Docker.run), so a stop that lands while the commit is written
still keeps the tool from starting. Lane stops are only in the process
that runs the call, so they stay with that stop check.

The address slot: an address holds at most `per_target` open commits of one
engagement at a time. The check counts the starts nothing has closed yet
(audit.open_starts) whose `address` is the call's, in one spelling
(addresses.canonical), and refuses the call at `per_target`, naming each
commit that holds the address and what frees it. It never waits. A race
call's burst asks as though `per_target` were 1 and counts the starts at
its target name too (burst_holders), so it starts only while no other call
of the engagement is open at either. A call
whose kill its daemon did not confirm keeps its start open (`unstopped`),
so it holds its address until a halt reaches its daemon or knight reconcile
confirms the kill and writes a `slot_release`. The call's own run asks that
proof once before it drops the call's lease (reconcile.settle_own), so a
removal that only passed its bound frees the address at once, except on
knight-net's daemon, whose calls wait for reconcile; an `abandoned` outcome that
knight reconcile records `unstopped` leaves it held too. The refusal is
class `infra_transient`: Knight's own scheduling, which no run credential
counts (failure.counted). The slot reads one engagement's chain, so two
engagements against one host do not see each other. The dispatcher's limit
per target is keyed by the name a call gives (dispatch._key); this one is
keyed by the address the call's guard opened, so two names for one address
share it.

The budget and the hard deadline. A call has CALL_BUDGET_SECONDS (180)
from the moment its images are ready to its commit (`Deadline`, started by
run.execute after the builds, which stay outside it). Each step before the
commit waits for the smaller of its own limit and what is left (`step`):
the lab name lookup's 60 seconds, and every docker command of a guard's
start and its readiness loop (guard.start). A step that finds the budget
spent raises BudgetSpent, and `check` refuses a commit whose budget is
spent; both are class `infra_transient`, which no run credential counts,
and the call can be run again. The commit therefore lands no later than
the budget's end, so `hard_deadline` takes that end as the call's commit
time: the hard deadline is the earlier of the budget's end plus the
profile's timeout plus TOOL_GRACE_SECONDS (30), and the window end. It is
known before the call's first container starts, so every container of the
call, the lookup and both guards included, carries it as `knight.deadline`,
and the commit records it in UTC as `deadline`. The tool's timeout is cut
to the time left before it (container.capped, the cap at the window end).
A tool's guard drops all traffic and exits GUARD_GRACE_SECONDS
(120) after it, never past the window end (`guard_until`, guard.sh
--until).

`entry_data` builds the entry: the fields a start always held (`run_id`,
`lane`, `tool`, `plan`, `daemon`), the call's `target` and the `address`
its guard opened, the hard `deadline`, a `claim` for a planned call, a
`spend` for an approved one, and the `source` its backend handed the
commit: the address the guard gives the tool, or null with a fixed reason
(container.Commit). Every reader reads both shapes for ever (decision.claims,
approval.spends), so an older chain keeps its meaning.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from knight import addresses, approval, audit, credential, decision, failure

# The time from a call's images being ready to its commit, in seconds.
CALL_BUDGET_SECONDS = 180
# How long past the profile's timeout, counted from the budget's end, a call's hard deadline falls.
TOOL_GRACE_SECONDS = 30
# How long after its call's hard deadline a guard drops all traffic and exits.
GUARD_GRACE_SECONDS = 120
# The UTC form the hard deadline is recorded and labelled in (guard.call_labels writes the same).
DEADLINE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# osint.LANE, named here since osint imports this module: a start in that lane holds no address slot (`holders`).
OSINT_LANE = "osint"


def _monotonic() -> float:
    return time.monotonic()


class BudgetSpent(Exception):
    """The call spent its budget before its commit; Knight's own timing, so no run credential counts it."""

    failure_class = failure.INFRA_TRANSIENT


def budget_spent(seconds: float) -> str:
    """Why a call that spent its `seconds` budget before its commit is refused."""
    return f"the call spent its {seconds:g} second budget before its commit, so its tool did not start; it can be run again"


class Deadline:
    """A call's budget before its commit: CALL_BUDGET_SECONDS from when it is made, read on the monotonic clock.

    `ends_at` is the same end on the wall clock (credential._now), the moment `hard_deadline` counts from.
    """

    def __init__(self) -> None:
        self.seconds: float = CALL_BUDGET_SECONDS
        self._ends = _monotonic() + self.seconds
        self.ends_at = credential._now() + timedelta(seconds=self.seconds)

    def left(self) -> float:
        """The seconds left before the commit, never below 0."""
        return max(0.0, self._ends - _monotonic())

    def step(self, own: float) -> float:
        """How long a step whose own limit is `own` may wait: the smaller of that and the time left. BudgetSpent once none is."""
        left = self.left()
        if left <= 0:
            raise BudgetSpent(budget_spent(self.seconds))
        return min(own, left)


def _whole(moment: datetime) -> datetime:
    """`moment` in UTC, cut to the second, the precision the label and the record carry."""
    return moment.astimezone(UTC).replace(microsecond=0)


# Why no call starts under a window whose end cannot be read, here and in the OSINT lane, which does not pass last_moment.
WINDOW_UNREAD = "the scope's window has an end Knight cannot read, so nothing could stop the call at it; it does not start"


def hard_deadline(budget: Deadline, timeout: int, window_end: datetime | None) -> datetime:
    """The time by which the call's tool must be gone: the budget's end plus `timeout` and TOOL_GRACE_SECONDS, or the window end if earlier."""
    return deadline_after(budget.ends_at, timeout, window_end)


def deadline_after(commit_time: datetime, timeout: int, window_end: datetime | None) -> datetime:
    """A hard deadline counted from `commit_time`: plus `timeout` and TOOL_GRACE_SECONDS, or the window end if earlier.

    run.execute counts from its budget's end (`hard_deadline`); osint.execute, whose start is its commit, from the
    moment it writes that start.
    """
    hard = commit_time + timedelta(seconds=timeout + TOOL_GRACE_SECONDS)
    return _whole(hard if window_end is None else min(hard, window_end))


def window_bound(hard: datetime, window_end: datetime | None) -> bool:
    """Whether the hard deadline `hard` is the window end, compared at the second `hard` carries.

    A window end with fractional seconds is cut to the second in the deadline (`_whole`), so it is compared cut too: a
    tool killed at that deadline, or never started past it, was stopped by the window.
    """
    return window_end is not None and hard >= _whole(window_end)


def guard_until(latest: datetime, window_end: datetime | None) -> datetime:
    """When a guard drops all traffic and exits: GUARD_GRACE_SECONDS after `latest`, or the window end if earlier."""
    until = latest + timedelta(seconds=GUARD_GRACE_SECONDS)
    return _whole(until if window_end is None else min(until, window_end))


@dataclass
class Verdict:
    """What `check` found: why the commit is refused, or None, and the claim it holds for a planned call.

    `claim_refused` is True when the plan claim refused it, so the call's record carries that mark. `failure_class` is
    the refusal's class when it is not `policy`: `infra_transient` for a busy address.
    """

    reason: str | None = None
    claim: dict[str, Any] | None = None
    claim_refused: bool = False
    failure_class: str | None = None


def already_spent(nonce: str, seq: int) -> str:
    """Why a call is refused when the audit chain records its approval's nonce as spent."""
    return f"approval nonce {nonce} was already used: spent at audit chain entry {seq}"


def _spelling(value: Any) -> str | None:
    """An address in its one spelling (addresses.canonical), or None for a value that is not text or carries a zone."""
    if not isinstance(value, str):
        return None
    try:
        return addresses.canonical(value)
    except addresses.AddressError:
        return None


def holders(entries: list[dict[str, Any]], address: str) -> list[int]:
    """The chain entries of the open starts (audit.open_starts) that hold `address`, oldest first.

    An osint start records the address its fetcher's guard opened, a source's endpoint, and holds no address slot:
    its lane's slot is the source's lock (osint.source_lock), so it is never counted here.
    """
    own = _spelling(address)
    return [
        e["seq"]
        for e in audit.open_starts(entries)
        if own is not None and isinstance(e.get("data"), dict) and e["data"].get("lane") != OSINT_LANE and _spelling(e["data"].get("address")) == own
    ]


def _name(value: Any) -> str | None:
    """A target name as the dispatcher keys it (dispatch._key: lower case, a trailing dot dropped), or None for a value
    that is not text or holds no name."""
    if not isinstance(value, str) or not value.rstrip("."):
        return None
    return value.lower().rstrip(".")


def burst_holders(entries: list[dict[str, Any]], address: str, target: Any) -> list[int]:
    """The chain entries of the open starts a race call's burst waits on, oldest first: each start `holders` counts at
    its address, and each other start of the engagement, the osint lane's left out, whose target is the burst's target
    name in the dispatcher's spelling. Another run's lookup of one name may give another address, so the address alone
    would let two bursts at one name land together."""
    own = _name(target)
    named = {
        e["seq"]
        for e in audit.open_starts(entries)
        if own is not None and isinstance(e.get("data"), dict) and e["data"].get("lane") != OSINT_LANE and _name(e["data"].get("target")) == own
    }
    return sorted(named | set(holders(entries, address)))


def burst_busy(address: str, target: Any, held_by: list[int]) -> str:
    """Why a race call's burst is refused while `held_by`, the commits at its address or at its target name, are open."""
    calls = (f"the call at audit chain entry {held_by[0]} is" if len(held_by) == 1 else
             "the calls at audit chain entries " + ", ".join(str(seq) for seq in held_by[:-1]) + f" and {held_by[-1]} are")
    return (
        f"{calls} open at this race call's address {address} or its target {target}, and a race call's burst starts only while"
        " no other call of the engagement is open at either, whatever per_target allows; it may start once each such call's"
        " outcome says its containers are gone, or knight reconcile or knight halt releases it"
    )


def relay_holders(entries: list[dict[str, Any]]) -> list[int]:
    """The chain entries of the open starts (audit.open_starts) that name a net relay, oldest first.

    An off-lab knight-net call holds the relay's one fixed port for as long as its start is open (correction
    2): its start names the relay (`entry_data`'s `net_relay`), and it frees as an address slot does,
    when the call's outcome names the start, when knight reconcile abandons it, or when a halt reaches its daemon.
    """
    return [e["seq"] for e in audit.open_starts(entries) if isinstance(e.get("data"), dict) and isinstance(e["data"].get("net_relay"), dict)]


def relay_busy(held_by: list[int]) -> str:
    """Why an off-lab knight-net call is refused while `held_by`, the open starts that name a net relay, are open."""
    calls = (f"the call at audit chain entry {held_by[0]} holds" if len(held_by) == 1 else
             "the calls at audit chain entries " + ", ".join(str(seq) for seq in held_by[:-1]) + f" and {held_by[-1]} hold")
    return (
        f"{calls} the net relay's one port, and off-lab knight-net calls run one at a time; this call may start once that"
        " call's outcome says its containers are gone, or knight reconcile or knight halt releases it"
    )


def busy(address: str, held_by: list[int], per_target: int) -> str:
    """Why a call is refused while `held_by`, the commits at its address, fill its `per_target` slots."""
    if len(held_by) == 1:
        return (
            f"address {address} is held by the call at audit chain entry {held_by[0]}; it frees when that call's outcome says"
            " its containers are gone, or knight reconcile or knight halt releases it"
        )
    named = ", ".join(str(seq) for seq in held_by[:-1]) + f" and {held_by[-1]}"
    return (
        f"address {address} is held by the calls at audit chain entries {named}, as many as per_target {per_target} allows;"
        " a slot frees when one of those calls' outcome says its containers are gone, or knight reconcile or knight halt releases it"
    )


def halts(entries: list[dict[str, Any]]) -> int:
    """The stop generation of a verified chain: how many `halt` entries it holds. A halt and its resume both leave one."""
    return sum(1 for e in entries if e.get("kind") == "halt")


def last_moment(
    entries: list[dict[str, Any]],
    call: dict[str, Any],
    *,
    verified_scope: dict[str, Any],
    halted: bool,
    halts_seen: int | None,
    window_now: datetime | None,
    approval_now: datetime | None,
    public_key: Path | None = None,
) -> str | None:
    """Why a call that passed its checks while it prepared must not commit now, or None.

    `halted` says a halt file stands; `halts_seen` is the count of `halt` entries (`halts`) the call read when it began,
    or None to skip that test; `window_now` and `approval_now` are the clocks the window and the approval are read
    by (credential._now and approval._now), or None to skip each. A halt no resume answered refuses by the chain alone, and a resume
    counts only as the operator's `public_key` and the scope's signer policy bear it out (audit.standing): without the key none does. Only a window that has ended refuses here: one that
    ends while the tool runs cuts the tool's timeout instead (container.capped). A closed engagement refuses on its
    chain's entry alone, so no file reopens it.
    """
    shut = audit.closed_entry(entries)
    if shut is not None:
        return audit.closed_refusal(str(call.get("engagement")), shut)
    if halted:
        return "engagement halted by kill switch before the call's commit"
    if halts_seen is not None:
        landed = [e for e in entries if e.get("kind") == "halt"][halts_seen:]
        if landed:
            return f"a halt landed at audit chain entry {landed[0]['seq']} after this call began, so it does not start; run it again"
    # The halt file refuses above. A halt the chain records and no resume answered stands without it too.
    unanswered = audit.standing(entries, public_key, verified_scope)
    if unanswered is not None:
        return unanswered
    if window_now is not None:
        end = credential.window_end(verified_scope)
        # scope.verify refuses such a scope (scope.time_problem). Should one come here all the same, no end is not read as no limit.
        if end is None and isinstance(verified_scope.get("window"), dict):
            return WINDOW_UNREAD
        if end is not None and window_now >= end:
            return f"the engagement window ended at {verified_scope['window']['end']} before the call's commit"
    signed = call.get("approval")
    if approval_now is not None and isinstance(signed, dict):
        try:
            expires = datetime.strptime(str(signed.get("expires")), approval.STAMP).replace(tzinfo=UTC)
        except ValueError:
            return "approval expiry is not a UTC timestamp"
        if approval_now > expires:
            return f"approval expired at {signed['expires']} before the call's commit; its nonce is unspent"
    return None


def check(
    entries: list[dict[str, Any]],
    call: dict[str, Any],
    *,
    nonce: str | None,
    ref: dict[str, Any] | None,
    verified_scope: dict[str, Any],
    expect_entry: int | None,
    halted: bool = False,
    halts_seen: int | None = None,
    window_now: datetime | None = None,
    approval_now: datetime | None = None,
    address: str | None = None,
    per_target: int = 1,
    budget: Deadline | None = None,
    burst: bool = False,
    net_relay: bool = False,
    public_key: Path | None = None,
) -> Verdict:
    """Whether a call may commit in this verified chain. Pure: it reads `entries` and what it is given, and writes nothing.

    `nonce` is the approval the call spends, or None; `ref` the plan and rank it claims, or None; `expect_entry`
    the plan record a batch approval was signed against, or None. `halted`, `halts_seen`, `window_now` and
    `approval_now` are read by the caller under the chain's lock (`last_moment`); left out, as the read-only check
    before the call's first container leaves them, they refuse nothing. `address` is the address the call's guard
    opened, which holds at most `per_target` open commits (`holders`); left out, no slot is counted. A race call's burst
    (`burst`, run.bursts) asks the slot as though `per_target` were 1, and its target name too (`burst_holders`), so it
    starts only while no other call of the engagement is open at its address or at its target name, in any run of this
    Knight home and under any `per_target`. An off-lab knight-net call
    (`net_relay`) asks one more slot, as though per_target were 1, over every open start that names a net relay
    (`relay_holders`), since the relay has one fixed port. `public_key` is the operator's, which a resume of a halt is held to. `budget` is the call's
    budget before its commit (`Deadline`), read last; one with nothing left refuses, as `infra_transient`.
    """
    late = last_moment(entries, call, verified_scope=verified_scope, halted=halted, halts_seen=halts_seen, window_now=window_now, approval_now=approval_now, public_key=public_key)
    if late is not None:
        return Verdict(late)
    if nonce is not None:
        spent = approval.spent_at(entries, nonce)
        if spent is not None:
            return Verdict(already_spent(nonce, spent))
    claim = None
    if ref is not None:
        reason, claim = decision.claim_check(entries, call, ref, verified_scope, expect_entry)
        if reason is not None:
            return Verdict(reason, claim_refused=True)
    # Knight's own scheduling, never the target's doing, so no run credential counts either slot's refusal (failure.counted).
    if address is not None and burst:
        held_by = burst_holders(entries, address, call.get("target"))
        if held_by:
            return Verdict(burst_busy(address, call.get("target"), held_by), failure_class=failure.INFRA_TRANSIENT)
    elif address is not None:
        held_by = holders(entries, address)
        if len(held_by) >= per_target:
            return Verdict(busy(address, held_by, per_target), failure_class=failure.INFRA_TRANSIENT)
    if net_relay:
        held_by = relay_holders(entries)
        if held_by:
            return Verdict(relay_busy(held_by), failure_class=failure.INFRA_TRANSIENT)
    if budget is not None and budget.left() <= 0:
        # Read last and under the lock, so a commit that waited on the lock past the budget's end is refused too, and
        # the commit is never later than the moment the hard deadline counts from.
        return Verdict(budget_spent(budget.seconds), failure_class=failure.INFRA_TRANSIENT)
    return Verdict(claim=claim)


def subject(call: dict[str, Any]) -> dict[str, Any]:
    """What a call is about, as its chain entries name it: its target, or, for a call of lane re or cluster-audit, the
    file it reads, by SHA-256, and no target."""
    if "target" in call:
        return {"target": call["target"]}
    return {"cluster_file": call["cluster_file"]} if "cluster_file" in call and "artifact" not in call else {"artifact": call["artifact"]}


def entry_data(
    call: dict[str, Any],
    *,
    daemon: dict[str, Any],
    plan: dict[str, Any] | None,
    address: str | None,
    claim: dict[str, Any] | None = None,
    spend: dict[str, Any] | None = None,
    call_id: str | None = None,
    deadline: datetime | None = None,
    anchor_admin: bool = False,
    anchor_sha256: str | None = None,
    source: dict[str, str | None] | None = None,
    change: dict[str, Any] | None = None,
    net_relay: dict[str, Any] | None = None,
    credential: bool | None = None,
    generation: str | None = None,
    key_ids: list[str] | None = None,
) -> dict[str, Any]:
    """The commit's `call_started` data. `claim` and `spend` are present only for a planned and an approved call.

    `plan` is the plan reference with the plan record's entry, filled under the lock, or None for a call off any
    plan; `spend` is the approval's `nonce`, its `batch` nonce or None, and the `signer`. `call_id` is the id
    run.execute minted for this attempt, which its `call` entry, its run record and its containers' names carry too.
    `deadline` is the call's hard deadline (`hard_deadline`), recorded in UTC as its containers' label carries it.
    `anchor_admin` is true when the root-owned anchor's admin mode was on as the call was checked (decision B10), and
    only then is it recorded, so each call that ran under the waiver says so and every other entry keeps its shape.
    `anchor_sha256` then names the exact anchor the waiver came from. `source`, when the backend handed one, is
    recorded as `{address, reason}`: the address the call's guard gives the tool as its daemon reports it, or null and
    the fixed words that say why there is none (container.Commit); a call handed none keeps the entry's older shape.
    `change` is the change log object of a call that can change data on its target (changelog.change), written only
    when given, so every other entry keeps its bytes. `net_relay` is an off-lab knight-net call's net relay, its `pid` and
    the time it `started`, by which a halt tells the relay from a later process given the same pid; written only when
    given, so a lab call's entry keeps its bytes. `credential` says whether a call carried a password or a tool key: true
    when it did, false for a tool that can carry one and did not, and None, written not at all, for any other tool,
    so its entry keeps its bytes. An off-lab route of any class waits while a call
    that carries one runs. `generation` is knight-net's Mac-side generation for a start on knight-net, written only
    when given, so an unanswered start blocks only the knight-net it ran on.
    `key_ids` are the key ids of the passwords a sign-in call hands its
    tool (accounts.key_ids), written only for one, so its tries are counted whether or not it ends (accounts.failed_in_a_row).
    """
    data: dict[str, Any] = {
        "call_id": call_id,
        "run_id": call["run_id"],
        "lane": call["lane"],
        "tool": call["tool"],
        "plan": plan,
        "daemon": daemon,
        **subject(call),
        "address": address,
    }
    if deadline is not None:
        data["deadline"] = deadline.astimezone(UTC).strftime(DEADLINE_FORMAT)
    if claim is not None:
        data["claim"] = claim
    if spend is not None:
        data["spend"] = spend
    if anchor_admin:
        data["anchor_admin"] = True
        data["anchor_sha256"] = anchor_sha256
    if source is not None:
        data["source"] = {"address": source.get("address"), "reason": source.get("reason")}
    if change is not None:
        data["change"] = change
    if net_relay is not None:
        data["net_relay"] = {"pid": net_relay.get("pid"), "started": net_relay.get("started")}
    if credential is not None:
        data["credential"] = credential
    if generation is not None:
        data["generation"] = generation
    # A cloud-audit call's chain names what it read and with which account, not only the provider's host; every other
    # entry keeps its bytes.
    if call.get("lane") == "cloud-audit":
        data["subject"] = call.get("subject")
        data["cloud_account"] = call.get("cloud_account")
    if key_ids is not None:
        data["credential_key_ids"] = key_ids
    return data
