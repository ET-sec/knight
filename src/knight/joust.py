"""The Joust's matcher (milestone M4): each step judged against what a host sensor saw, one verdict entry per step.

A step is a `call` entry that committed and whose tool started: `done`, or `failed` by an outcome only a tool that
ran can have. Its window, the commit-to-outcome window, runs from its `call_started` entry's time to its `call`
entry's time, both written by the chain's clock (audit._entry). A failure on Knight's side once the tool returned its
output, such as a parse that broke in its sandbox or a loot store that refused a secret, still leaves a step, since
its traffic had left the guard.

A call refused before its commit has no window; a start no outcome names, one knight reconcile closed as `abandoned`
once its process died, or one whose outcome says a container may still run (`unstopped`), has no end to its window
that its tool set; a call refused after its commit, failed before its tool started, or halted because the window
ended before its tool started, sent nothing; a call halted while its tool ran, or failed in a way that does not say
whether its tool started (docker run's own exit, say), may or may not have sent anything; a step whose call entry
records no source address its guard gave it, since that address could not be read or the call was recorded before the
field existed, could match no alert. None of these is judged, and `steps` lists each with a fixed reason. Nor is a
failed call of the emulate lane, whose step is the attack test and not the session that carries it, unless its entry
says the test ran on the host (`_test_ran`): a verdict would tell the client that the defender missed, or saw, a
technique nobody tried.

A sensor alert (a `parse.falco_json_v1` record) matches a step when its time is in the window, both ends inclusive,
its destination address is the step's address and its source address is the address the step's guard gave the tool,
each in the one spelling `addresses.canonical` gives. No command and no scope key sets a clock tolerance today:
`ingest` passes none, so `skew_seconds` is recorded as 0 in every verdict, the sensor's clock and Knight's must agree,
and an alert stamped outside a step's window is not matched to it (docs/engineering/known-gaps.md). Only `judge`, called directly,
takes a widening; a signed `joust.skew_seconds` is later work. An alert with either
address missing matches nothing. The most severe matched priority, the verdict's `highest_priority`, against the
threshold the signed scope names, makes the step `alerted` (at or above it) or `logged_silent` (below it); no match
makes it `invisible`. An alert whose time is in the window and whose source or destination address is missing or not
an address, such as one from a process or file rule, cannot be tied to any step: the verdict counts such alerts in
`unattributed`, with the most severe priority among them, so a verdict never hides that an alert fired during its
step. An alert in the window that names the step's address with another usable source address, or the step's source
address with another usable destination, does not match the step and is counted the same way in `one_address`: a
sensor behind address translation logs the step's own traffic so, and when steps ran at once against one target,
another step's own match is one too (see `shared`). Neither count changes the status.

An alert can match two steps: when two steps record one target address and one source address and their windows
overlap, an alert in the overlap matches both. Each verdict counts, in `shared`, its matched alerts that another judged
step of the same pull matched too, whether or not that step's verdict is written; a shared match still counts for both
steps and the status rule does not change, so `shared` says only that the attribution is not certain. It can be above 0
only when more than one call ran at once against one target (`knight run --per-target` above 1, or a knightd
submission's `per_target`): a guard's address is freed when its tool exits, before its step's window ends at its call
entry, and the container daemon may hand it to the next call's guard. At the default of one, the commit keeps two
windows on a target apart, save at one instant: since both ends of a window are inclusive, an alert stamped at the
microsecond one step's window ends and the next one's starts matches both.

Each pull first writes one `joust_pull` entry of its own (`record_pull`), whatever it goes on to judge: the file's
SHA-256, how many alerts it held, the times of its first and last alert dated at or before the pull's own time (of
its first and last alert when every one is dated after it), the threshold, the hash of the signed scope
the threshold came from (decision.scope_sha256), how many of its alerts came from a source address a call entry of the
chain records, how many are dated after the pull's own time (`future_alerts`), and how many name no usable source or
destination address, with the most severe priority among them (`unattributed`). `write` then appends one
`joust_verdict` entry per step, each naming that pull entry by its number, time, file hash and alert count, which its
check holds against the entry under the chain's lock. The entries hold fixed
words, whole numbers, canonical addresses, hashes and what the step's own chain entries already hold; no text from any
alert reaches them, since an alert's rule, output and tags are shaped by the traffic it saw. A newer verdict for a step
names the older one in `supersedes`, and nothing is edited. The planner and the advisor never read a pull or a verdict
(decision.NO_FACT lists both kinds), so the Joust cannot rank which steps went unseen for the next plan.

`ingest` judges every step a pull matched an alert to, and a step it matched none to only when the pull shows a sensor
watching the step's address: an alert whose destination is that address at or before the step's start, and one at or
after its outcome, from any source (`_watched`). A rotated, partial or aggregated file whose alerts do not name a step's
address on both sides of its window, or a file from one host's sensor that does not name another host's address, never
writes `invisible` for such a step; one whose host alerts on its own connections to another host does name it, and
can (docs/engineering/known-gaps.md). An alert dated after the pull's own time is on neither side: a sensor clock that runs
ahead, or a forged line, cannot stretch a file over a step, and the span the pull entry records counts none. A step
whose window lies outside the pull's span, from its first alert's time to its last, is listed as not judged under NOT_COVERED, and any other step with no match and no such
alerts under NOT_WATCHED; a file with no alert is refused. A pull never lowers a step's verdict: `write` compares
each verdict, under the chain's lock, with the newest of the older verdicts of its step found there that hold the
highest status among them, and one below it (`invisible` under `logged_silent` or `alerted`, `logged_silent` under
`alerted`, and, at an equal status, one quieter in any of these parts: a less severe highest priority, or as severe with fewer
matched alerts, or an `unattributed` or `one_address` count less severe, or as severe and smaller) is not written.
`shared` is not ordered. A matched alert is evidence of detection, and no alert in another file, from another sensor
or across a sensor's gap, is no evidence against it. Such a step is listed as not judged
(WOULD_LOWER), its older verdict stands, and the rest of the pull is still written. No verdict is written over an
older one whose status, highest priority, `matched` count, or `unattributed` or `one_address` count or priority this Knight cannot read,
as one a later Knight wrote may hold (UNREADABLE_OLDER). Nor is a verdict equal to its step's newest in status, highest priority, `matched`,
`shared`, `unattributed`, `one_address` and threshold (NO_CHANGE): the same alerts in other bytes, such as a sensor
file one line longer, say nothing new. A step that already holds a
verdict from the same file, by its hash, is not judged again (ALREADY_PULLED), whatever the scope or threshold: the
same file ingested twice writes a second pull entry and no second verdict, and a pull a failed write cut short is
finished by ingesting its file again. A pull whose entry counts no alert from a source address a call of the chain
used (`known_source_alerts` 0) judges no step: a sensor that sees the traffic only after address translation logs
another source address for every alert, so it cannot say a step went unseen. Every judged step is listed as not
judged (NO_KNOWN_SOURCE) and the pull entry stays. One alert from such an address is enough to judge the pull.

An alert with no usable address is evidence that something fired, whatever a pull's coverage. So a step whose newest
verdict is `invisible` gets a superseding `invisible` from any pull that holds such alerts inside its window, one that
does not cover or watch the step and one with no known source address alike, counting them in `unattributed`. It is
the one verdict a pull with no known source address writes: it sets no new status and only adds what fired, so one
louder than the step's newest verdict in neither count, as from a copy of a file pulled under another threshold, is
listed under NO_KNOWN_SOURCE and not written. When it
is louder than the step's newest verdict in its `unattributed` or `one_address` count, it keeps the louder of the two
of each, since such a pull cannot speak for a count it holds none of; so does an `invisible` from a pull that watches
the step, whose sensor may not see the alerts another counted (`_kept_aside`). It is still held by never-lowers and by ALREADY_PULLED, and a step with no verdict, or one `alerted` or `logged_silent`, gets
nothing from such a pull.

`knight joust ingest` (cli.py) reads one Falco output file, parses it through sandbox.parse (in a confined child on
macOS and Linux), seals its bytes and then
calls `ingest` with the threshold `alert_priority` takes from the signed scope. It is allowed while the engagement is
halted and after its signed window ends: it starts no tool and sends nothing, and a sensor's alerts arrive after the
work they describe. Only a closed engagement is refused, before the file is read or sealed. It verifies the scope as a
run verifies it, so the passkey
half of scope.verify may write its bookkeeping before a refusal; `knight joust show` lists `newest` and
`not_judged`, which adds each judged step no verdict names yet: under NO_KNOWN_SOURCE when the newest pull entered
after its call that covered its window had no known source address, and under NO_PULL otherwise, which includes a
step a pull showed unwatched (NOT_WATCHED in that pull's output), since a pull entry records no step's watch result.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from knight import addresses, audit, failure, parse

VERDICT = "joust_verdict"
PULL = "joust_pull"
# A pull entry's data, the one list of its keys.
PULL_FIELDS = ("file_sha256", "alerts_read", "first_alert", "last_alert", "threshold", "scope_sha256", "known_source_alerts", "future_alerts",
               "unattributed")
STATUSES = ("alerted", "logged_silent", "invisible")
# How a step's behaviour was produced: the real tool's own traffic, a behaviour made to look like it, or an emulation.
# Every runnable profile runs a real tool, so every verdict written today is `tool_signature`.
FIDELITIES = ("tool_signature", "behavior", "emulated")
FIDELITY = "tool_signature"

# Why a pull is refused: a sensor file with no alert covers no span of time.
NO_ALERTS = "the sensor file holds no alert, so it cannot speak for any step"
# Why a call is not judged, in fixed words.
NOT_COMMITTED = "refused before its commit, so it has no window"
NO_OUTCOME = "started with no outcome entry, so its window has no end"
UNSTOPPED = "its containers were not confirmed stopped, so its window has no end"
NO_ADDRESS = "its address is not an IP address, so no alert can match it"
NO_SOURCE = ("its call entry records no source address its guard gave it, since that address could not be read or the call was recorded"
             " before the field existed, so no alert can match it")
ABANDONED = "its process ended after its commit, so knight reconcile wrote its outcome and its window has no end its tool set"
# The status knight reconcile writes on the outcome of a call whose process died after its commit (reconcile.ABANDONED,
# held equal by a test). Such an entry names no address, and its time is reconcile's clock.
ABANDONED_STATUS = "abandoned"
NOT_COVERED = ("its window is not inside the span of this pull's alerts dated at or before the pull, from the first to the last, so this"
               " pull cannot speak for it")
NOT_WATCHED = ("no alert in this pull dated at or before the pull names its address as destination both at or before its start and at"
               " or after its outcome, so this pull cannot say its sensor was watching it")
WOULD_LOWER = "this pull would lower its verdict, and a pull never lowers one, so its older verdict stands"
UNREADABLE_OLDER = "an older verdict of it holds a status or a priority or count this Knight cannot read, so no verdict is written over it"
NO_CHANGE = "its verdict from this pull equals its newest one, so no entry is written"
# What a verdict is compared on with its step's newest one: equal in all of them, it says nothing new.
COMPARED = ("status", "highest_priority", "matched", "shared", "unattributed", "one_address", "threshold")
ALREADY_PULLED = "this file already judged it, so its verdict from this file stands"
NO_KNOWN_SOURCE = ("no alert in this pull names a source address this engagement's calls used, so its sensor may sit behind address"
                   " translation and the pull cannot speak for any step's status")
# Why a verdict's pull is refused, in fixed words.
NOT_A_PULL = "the pull is not a pull entry's number, time, file hash and alert count"
PULL_DISAGREES = "the verdict's pull does not name a pull entry of this chain that agrees with it"
# A step `steps` judges that no pull has written a verdict for yet, as `not_judged` lists it unless the newest pull
# entered after its call entry that covered its window had no known source address (NO_KNOWN_SOURCE). It stays true
# after a pull cut short by a failed write, and it is also the reason listed for a step whose pull did not show it
# watched: `ingest` prints NOT_WATCHED for that step, but the pull entry records no step's watch result to list later.
NO_PULL = "no pull has written a verdict for it yet"
TOOL_NEVER_STARTED = "its tool never started after its commit, so it sent nothing a sensor could see"
UNKNOWN_RUN = "it was halted, or failed in a way that does not say whether its tool started, after its commit, so whether it sent anything is not known"
# The lane whose step is an attack test run on the host. Its tool can start, open a session and fail before the test
# does, so its calls are held to `test_ran` too (run._failed_test_ran writes it).
EMULATE_LANE = "emulate"
TEST_NEVER_RAN = "its attack test never ran on the host, so there was nothing of its technique for a sensor to see"
TEST_NOT_SHOWN = ("its call failed and its entry does not say that its attack test ran on the host, so whether there was anything of its"
                  " technique for a sensor to see is not known")
# The reason a call fails when the in-image wrapper refused an input member before its tool started (run.WRAPPER_REFUSED,
# held equal by a test). It is the one failure of class `tool` whose tool never ran.
WRAPPER_REFUSED = "the in-image wrapper refused an input member before the tool started"
# The reason a call fails infra_fatal after its commit when container_argv is given no checked seccomp copy
# (container.SECCOMP_NO_COPY, held equal by a test). Its container was never built, so its tool never started; it is the
# one infra_fatal failure whose tool never ran. Only a stand-in backend reaches it; the shipped backend always passes
# the copy, so no call carries this reason today.
SECCOMP_NO_COPY = "a profile named a seccomp profile and the backend passed no checked copy of it, so the container never started"
# The failure classes a `failed` call written after its commit carries only once its tool ran: `tool`, the tool's own
# exit or Knight's timeout of it; `target_caused`, output the target shaped that the parser or the gate's own check
# refused; and `infra_fatal`, a parse of that output that failed on Knight's side (its sandbox, a record its parser's
# declaration does not allow, or the scrub's own detector fault, loot.ScrubFault). An `infra_transient` failure is
# docker run's own exit or a fault before the output came back, so it says nothing of whether the tool started; the one
# exception is LOOT_REFUSED below.
AFTER_TOOL = (failure.TOOL, failure.TARGET_CAUSED, failure.INFRA_FATAL)
# The cause and the words of a call halted because the engagement window ended once its commit was written and before
# its tool started (run.execute, credential.WINDOW_CLOSED, held equal by a test): its tool sent nothing.
WINDOW_CLOSED = "window_closed"
WINDOW_BEFORE_TOOL = re.compile(r"the engagement window ended at [^\n]+ before the tool started")
# How the reason of a call whose parsed output the loot store refused begins (run.execute, held equal by a test). It is
# `infra_transient`, Knight's own store, and it is written only once the tool returned its output.
LOOT_REFUSED = "the loot store refused a secret the output carried: "

# An open source intelligence (OSINT) lookup writes a call start too (osint.LANE, held equal by a test) and its outcome is an `osint_query` entry. It
# goes to a third-party source no lab sensor sees, so it is no step and is never listed.
LOOKUP_LANE, LOOKUP = "osint", "osint_query"
# A caldera-import call reads the event logs of an operation another team ran (profile.CALDERA_TOOL, held equal by a test). It tries no
# technique, so it is no step and is never listed, however it ends: a verdict on it would say that the defender missed, or saw, an attack
# nobody made with it.
LOG_IMPORT = ("emulate", "caldera-import")

TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The fields a verdict copies from its step, which `write` checks against the chain under its lock.
STEP_FIELDS = ("call_id", "run_id", "call_entry", "start_entry", "target", "address", "source_address", "attack_ids")
# What a call not judged is listed by, beside its reason.
UNJUDGED_FIELDS = ("call_entry", "start_entry", "call_id", "run_id", "target")


class JoustError(Exception):
    """A verdict could not be judged or written, in fixed words."""


# The parser that reads a Falco output file (parse.py), run through sandbox.parse by `knight joust ingest`: in a confined
# child on macOS and Linux. A verdict does not record which.
PARSER = "falco_json_v1"
NO_THRESHOLD = "the signed scope names no joust.alert_priority, so no alert threshold is set; Knight never guesses one"


def alert_priority(verified_scope: dict[str, Any]) -> str:
    """The alert threshold the verified scope signs under `joust.alert_priority`, or JoustError when it names none."""
    auth = verified_scope.get("authorization")
    if not isinstance(auth, dict) or auth.get("signature_verified") is not True:
        raise JoustError("the scope's signature was not verified")
    block = verified_scope.get("joust")
    value = block.get("alert_priority") if isinstance(block, dict) else None
    if value is None:
        raise JoustError(NO_THRESHOLD)
    _rank(value, "the scope's joust.alert_priority")
    return str(value)


def newest(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The newest verdict entry of each step in a verified chain, in the order of the steps' call entries."""
    latest: dict[int, dict[str, Any]] = {}
    for e in entries:
        data = e.get("data")
        if e.get("kind") == VERDICT and isinstance(data, dict) and type(data.get("call_entry")) is int:
            latest[data["call_entry"]] = e
    return [latest[seq] for seq in sorted(latest)]


def not_judged(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every call of a verified chain with no verdict to show, in chain order: the calls `steps` does not judge, with
    their reasons, and each step it judges that no verdict entry names yet. Such a step is listed under NO_KNOWN_SOURCE
    when the newest pull entry entered after its call entry whose span holds its window counts no alert from a known
    source address, since that pull judged nothing (`ingest`), and under NO_PULL otherwise, as is a step a pull did not
    show watched, since a pull entry records no step's watch result. A pull entered before a call entry never read
    that call, so it gives no reason for it."""
    judged, unjudged = steps(entries)
    held = {e["data"]["call_entry"] for e in newest(entries)}
    # Each pull entry's number and span, and whether it counts no alert from a known source address, in chain order.
    pulls = [(e.get("seq"), span, e["data"].get("known_source_alerts")) for e in entries if e.get("kind") == PULL and isinstance(e.get("data"), dict)
             for span in (_span_of(e),) if span is not None]
    for step in judged:
        if step["call_entry"] in held:
            continue
        start, end = _time(step["start"], "the step's start"), _time(step["end"], "the step's outcome")
        # The newest pull that covers the step gives its reason, so a later pull that knew a source address replaces an
        # older blind one's.
        covering = [known for seq, (first, last), known in pulls if type(seq) is int and seq > step["call_entry"] and first <= start and end <= last]
        blind = bool(covering) and type(covering[-1]) is int and covering[-1] == 0
        unjudged.append(_row(step, NO_KNOWN_SOURCE if blind else NO_PULL))
    return sorted(unjudged, key=lambda row: row["call_entry"] if row["call_entry"] is not None else row["start_entry"])


def _span_of(pull: dict[str, Any]) -> tuple[datetime, datetime] | None:
    """The span a pull entry records, from its first alert's time to its last, counting none dated after the pull when
    any is not (`record_pull`), or None when it holds no two such times."""
    try:
        return _time(pull["data"].get("first_alert"), "a pull's first alert"), _time(pull["data"].get("last_alert"), "a pull's last alert")
    except JoustError:
        return None


def ingest(engagement: str, alerts: list[dict[str, Any]], threshold: str, file_sha256: str,
           scope_sha256: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Write the pull's own entry, then judge the steps of the engagement's verified chain that the pull can speak for,
    and write one verdict per step.

    An alert the pull matched to a step is a detection whatever else the file holds, so a step with a match is judged.
    A step with no match is judged only when the pull shows a sensor watching its address (`_watched`): an alert whose
    destination is the step's address at or before its start and one at or after its outcome, counting no alert the
    pull entry counts in `future_alerts`. A step whose window does not lie inside the span, from the first to the last
    of those alerts, both ends inclusive, as the pull entry records it, is listed as not judged under NOT_COVERED, and any other step
    with no match and no such alerts under NOT_WATCHED. A pull with no alert is refused (NO_ALERTS). A pull whose entry
    counts no alert from a source address a call of the chain used judges no step: every judged step is listed under
    NO_KNOWN_SOURCE, and its pull entry stays. Whatever the coverage and the known sources, a step whose newest verdict
    is `invisible` and whose window holds alerts with no usable address is judged, so its `invisible` counts them. An
    `invisible` verdict over such a step that is louder in its `unattributed` or `one_address` count keeps the louder
    of each count from the step's newest verdict (`_kept_aside`).
    Whether a judged step's verdict is written is
    decided by `write` under the chain's lock: a step that holds a verdict from this file already is listed under
    ALREADY_PULLED, one with an older verdict this Knight cannot read under UNREADABLE_OLDER, one whose verdict
    would lower the step's highest older verdict under WOULD_LOWER, and one whose verdict equals its newest under
    NO_CHANGE.

    Each alert's time, priority and two addresses are parsed once (`prepare`), before any step is judged, so the
    parsing cost does not grow with the number of steps; matching still compares each step's window with every alert,
    and each verdict's check reads the chain's steps again under the lock. Once every judged step is matched,
    each verdict's `shared` counts its matched alerts that another judged step matched too (`_shared`), over every
    judged step whether or not its verdict is written.

    Returns the verdict entries written, the calls not judged, in chain order, and the pull entry. `file_sha256` names
    the file the alerts came from and `scope_sha256` the signed scope the threshold came from.
    """
    read = prepare(_pulled(alerts))
    pull = record_pull(engagement, read, threshold, file_sha256, scope_sha256)
    # The alerts dated at or before the pull's own time, the only ones that can show a sensor watching a step, and the
    # span the pull entry records over them, or over every alert when each is dated after it.
    seen = _seen(read, pull["data"]["future_alerts"])
    first, last = min(alert.at for alert in seen or read), max(alert.at for alert in seen or read)
    entries = audit.entries(engagement)
    judged, unjudged = steps(entries)
    # A sensor that saw none of the calls by the source address their guards gave them, one behind address translation
    # say, cannot say a step went unseen, and its pull entry stays.
    known = pull["data"]["known_source_alerts"] > 0
    # The steps whose newest verdict is `invisible`. An alert with no usable address in such a step's window is
    # evidence whatever this pull's coverage, so it is added to the step; `write` holds it.
    plain = {e["data"]["call_entry"]: e["data"] for e in newest(entries) if e["data"].get("status") == "invisible"}
    verdicts = []
    # Every judged step's matches, by the alerts' places in the pull, so a match two steps made is seen in both.
    matches = [_matches(step, read) for step in judged]
    for step, verdict in zip(judged, _shared([_judged(step, read, threshold) for step in judged], matches), strict=True):
        start, end = _time(step["start"], "the step's start"), _time(step["end"], "the step's outcome")
        if known and (verdict["matched"] > 0 or _watched(step["address"], start, end, seen)):
            verdicts.append(_kept_aside(verdict, plain[step["call_entry"]]) if step["call_entry"] in plain else verdict)
        elif verdict["unattributed"]["count"] > 0 and step["call_entry"] in plain:
            verdicts.append(_kept_aside(verdict, plain[step["call_entry"]]))
        else:
            unjudged.append(_row(step, NO_KNOWN_SOURCE if not known else NOT_COVERED if start < first or last < end else NOT_WATCHED))
    written, kept = write(engagement, verdicts, pull)
    unjudged.extend(kept)
    unjudged.sort(key=lambda row: row["call_entry"] if row["call_entry"] is not None else row["start_entry"])
    return written, unjudged, pull


def _kept_aside(verdict: dict[str, Any], older: dict[str, Any]) -> dict[str, Any]:
    """An `invisible` verdict over a step whose newest verdict, `older`, is `invisible` too, louder (`_loud`) than it in
    its `unattributed` or `one_address` count, with the louder of the two of each. A pull that adds a louder alert in
    one count may hold none of the other, from a sensor that cannot see it, and never-lowers would refuse what it adds
    over a quieter one (for a blind pull's `one_address`, for either
    count and any pull). A verdict of another status, or louder in neither count, is returned as it is, so never-lowers
    still holds it. An older count `_tally` cannot read is left for `write`."""
    keys = ("unattributed", "one_address")
    if verdict["status"] != "invisible" or not any(_loud(verdict, key) < _loud(older, key) for key in keys):
        return verdict
    try:
        return {**verdict, **{key: _tally(older, key) if _loud(older, key) < _loud(verdict, key) else verdict[key] for key in keys}}
    except JoustError:
        return verdict


def record_pull(engagement: str, read: list[Alert], threshold: str, file_sha256: str, scope_sha256: str) -> dict[str, Any]:
    """Append the pull's own `joust_pull` entry, before any verdict, whatever the pull goes on to judge, and return it.

    Its data holds exactly PULL_FIELDS. `known_source_alerts` counts the alerts whose source address is one a `call`
    entry of the chain records as its guard's source address; `future_alerts` counts the alerts dated after the time
    the chain's clock gives under the lock, which the entry's own time, the pull's time, is at or after. `first_alert`
    and `last_alert` are the times of the first and last alert dated at or before that clock reading, so an alert dated
    after the pull extends no span, or of the first and last alert when every one is dated after it. All four are set
    under the chain's lock, and a closed engagement takes no pull. `unattributed` counts, over the whole file,
    the alerts whose source or destination address is missing or not an address, with the most severe priority
    among them, in the shape a verdict's `unattributed` has.
    """
    _rank(threshold, "the alert threshold")
    if not isinstance(file_sha256, str) or SHA256.fullmatch(file_sha256) is None:
        raise JoustError("the pull's file hash is not a SHA-256")
    if not isinstance(scope_sha256, str) or SHA256.fullmatch(scope_sha256) is None:
        raise JoustError("the pull's scope hash is not a SHA-256")
    if not isinstance(read, list) or not read or not all(isinstance(alert, Alert) for alert in read):
        raise JoustError(NO_ALERTS)
    data: dict[str, Any] = {
        "file_sha256": file_sha256,
        "alerts_read": len(read),
        "first_alert": None,
        "last_alert": None,
        "threshold": threshold,
        "scope_sha256": scope_sha256,
        "known_source_alerts": None,
        "future_alerts": None,
        "unattributed": _counted([alert.rank for alert in read if alert.source is None or alert.dest is None]),
    }

    def fill(entries: list[dict[str, Any]]) -> str | None:
        known = {_address(e["data"].get("source_address")) for e in entries if e.get("kind") == "call" and isinstance(e.get("data"), dict)}
        known.discard(None)
        data["known_source_alerts"] = sum(1 for alert in read if alert.source in known)
        # Read from the clock audit.append writes the entry's time with, after this check, so an alert dated between
        # the two counts as future: the side on which fewer steps are shown watched.
        now = _time(audit._now(), "the chain's clock")
        data["future_alerts"] = sum(1 for alert in read if alert.at > now)
        held = [alert.at for alert in read if alert.at <= now] or [alert.at for alert in read]
        data["first_alert"], data["last_alert"] = _stamp(min(held)), _stamp(max(held))
        return None

    return audit.append(engagement, PULL, data, check=audit.not_closed(engagement, fill))


def _seen(read: list[Alert], future: int) -> list[Alert]:
    """The pull's alerts dated at or before its own time: all but the `future` latest, as `record_pull` counted them.
    Every alert later than one it counted is counted too, and alerts of one time are counted alike, so these are the
    ones it did not count."""
    return sorted(read, key=lambda alert: alert.at)[:len(read) - future]


def _watched(address: str, start: datetime, end: datetime, seen: list[Alert]) -> bool:
    """Whether the alerts `seen` show a sensor watching `address` over a window from `start` to `end`: one whose
    destination is the address at or before the start, and one at or after the end, each from any source."""
    on = [alert.at for alert in seen if alert.dest == address]
    return any(at <= start for at in on) and any(end <= at for at in on)


def _stamp(at: datetime) -> str:
    """A time in the chain's own form (TIME), each field written with its own width, as parse._falco_time writes one.
    strftime is not used: on Linux, the Python before 3.14 that CI runs writes a year below 1000 with no leading zeros."""
    return f"{at.year:04d}-{at.month:02d}-{at.day:02d}T{at.hour:02d}:{at.minute:02d}:{at.second:02d}.{at.microsecond:06d}Z"


def _row(step: dict[str, Any], reason: str) -> dict[str, Any]:
    """A judged step, or a verdict built from one, as the calls not judged list it."""
    return {**{name: step[name] for name in UNJUDGED_FIELDS}, "reason": reason}


def _unreadable(older: dict[str, Any]) -> bool:
    """Whether an older verdict's data holds a status, a highest priority, a `matched` count, or an `unattributed` or
    `one_address` count or priority, this Knight cannot read: a count must be a whole number of 0 or more, and a
    priority none or one Falco names. A verdict from before `unattributed` or `one_address` existed holds none of it,
    which reads as no such alert counted."""
    matched = older.get("matched")
    return (older.get("status") not in STATUSES or not _named(older.get("highest_priority")) or type(matched) is not int or matched < 0
            or not all(counted is None or (isinstance(counted, dict) and type(counted.get("count")) is int and counted["count"] >= 0
                                           and _named(counted.get("highest_priority")))
                       for counted in (older.get("unattributed"), older.get("one_address"))))


def _named(priority: Any) -> bool:
    """Whether a priority is none or one Falco names."""
    return priority is None or (isinstance(priority, str) and priority in parse.FALCO_RANK)


def _highest(older: list[dict[str, Any]]) -> dict[str, Any]:
    """The data of the newest of a step's older verdicts that hold the highest status among them, each one readable."""
    return min(reversed([e["data"] for e in older]), key=lambda data: STATUSES.index(data["status"]))


def _lowers(data: dict[str, Any], older: dict[str, Any]) -> bool:
    """Whether the verdict `data` is below the older verdict's data, which `_unreadable` passed: its status is
    lower, in the order of STATUSES, or the status is equal and any part of its detail is quieter: a less severe
    highest priority, or as severe with fewer matched alerts, or an `unattributed` or `one_address` count that is less
    severe, or as severe and smaller. `shared` is not ordered: it says only that another step matched the same alert."""
    status = older["status"]
    if data["status"] != status:
        return STATUSES.index(data["status"]) > STATUSES.index(status)
    # A verdict quieter in any part would take away what a reader saw, even beside a louder part (so too for two
    # `invisible` verdicts' alerts with no usable address). So is a cut file's one match of the priority three matched
    # before. An older match count this Knight cannot read never reaches here: `write` lists it under UNREADABLE_OLDER.
    def matched(verdict: dict[str, Any]) -> tuple[int, int]:
        return _severity(verdict.get("highest_priority")), -verdict["matched"]

    return matched(data) > matched(older) or any(_loud(data, key) > _loud(older, key) for key in ("unattributed", "one_address"))


def _severity(priority: Any) -> int:
    """A priority's rank: one past the least severe for none, and one before the most severe for a value no Falco
    priority names, so no verdict of an equal status passes an older one this Knight cannot rank."""
    if priority is None:
        return len(parse.FALCO_PRIORITIES)
    return parse.FALCO_RANK[priority] if isinstance(priority, str) and priority in parse.FALCO_RANK else -1


def _loud(data: dict[str, Any], key: str) -> tuple[int, int]:
    """How loud a verdict's count under `key` is, as a pair that sorts the louder first: the `_severity` of its most
    severe priority, and its count negated. A verdict from before the key existed counts none, and a count this Knight
    cannot read sorts before every other."""
    counted = data.get(key)
    if counted is None:
        return len(parse.FALCO_PRIORITIES), 0
    count = counted.get("count") if isinstance(counted, dict) else None
    if type(count) is not int:
        return -1, 0
    return _severity(counted.get("highest_priority")), -count


def span(alerts: list[dict[str, Any]]) -> tuple[datetime, datetime]:
    """The span a pull speaks for: its first alert's time and its last, both inclusive. A pull with no alert is refused."""
    times = _times(_pulled(alerts))
    return min(times), max(times)


def _pulled(alerts: Any) -> list[dict[str, Any]]:
    """A pull's alerts, refused (NO_ALERTS) when they are not a list or hold no alert."""
    if not isinstance(alerts, list) or not alerts:
        raise JoustError(NO_ALERTS)
    return alerts


def _times(alerts: list[dict[str, Any]]) -> list[datetime]:
    times = []
    for alert in alerts:
        if not isinstance(alert, dict):
            raise JoustError("a sensor alert is not a record")
        times.append(_time(alert.get("time"), "a sensor alert's time"))
    return times


class Alert(NamedTuple):
    """One sensor alert as the matcher reads it: its time, its priority's rank, and its source and destination
    addresses in their one spelling, each None when it is missing or not an address (`_address`)."""

    at: datetime
    rank: int
    source: str | None
    dest: str | None


def prepare(alerts: list[dict[str, Any]]) -> list[Alert]:
    """Each alert read once, in the order given. Every alert's time is read before any priority, as `span` reads them,
    and a bad alert is refused in the words `judge` uses."""
    times = _times(alerts)
    return [Alert(at, _rank(alert.get("priority"), "a sensor alert's priority"), _address(alert.get("source_ip")), _address(alert.get("dest_ip")))
            for at, alert in zip(times, alerts, strict=True)]


def _same(a: Any, b: Any) -> bool:
    """Equal as JSON, so true is not 1."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _address(value: Any) -> str | None:
    """An IP address in its one spelling, or None for anything else, a zone included."""
    if not isinstance(value, str) or len(value) > parse.FALCO_MAX_ADDRESS:
        return None
    try:
        ipaddress.ip_address(value)
        return addresses.canonical(value)
    except (ValueError, addresses.AddressError):
        return None


def _time(value: Any, what: str) -> datetime:
    if not isinstance(value, str) or TIME.fullmatch(value) is None:
        raise JoustError(f"{what} is not a UTC time")
    try:
        return datetime.strptime(value, TIME_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise JoustError(f"{what} is not a UTC time") from None


def _attack_ids(value: Any) -> list[str] | None:
    return list(value) if isinstance(value, list) and all(isinstance(v, str) for v in value) else None


def _unjudged(call: dict[str, Any] | None, start: dict[str, Any] | None, reason: str) -> dict[str, Any]:
    named = (call or start or {}).get("data")
    data = named if isinstance(named, dict) else {}
    return {"call_entry": call["seq"] if call is not None else None, "start_entry": start["seq"] if start is not None else None,
            "call_id": data.get("call_id"), "run_id": data.get("run_id"), "target": data.get("target"),
            # A call on a binary has no target: its hash names it. Every other row keeps its fields.
            **({"artifact": data["artifact"]} if data.get("target") is None and data.get("artifact") is not None else {}), "reason": reason}


def steps(entries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The judged steps of a verified chain, and the calls not judged with why, each in chain order.

    `entries` must come from a verified read (audit.entries). A step holds its call's ids and target, its two chain
    entries, its canonical address and source address, its ATT&CK ids as the call entry has them, and the window's
    `start` and `end`. Each call not judged holds its ids, target (or, on a binary, its hash as
    `artifact`), entries and a fixed reason. An OSINT lookup is neither, and so is an import of another team's log (LOG_IMPORT).
    """
    starts: dict[int, dict[str, Any]] = {}
    for e in entries:
        data = e.get("data")
        if e.get("kind") == audit.CALL_STARTED and type(e.get("seq")) is int and not (isinstance(data, dict) and (data.get("lane") == LOOKUP_LANE or _reads_a_log(data))):
            starts[e["seq"]] = e
        elif e.get("kind") == LOOKUP and isinstance(data, dict) and type(data.get("start_entry")) is int:
            starts.pop(data["start_entry"], None)
    judged: list[dict[str, Any]] = []
    unjudged: list[tuple[int, dict[str, Any]]] = []
    for e in entries:
        data = e.get("data")
        if e.get("kind") != "call" or not isinstance(data, dict) or type(e.get("seq")) is not int or _reads_a_log(data):
            continue
        start = starts.pop(data["start_entry"], None) if type(data.get("start_entry")) is int else None
        if start is None:
            unjudged.append((e["seq"], _unjudged(e, None, NOT_COMMITTED)))
            continue
        if data.get("status") == ABANDONED_STATUS:
            unjudged.append((e["seq"], _unjudged(e, start, ABANDONED)))
            continue
        if data.get("unstopped") is True:
            unjudged.append((e["seq"], _unjudged(e, start, UNSTOPPED)))
            continue
        ran = _ran(data)
        if ran is not True:
            unjudged.append((e["seq"], _unjudged(e, start, TOOL_NEVER_STARTED if ran is False else UNKNOWN_RUN)))
            continue
        tested = _test_ran(data)
        if tested is not True:
            unjudged.append((e["seq"], _unjudged(e, start, TEST_NEVER_RAN if tested is False else TEST_NOT_SHOWN)))
            continue
        address, source = _address(data.get("resolved_address")), _address(data.get("source_address"))
        if address is None or source is None:
            unjudged.append((e["seq"], _unjudged(e, start, NO_ADDRESS if address is None else NO_SOURCE)))
            continue
        judged.append({
            "call_id": data.get("call_id"), "run_id": data.get("run_id"), "call_entry": e["seq"], "start_entry": start["seq"],
            "target": data.get("target"), "address": address, "source_address": source, "attack_ids": _attack_ids(data.get("attack_ids")),
            "start": start.get("time"), "end": e.get("time"),
        })
    unjudged.extend((seq, _unjudged(None, start, NO_OUTCOME)) for seq, start in starts.items())
    return judged, [row for _, row in sorted(unjudged, key=lambda pair: pair[0])]


def _reads_a_log(data: dict[str, Any]) -> bool:
    """Whether an entry's call is an import of another team's log (LOG_IMPORT)."""
    return (data.get("lane"), data.get("tool")) == LOG_IMPORT


def _ran(data: dict[str, Any]) -> bool | None:
    """Whether a committed call's tool started: True, False, or None where its outcome does not say.

    It started for `done`; for `failed` of a class only a started tool gives (AFTER_TOOL); for the loot store's refusal
    of its parsed output (LOOT_REFUSED); and for a replay whose tool wrote another request, the one `failed` call with
    no class, which names the output it stored. It never started for `refused` after the commit (a halt or a stop that
    landed after it), for the wrapper's input refusal, for container_argv's refusal of a profile that names a seccomp
    profile when no checked copy was passed (SECCOMP_NO_COPY, an infra_fatal after the commit whose container was never
    built), and for a halt because the window ended before the tool started (WINDOW_BEFORE_TOOL). A halt while the tool ran, docker run's own exit and any other `infra_transient` failure, and
    any other status, leave it unknown.
    """
    status, reasons, cls = data.get("status"), data.get("reasons"), data.get("failure_class")
    if status == "refused" or (status == "failed" and reasons in ([WRAPPER_REFUSED], [SECCOMP_NO_COPY])):
        return False
    if status == "halted" and data.get("cause") == WINDOW_CLOSED and _one_reason(reasons, WINDOW_BEFORE_TOOL.fullmatch):
        return False
    if status == "done" or (status == "failed" and cls in AFTER_TOOL):
        return True
    if status == "failed" and cls == failure.INFRA_TRANSIENT and _one_reason(reasons, lambda r: r.startswith(LOOT_REFUSED)):
        return True
    if status == "failed" and cls is None and isinstance(data.get("replay_of"), dict) and _sha256(data.get("evidence_sha256")):
        return True
    return None


def _test_ran(data: dict[str, Any]) -> bool | None:
    """Whether the attack test of a call whose tool started ran on the host: True, False, or None where its entry does
    not say. Every call outside the emulate lane is its own step, so True. A `done` emulate call holds the row of its
    test with exit code 0 (parse.atomic_check), so True; a failed one is what its entry's `test_ran` says, true or
    false, and None for one that holds no such word."""
    if data.get("lane") != EMULATE_LANE or data.get("status") == "done":
        return True
    said = data.get("test_ran")
    return said if isinstance(said, bool) else None


def _one_reason(reasons: Any, test: Any) -> bool:
    return isinstance(reasons, list) and len(reasons) == 1 and isinstance(reasons[0], str) and bool(test(reasons[0]))


def _sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _rank(priority: Any, what: str) -> int:
    if not isinstance(priority, str) or priority not in parse.FALCO_RANK:
        raise JoustError(f"{what} is not a Falco priority name")
    return parse.FALCO_RANK[priority]


def _skew(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise JoustError("the window skew is not a whole number of seconds at or above 0")
    return value


def judge(step: dict[str, Any], alerts: list[dict[str, Any]], threshold: str, skew_seconds: int = 0) -> dict[str, Any]:
    """One step's verdict from a pull's alerts: pure, it reads no clock and no file.

    `threshold` is a Falco priority name, from the signed scope; `skew_seconds` widens the window at both ends, but no
    command and no scope key sets a clock tolerance today: `ingest` passes none, so `skew_seconds` is recorded as 0 in
    every verdict it writes. The
    alerts in the window whose source or destination address is not usable are counted in `unattributed`, with the
    most severe priority among them, and those that name the step's address with another usable source, or its source
    with another usable destination, in `one_address`; they do not match this step, though one may be another step's
    match when steps ran at once against one target, and they leave the status as the matched alerts make it. One step judged alone has no other step to share a match with, so `shared` is 0; `ingest` counts it over a
    pull's steps.
    """
    return _judged(step, prepare(alerts), threshold, skew_seconds)


def _window(step: dict[str, Any], skew_seconds: int = 0) -> tuple[datetime, datetime]:
    """A step's window, both ends inclusive, widened by `skew_seconds` on each side."""
    skew = timedelta(seconds=_skew(skew_seconds))
    return _time(step["start"], "the step's start") - skew, _time(step["end"], "the step's outcome") + skew


def _matches(step: dict[str, Any], alerts: list[Alert], skew_seconds: int = 0) -> set[int]:
    """The places in `alerts` of the alerts that match the step, as `judge` matches them."""
    first, last = _window(step, skew_seconds)
    return {n for n, alert in enumerate(alerts)
            if first <= alert.at <= last and alert.dest == step["address"] and alert.source == step["source_address"]}


def _shared(verdicts: list[dict[str, Any]], matches: list[set[int]]) -> list[dict[str, Any]]:
    """Each verdict with `shared` set to how many of its matched alerts another of the steps matched too.

    `matches` holds each verdict's step's matches (`_matches`), in the same order, for every judged step of the pull."""
    counted: dict[int, int] = {}
    for found in matches:
        for n in found:
            counted[n] = counted.get(n, 0) + 1
    return [{**verdict, "shared": sum(1 for n in found if counted[n] > 1)} for verdict, found in zip(verdicts, matches, strict=True)]


def _judged(step: dict[str, Any], alerts: list[Alert], threshold: str, skew_seconds: int = 0) -> dict[str, Any]:
    """`judge` over alerts `prepare` has read. One step judged alone shares no match, so its `shared` is 0."""
    limit = _rank(threshold, "the alert threshold")
    first, last = _window(step, skew_seconds)
    during = [alert for alert in alerts if first <= alert.at <= last]
    matched = [alert.rank for alert in during if alert.dest == step["address"] and alert.source == step["source_address"]]
    # An alert in the window that names no usable address matches no step; it is counted apart, never in the status.
    unattributed = [alert.rank for alert in during if alert.source is None or alert.dest is None]
    # So is one that names the step's address with another usable source, or its source with another usable
    # destination, as a sensor behind address translation logs the step's own traffic, or as
    # another step's own match reads beside this one when steps ran at once against one target.
    one_address = [alert.rank for alert in during if alert.source is not None and alert.dest is not None
                   and (alert.dest == step["address"]) != (alert.source == step["source_address"])]
    highest = min(matched) if matched else None
    status = "invisible" if highest is None else "alerted" if highest <= limit else "logged_silent"
    return {
        **{name: step[name] for name in STEP_FIELDS},
        "status": status,
        "fidelity": FIDELITY,
        "threshold": threshold,
        "highest_priority": None if highest is None else parse.FALCO_PRIORITIES[highest],
        "matched": len(matched),
        "shared": 0,
        "unattributed": _counted(unattributed),
        "one_address": _counted(one_address),
        "window": {"start": step["start"], "end": step["end"], "skew_seconds": skew_seconds},
    }


def _counted(ranks: list[int]) -> dict[str, Any]:
    """How many alerts there are with these priority ranks, and the most severe of them, or None when there are none."""
    return {"count": len(ranks), "highest_priority": parse.FALCO_PRIORITIES[min(ranks)] if ranks else None}


def _pull(pull: Any) -> dict[str, Any]:
    """What a verdict names of its pull entry: the entry's number and time, and the file hash and alert count it holds."""
    data = pull.get("data") if isinstance(pull, dict) else None
    if (not isinstance(pull, dict) or type(pull.get("seq")) is not int or pull["seq"] < 0 or not isinstance(pull.get("time"), str)
            or TIME.fullmatch(pull["time"]) is None or not isinstance(data, dict) or not isinstance(data.get("file_sha256"), str)
            or SHA256.fullmatch(data["file_sha256"]) is None or type(data.get("alerts_read")) is not int or data["alerts_read"] < 0):
        raise JoustError(NOT_A_PULL)
    return {"entry": pull["seq"], "time": pull["time"], "file_sha256": data["file_sha256"], "alerts_read": data["alerts_read"]}


def _agrees(entries: list[dict[str, Any]], named: dict[str, Any], threshold: Any) -> bool:
    """Whether the chain's entry at `named["entry"]` is a pull entry with the time, file hash, alert count and threshold
    the verdict gives it."""
    seq = named["entry"]
    entry = entries[seq] if seq < len(entries) else None
    data = entry.get("data") if isinstance(entry, dict) else None
    return (isinstance(entry, dict) and entry.get("seq") == seq and entry.get("kind") == PULL and isinstance(data, dict)
            and _same([entry.get("time"), data.get("file_sha256"), data.get("alerts_read"), data.get("threshold")],
                      [named["time"], named["file_sha256"], named["alerts_read"], threshold]))


def _data(verdict: dict[str, Any]) -> dict[str, Any]:
    """The verdict entry's data, the one definition of its shape, built key by key from the verdict; `write` fills the pull."""
    if not isinstance(verdict, dict) or not set(STEP_FIELDS) <= set(verdict):
        raise JoustError("a verdict is not a judged step")
    if verdict.get("fidelity") not in FIDELITIES:
        raise JoustError("a verdict's fidelity is not one Knight names")
    limit = _rank(verdict.get("threshold"), "a verdict's threshold")
    matched, highest, status = verdict.get("matched"), verdict.get("highest_priority"), verdict.get("status")
    if type(matched) is not int or matched < 0 or status not in STATUSES:
        raise JoustError("a verdict's status or match count is not one Knight writes")
    if (matched == 0) != (highest is None) or (matched == 0) != (status == "invisible"):
        raise JoustError("a verdict's status, highest priority and match count disagree")
    if highest is not None and (_rank(highest, "a verdict's highest priority") <= limit) != (status == "alerted"):
        raise JoustError("a verdict's status, highest priority and match count disagree")
    shared = verdict.get("shared")
    if type(shared) is not int or not 0 <= shared <= matched:
        raise JoustError("a verdict's shared count is not a whole number from 0 to its match count")
    unattributed, one_address = _tally(verdict, "unattributed"), _tally(verdict, "one_address")
    window = verdict.get("window")
    if not isinstance(window, dict) or set(window) != {"start", "end", "skew_seconds"}:
        raise JoustError("a verdict's window is not a start, an end and a skew")
    return {
        **{name: verdict[name] for name in STEP_FIELDS},
        "status": status,
        "fidelity": verdict["fidelity"],
        "threshold": verdict["threshold"],
        "highest_priority": highest,
        "matched": matched,
        "shared": shared,
        "unattributed": unattributed,
        "one_address": one_address,
        "window": {"start": window["start"], "end": window["end"], "skew_seconds": _skew(window["skew_seconds"])},
        "pull": None,
        "supersedes": None,
    }


def _tally(verdict: dict[str, Any], key: str) -> dict[str, Any]:
    """A verdict's count of alerts under `key` and the most severe priority among them, checked as `_counted` writes it."""
    counted = verdict.get(key)
    if not isinstance(counted, dict) or set(counted) != {"count", "highest_priority"}:
        raise JoustError(f"a verdict's {key} alerts are not a count and a priority")
    count, among = counted["count"], counted["highest_priority"]
    if type(count) is not int or count < 0 or (count == 0) != (among is None):
        raise JoustError(f"a verdict's {key} count and highest priority disagree")
    if among is not None:
        _rank(among, f"a verdict's {key} highest priority")
    return {"count": count, "highest_priority": among}


def write(engagement: str, verdicts: list[dict[str, Any]], pull: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Append one `joust_verdict` entry per verdict whose step no verdict from the same file holds yet and that neither
    lowers its step's nor equals its newest, each checked under the chain's lock.

    `pull` is the pull's own entry, as `record_pull` returns it; each verdict's `pull` names it by its number and time,
    the file's SHA-256 and how many alerts it held. Under the lock each verdict must name a judged step of the chain with
    every step field and its window as the chain gives them, so a verdict cannot be written for another call, and its
    pull must be a `joust_pull` entry of the chain with that time, hash and count and the verdict's own threshold
    (PULL_DISAGREES), that counts at least one alert from a known source address (NO_KNOWN_SOURCE), save for an
    `invisible` verdict that counts alerts with no usable address over a step whose newest older verdict is `invisible`
    and that is louder than that verdict in its `unattributed` or `one_address` count; a verdict that rule refuses is
    listed under NO_KNOWN_SOURCE, and a pull entry whose count is not a whole number is raised. Its `supersedes` is the seq of that step's newest older verdict, or null. A step that holds a
    verdict from the same file already, the newest or an older one, is not written again: the check refuses it, and the
    step is listed under ALREADY_PULLED. Nor is a verdict for a step with an older verdict whose status, highest
    priority, `matched` count, or a count or priority of its unattributed or one_address alerts, this Knight cannot read (`_unreadable`),
    listed under UNREADABLE_OLDER. A verdict
    below the newest of the older verdicts that hold the highest status among them (`_highest`, `_lowers`: a lower
    status, or an equal one quieter in its highest priority, `matched`, `unattributed` or `one_address`) is not written either, and the step is
    listed under WOULD_LOWER. Nor is one equal to the step's newest older verdict in every key COMPARED names, a key
    that verdict lacks counting as a change, listed under NO_CHANGE. The rest are still written. Any other refusal is
    raised, and a closed engagement takes none.

    Returns the entries written and the steps whose verdict stands, each as the calls not judged list it.
    """
    named = _pull(pull)
    seen: set[str] = set()
    for verdict in verdicts:
        key = json.dumps(verdict.get("call_entry") if isinstance(verdict, dict) else None)
        if key in seen:
            raise JoustError("a pull names one step twice")
        seen.add(key)
    shaped = [_data(verdict) for verdict in verdicts]
    written, kept = [], []
    for data in shaped:
        data["pull"] = dict(named)
        # Set by this verdict's own check alone, so a skip is told from every other refusal without reading its words.
        skipped: list[str] = []

        def fill(entries: list[dict[str, Any]], data: dict[str, Any] = data, skipped: list[str] = skipped) -> str | None:
            step = next((s for s in steps(entries)[0] if s["call_entry"] == data["call_entry"]), None)
            if step is None or not _same([step[name] for name in (*STEP_FIELDS, "start", "end")],
                                         [*(data[name] for name in STEP_FIELDS), data["window"]["start"], data["window"]["end"]]):
                return "the verdict does not name a judged step of this chain"
            if not _agrees(entries, data["pull"], data["threshold"]):
                return PULL_DISAGREES
            older = [e for e in entries if e.get("kind") == VERDICT and isinstance(e.get("data"), dict) and e["data"].get("call_entry") == data["call_entry"]]
            # Condition 5 under the lock, so no caller of write can skip it: a pull with no alert from a source address
            # a call of the chain used speaks for no step. Its one exception: an `invisible` that
            # counts alerts with no usable address, over a step whose newest verdict is `invisible`, writes no new
            # status and only adds what fired in the window.
            known = entries[data["pull"]["entry"]]["data"].get("known_source_alerts")
            adds = data["status"] == "invisible" and data["unattributed"]["count"] > 0 and bool(older) and older[-1]["data"].get("status") == "invisible"
            if type(known) is not int:
                return NO_KNOWN_SOURCE
            # Listed, so the rest of the pull is still written: ingest read the steps the exception holds for before
            # the lock, and a verdict appended since may have taken a step out of it.
            if known <= 0 and not adds:
                skipped.append(NO_KNOWN_SOURCE)
                return NO_KNOWN_SOURCE
            if any(isinstance(e["data"].get("pull"), dict) and e["data"]["pull"].get("file_sha256") == data["pull"]["file_sha256"] for e in older):
                skipped.append(ALREADY_PULLED)
                return ALREADY_PULLED
            # Every older verdict, not only the newest: one this Knight cannot read may be above
            # this one, and one appended after an `alerted` may hold a lower status.
            if any(_unreadable(e["data"]) for e in older):
                skipped.append(UNREADABLE_OLDER)
                return UNREADABLE_OLDER
            if older and _lowers(data, _highest(older)):
                skipped.append(WOULD_LOWER)
                return WOULD_LOWER
            # The same alerts in other bytes, a sensor file one line longer say, would add an entry that says nothing
            # new. A key the newest lacks, from before it existed, is a change.
            if older and all(name in older[-1]["data"] and _same(data[name], older[-1]["data"][name]) for name in COMPARED):
                skipped.append(NO_CHANGE)
                return NO_CHANGE
            # A blind pull's verdict louder than the newest in neither count, one that differs in its threshold alone
            # say, adds nothing the exception lets it speak for.
            if known <= 0 and not any(_loud(data, key) < _loud(older[-1]["data"], key) for key in ("unattributed", "one_address")):
                skipped.append(NO_KNOWN_SOURCE)
                return NO_KNOWN_SOURCE
            data["supersedes"] = older[-1]["seq"] if older else None
            return None

        try:
            written.append(audit.append(engagement, VERDICT, data, check=audit.not_closed(engagement, fill)))
        except audit.AuditError:
            if not skipped:
                raise
            kept.append(_row(data, skipped[0]))
    return written, kept
