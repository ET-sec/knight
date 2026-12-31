"""The Joust's matcher: each committed step judged against a sensor's alerts, one verdict entry per step (milestone M4).

A step is a call that committed and finished: its window runs from its `call_started` entry's time to its `call`
entry's time, both ends inclusive. A sensor alert matches the step when its time is in the window, its destination
address is the step's address and its source address is the address the step's guard gave the tool. The most severe
matched priority against the scope's threshold makes the step `alerted` or `logged_silent`; no match makes it `invisible`.

Every step here is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held, and
every verdict by `joust.write`. Alerts are records `parse.falco_json_v1` gives from recorded-style lines.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from datetime import UTC, datetime, timedelta

import dockerargv
import pytest
from opabin import needs_opa

import fakebackend
from test_reconcile import _dies, _dying_append
from test_run import (NMAP_XML, ROOT, SCAN, WORDS, ZAP_SCAN, ZAP_SESSION_VALUES, _hashed_nmap, _seconds_before_the_window_end, _slow_commit,  # noqa: F401 - fixtures
                      _tools_run, docker, home, replay, replies, verified, zap_findings)
from knight import audit, cli, credential, decision, findings, joust, loot, osint, parse, parsers, plan, profile, reconcile, run

FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
BASE = datetime(2026, 11, 9, 10, 0, 0, tzinfo=UTC)
# The step's destination, as the fake Docker's name lookup answers it, and the address its guard gives the tool.
DEST = "172.18.0.2"
SOURCE = fakebackend.SOURCE_ADDRESSES[4]
# The hash of the verified scope a pull is judged under (decision.scope_sha256), as ingest is handed it.
SCOPE_SHA256 = "5" * 64
CANARY = "CANARY-joust-7f3e"
VERDICT_KEYS = {"call_id", "run_id", "call_entry", "start_entry", "status", "fidelity", "threshold", "highest_priority", "matched", "shared", "unattributed",
                "one_address", "target", "address", "source_address", "attack_ids", "window", "pull", "supersedes"}
# The recorded-style Falco fixture, whose fourth line is a file rule that names neither address.
FALCO_FIXTURE = ROOT / "tests" / "fixtures" / "falco" / "lab-scan.jsonl"
NONE_COUNTED = {"count": 0, "highest_priority": None}


@pytest.fixture
def clock(monkeypatch):
    """The chain's clock, held: each entry is written one second after the one before."""
    ticks = itertools.count()
    monkeypatch.setattr(audit, "_now", lambda: (BASE + timedelta(seconds=next(ticks))).strftime(FORMAT))


def committed(verified, call=SCAN):  # noqa: F811 - the fixture's value
    result = run.execute(dict(call), verified[0], verified[2])
    assert result.status == "done", result.reasons
    return result


@pytest.fixture
def step(verified, home, docker, clock):  # noqa: F811 - fixtures
    committed(verified)
    judged, not_judged = joust.steps(audit.entries("lab-001"))
    assert not_judged == []
    (one,) = judged
    assert (one["address"], one["source_address"]) == (DEST, SOURCE)
    return one


def shifted(at: str, microseconds: int = 0) -> str:
    """A chain time moved by `microseconds`, written as Falco writes a time, to nanoseconds."""
    moved = datetime.strptime(at, FORMAT).replace(tzinfo=UTC) + timedelta(microseconds=microseconds)
    return moved.strftime(FORMAT)[:-1] + "000Z"


def line(at: str, priority: str = "Warning", cip=SOURCE, sip=DEST, **more) -> dict:
    fields = {k: v for k, v in (("fd.cip", cip), ("fd.sip", sip)) if v is not None}
    return {"time": at, "priority": priority, "rule": "Port scan from a container", "output": "port scan seen", "output_fields": fields,
            "tags": ["network"], **more}


def alerts(*lines: dict) -> list[dict]:
    return parse.falco_json_v1(b"".join(json.dumps(one).encode() + b"\n" for one in lines))


def inside(step) -> str:
    return shifted(step["start"], 1)


def edges(first, last=None) -> list[dict]:
    """Two alerts from a documentation address to the steps' address, one just before `first` starts and one just after
    `last` ends, so a pull holding them shows a sensor watching every step on that address from `first` to `last`
    and matches none of them."""
    return [line(shifted(first["start"], -1), "Debug", cip="192.0.2.10", sip=first["address"]),
            line(shifted((last or first)["end"], 1), "Debug", cip="192.0.2.10", sip=(last or first)["address"])]


def pulled(digest: str = "a", threshold: str = "Warning", seen: list[dict] | None = None, scope_sha256: str = SCOPE_SHA256) -> dict:
    """A `joust_pull` entry written by joust.record_pull for a file whose hash is `digest` 64 times, holding `seen`, or
    by default one alert from the steps' source address to a documentation address, as `joust.write` is handed it.
    Write refuses a pull that counts no alert from a known source address, so the default names one."""
    held = seen if seen is not None else alerts(line("2026-11-09T09:00:00.000000000Z", "Debug", cip=SOURCE, sip="192.0.2.20"))
    return joust.record_pull("lab-001", joust.prepare(held), threshold, digest * 64, scope_sha256)


def named(entry: dict) -> dict:
    """What a verdict's `pull` holds of the pull entry that names it."""
    return {"entry": entry["seq"], "time": entry["time"], "file_sha256": entry["data"]["file_sha256"], "alerts_read": entry["data"]["alerts_read"]}


def pulls() -> list[dict]:
    return [e for e in audit.entries("lab-001") if e["kind"] == joust.PULL]


def chain_time(falco_time: str) -> str:
    """A Falco time to nanoseconds, in the chain's own form, to microseconds."""
    return falco_time[:-4] + "Z"


# --- the status of one step -------------------------------------------------------------------------------------


@needs_opa
def test_an_alert_at_or_above_the_threshold_in_the_window_for_the_step_makes_it_alerted(step):
    for priority in ("Warning", "Critical", "Emergency"):
        verdict = joust.judge(step, alerts(line(inside(step), priority)), "Warning")
        assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("alerted", priority, 1)
    verdict = joust.judge(step, alerts(line(inside(step), "Warning")), "Warning")
    assert verdict["threshold"] == "Warning" and verdict["window"] == {"start": step["start"], "end": step["end"], "skew_seconds": 0}
    assert (verdict["call_entry"], verdict["start_entry"], verdict["target"]) == (step["call_entry"], step["start_entry"], "juice-shop.lab.test")


@needs_opa
def test_an_alert_below_the_threshold_makes_it_logged_silent(step):
    for priority in ("Notice", "Informational", "Debug"):
        verdict = joust.judge(step, alerts(line(inside(step), priority)), "Warning")
        assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("logged_silent", priority, 1)


@needs_opa
def test_no_matching_alert_makes_it_invisible(step):
    for seen in ([], alerts(line(shifted(step["end"], 1), "Emergency"))):
        verdict = joust.judge(step, seen, "Debug")
        assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("invisible", None, 0)


@needs_opa
def test_the_threshold_boundary_is_inclusive_at_the_priority_it_names(step):
    for threshold in parse.FALCO_PRIORITIES:
        for priority in parse.FALCO_PRIORITIES:
            verdict = joust.judge(step, alerts(line(inside(step), priority)), threshold)
            expected = "alerted" if parse.FALCO_RANK[priority] <= parse.FALCO_RANK[threshold] else "logged_silent"
            assert verdict["status"] == expected, (threshold, priority)
    # A threshold outside Falco's table is a Knight bug, refused in fixed words, never read as the nearest name.
    for bad in ("warning", "Warn", "", None, 4):
        with pytest.raises(joust.JoustError, match="^the alert threshold is not a Falco priority name$"):
            joust.judge(step, [], bad)


# --- the window -------------------------------------------------------------------------------------------------


@needs_opa
def test_an_alert_before_the_start_or_after_the_outcome_does_not_match(step):
    assert step["start"] < step["end"]
    for at in (shifted(step["start"], -1), shifted(step["end"], 1), shifted(step["start"], -10**6), shifted(step["end"], 3600 * 10**6)):
        assert joust.judge(step, alerts(line(at, "Emergency")), "Debug")["matched"] == 0
    # A skew widens both ends by whole seconds and is recorded in the verdict.
    early = joust.judge(step, alerts(line(shifted(step["start"], -10**6), "Emergency")), "Debug", skew_seconds=1)
    assert early["matched"] == 1 and early["window"]["skew_seconds"] == 1
    assert joust.judge(step, alerts(line(shifted(step["start"], -10**6 - 1), "Emergency")), "Debug", skew_seconds=1)["matched"] == 0
    for bad in (-1, 1.5, True, "1", None):
        with pytest.raises(joust.JoustError, match="^the window skew is not a whole number of seconds at or above 0$"):
            joust.judge(step, [], "Warning", skew_seconds=bad)


@needs_opa
def test_an_alert_exactly_at_the_start_or_the_outcome_matches(step):
    for at in (step["start"], step["end"]):
        verdict = joust.judge(step, alerts(line(shifted(at), "Warning")), "Warning")
        assert (verdict["status"], verdict["matched"]) == ("alerted", 1)
    assert joust.judge(step, alerts(line(shifted(step["start"])), line(shifted(step["end"]))), "Warning")["matched"] == 2


# --- the addresses ----------------------------------------------------------------------------------------------


@needs_opa
def test_an_alert_for_another_destination_or_another_source_does_not_match(step):
    for cip, sip in ((SOURCE, "172.18.0.3"), ("172.18.0.251", DEST), (DEST, SOURCE), ("192.0.2.10", "192.0.2.20")):
        assert joust.judge(step, alerts(line(inside(step), "Emergency", cip=cip, sip=sip)), "Debug")["status"] == "invisible", (cip, sip)


@needs_opa
def test_two_spellings_of_one_address_match(step):
    mapped = alerts(line(inside(step), "Warning", cip=f"::ffff:{SOURCE}", sip=f"::FFFF:{DEST}"))
    assert joust.judge(step, mapped, "Warning")["status"] == "alerted"
    # The matcher spells each address itself, so a record handed to it in another spelling still matches.
    record = dict(alerts(line(inside(step)))[0], source_ip=f"::ffff:{SOURCE}", dest_ip=f"0:0:0:0:0:FFFF:{DEST}")
    assert joust.judge(step, [record], "Warning")["matched"] == 1
    # Text that is not an address, or carries a zone, matches nothing.
    for bad in (f"{DEST}%eth0", f"{DEST} ", "juice-shop.lab.test", 17, ["172.18.0.2"]):
        assert joust.judge(step, [dict(record, dest_ip=bad)], "Warning")["matched"] == 0


@needs_opa
def test_an_alert_with_no_addresses_matches_nothing(step):
    for cip, sip in ((None, None), (SOURCE, None), (None, DEST)):
        verdict = joust.judge(step, alerts(line(inside(step), "Emergency", cip=cip, sip=sip)), "Debug")
        assert (verdict["status"], verdict["matched"]) == ("invisible", 0), (cip, sip)


@needs_opa
def test_the_worst_matched_priority_decides_the_status(step):
    seen = alerts(line(inside(step), "Debug"), line(inside(step), "Error"), line(inside(step), "Notice"),
                  line(shifted(step["end"], 1), "Emergency"), line(inside(step), "Emergency", cip="172.18.0.251"))
    verdict = joust.judge(step, seen, "Warning")
    assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("alerted", "Error", 3)
    verdict = joust.judge(step, seen, "Critical")
    assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("logged_silent", "Error", 3)


@needs_opa
def test_a_written_verdict_names_its_most_severe_matched_priority_highest_priority(step):
    # One name for one idea. The most severe priority among the alerts a verdict
    # counts is its `highest_priority`, and no key of the entry carries the name it had before. That name is built
    # here from its two words, so a search of the repository for it finds nothing.
    old = "_".join(("best", "priority"))
    seen = alerts(line(inside(step), "Notice"), line(inside(step), "Critical"), *edges(step))
    (entry,), _, _ = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert (entry["data"]["status"], entry["data"]["highest_priority"], entry["data"]["matched"]) == ("alerted", "Critical", 2)
    assert old not in entry["data"] and old not in audit.read_text("lab-001")


# --- alerts that name no usable address -----------------------------------


def no_address(at: str, priority: str) -> dict:
    """The recorded fixture's fourth line, a rule whose output names neither address, moved to `at` and `priority`."""
    fourth = json.loads(FALCO_FIXTURE.read_bytes().splitlines()[3])
    assert (fourth["output_fields"]["fd.cip"], fourth["output_fields"]["fd.sip"]) == (None, None)
    return dict(fourth, time=at, priority=priority)


@needs_opa
def test_an_alert_with_no_usable_address_inside_a_steps_window_is_counted_as_unattributed(step):
    # A rule whose output prints neither address fired at Critical on the target inside the step's window. The step
    # was written `invisible` with `matched` 0, and nothing in its entry said an alert had fired. It is still `invisible`,
    # since the status rule is unchanged, and the entry now counts the alert and keeps its priority. The last alert is
    # from the step's own source address to another host, so the pull names a source the chain knows (condition 5).
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")
    (entry,), not_judged, _ = joust.ingest("lab-001", alerts(no_address(inside(step), "Critical"), *edges(step), known), "Warning", "a" * 64, SCOPE_SHA256)
    assert not_judged == []
    assert (entry["data"]["status"], entry["data"]["matched"], entry["data"]["highest_priority"]) == ("invisible", 0, None)
    assert entry["data"]["unattributed"] == {"count": 1, "highest_priority": "Critical"}
    # Either address missing, or text that is not an address, counts as well, and the most severe priority among them is kept.
    record = alerts(line(inside(step), "Debug"))[0]
    for change in ({"source_ip": None}, {"dest_ip": None}, {"source_ip": None, "dest_ip": None}, {"source_ip": f"{SOURCE}%eth0"},
                   {"dest_ip": "juice-shop.lab.test"}, {"dest_ip": 17}):
        seen = [dict(record, **change), dict(record, **change, priority="Error"), dict(record, **change, priority="Notice")]
        verdict = joust.judge(step, seen, "Warning")
        assert (verdict["status"], verdict["matched"], verdict["unattributed"]) == ("invisible", 0, {"count": 3, "highest_priority": "Error"}), change
    # A matched alert beside one with no address: the match decides the status, and the other is counted apart.
    verdict = joust.judge(step, alerts(line(inside(step), "Notice"), no_address(inside(step), "Emergency")), "Warning")
    assert (verdict["status"], verdict["highest_priority"], verdict["matched"]) == ("logged_silent", "Notice", 1)
    assert verdict["unattributed"] == {"count": 1, "highest_priority": "Emergency"}


@needs_opa
def test_an_alert_with_no_usable_address_outside_a_steps_window_is_not_counted(step):
    for at in (shifted(step["start"], -1), shifted(step["end"], 1), shifted(step["end"], 3600 * 10**6)):
        assert joust.judge(step, alerts(no_address(at, "Emergency")), "Warning")["unattributed"] == NONE_COUNTED
    # The window is the one a match uses: both ends inclusive, and widened by the skew.
    for at in (step["start"], step["end"]):
        assert joust.judge(step, alerts(no_address(shifted(at), "Debug")), "Warning")["unattributed"] == {"count": 1, "highest_priority": "Debug"}
    early = alerts(no_address(shifted(step["start"], -10**6), "Debug"))
    assert joust.judge(step, early, "Warning", skew_seconds=1)["unattributed"]["count"] == 1
    assert joust.judge(step, early, "Warning")["unattributed"] == NONE_COUNTED


@needs_opa
def test_an_alert_with_both_addresses_is_never_counted_as_unattributed(step):
    # An alert between two usable addresses either matches the step or names other hosts; neither is unattributed.
    for cip, sip in ((SOURCE, DEST), (SOURCE, "172.18.0.3"), ("172.18.0.251", DEST), ("192.0.2.10", "192.0.2.20"), (f"::ffff:{SOURCE}", DEST)):
        verdict = joust.judge(step, alerts(line(inside(step), "Emergency", cip=cip, sip=sip)), "Debug")
        assert verdict["unattributed"] == NONE_COUNTED, (cip, sip)
    assert joust.judge(step, [], "Warning")["unattributed"] == NONE_COUNTED


@needs_opa
def test_a_verdict_whose_unattributed_count_and_priority_disagree_is_refused(step):
    verdict = joust.judge(step, alerts(no_address(inside(step), "Critical")), "Warning")
    pull = pulled()
    for bad in (None, 1, [1, "Critical"], {}, {"count": 1}, {"count": 1, "highest_priority": "Critical", "more": 1}, {"count": -1, "highest_priority": None},
                {"count": True, "highest_priority": "Critical"}, {"count": 1.0, "highest_priority": "Critical"}, {"count": 1, "highest_priority": None},
                {"count": 0, "highest_priority": "Critical"}, {"count": 1, "highest_priority": "critical"}, {"count": 1, "highest_priority": 2}):
        with pytest.raises(joust.JoustError, match="^a verdict's unattributed "):
            joust.write("lab-001", [dict(verdict, unattributed=bad)], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0
    (entry,), _ = joust.write("lab-001", [verdict], pull)
    assert entry["data"]["unattributed"] == {"count": 1, "highest_priority": "Critical"} and set(entry["data"]) == VERDICT_KEYS


# --- which steps are judged -------------------------------------------------------------------------------------


@needs_opa
def test_a_call_refused_before_its_commit_and_a_start_with_no_outcome_are_not_judged(verified, home, docker, clock):  # noqa: F811
    committed(verified)
    # testssl has no profile file, so the call is refused before any commit and its `call` entry names no start.
    refused = run.execute(dict(SCAN, tool="testssl"), verified[0], verified[2])
    assert refused.status == "refused"
    # A start no outcome names, as a process that died after its commit leaves it.
    lost = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-lost", "run_id": "r9", "target": "juice-shop.lab.test", "address": DEST})
    # A start whose outcome says a container of the call may still run: its window has no end.
    open_ = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-open", "run_id": "r8", "target": "juice-shop.lab.test", "address": DEST})
    unstopped = audit.append("lab-001", "call", {"call_id": "c-open", "run_id": "r8", "status": "failed", "target": "juice-shop.lab.test",
                                                 "resolved_address": DEST, "source_address": SOURCE, "start_entry": open_["seq"], "unstopped": True})
    entries = audit.entries("lab-001")
    judged, not_judged = joust.steps(entries)
    assert [s["call_id"] for s in judged] == [next(e for e in entries if e["kind"] == "call")["data"]["call_id"]]
    refused_entry = next(e for e in entries if e["kind"] == "call" and e["data"]["status"] == "refused")
    assert not_judged == [
        {"call_entry": refused_entry["seq"], "start_entry": None, "call_id": refused_entry["data"]["call_id"], "run_id": "r1",
         "target": "juice-shop.lab.test", "reason": joust.NOT_COMMITTED},
        {"call_entry": None, "start_entry": lost["seq"], "call_id": "c-lost", "run_id": "r9", "target": "juice-shop.lab.test", "reason": joust.NO_OUTCOME},
        {"call_entry": unstopped["seq"], "start_entry": open_["seq"], "call_id": "c-open", "run_id": "r8", "target": "juice-shop.lab.test",
         "reason": joust.UNSTOPPED},
    ]
    # A step whose guard's address could not be read is not judged either: no alert could ever match it.
    started = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-blind", "run_id": "r7", "target": "juice-shop.lab.test", "address": DEST})
    blind = audit.append("lab-001", "call", {"call_id": "c-blind", "run_id": "r7", "status": "done", "target": "juice-shop.lab.test",
                                             "resolved_address": DEST, "source_address": None, "start_entry": started["seq"]})
    assert joust.steps(audit.entries("lab-001"))[1][-1] == {"call_entry": blind["seq"], "start_entry": started["seq"], "call_id": "c-blind", "run_id": "r7",
                                                            "target": "juice-shop.lab.test", "reason": joust.NO_SOURCE}
    # An open source intelligence (OSINT) lookup's start, with its outcome or without one, is no step and is never
    # listed: no lab sensor sees it.
    assert joust.LOOKUP_LANE == osint.LANE and joust.LOOKUP == osint.QUERY
    looked = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-osint", "run_id": "r6", "lane": osint.LANE, "address": "192.0.2.53"})
    audit.append("lab-001", osint.QUERY, {"call_id": "c-osint", "run_id": "r6", "status": "done", "start_entry": looked["seq"]})
    audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-osint-lost", "run_id": "r6", "lane": osint.LANE, "address": "192.0.2.53"})
    judged_after, not_judged_after = joust.steps(audit.entries("lab-001"))
    assert [s["call_id"] for s in judged_after] == [s["call_id"] for s in judged] and not_judged_after[-1]["call_id"] == "c-blind"
    assert len(not_judged_after) == len(not_judged) + 1
    for reason in (joust.NOT_COMMITTED, joust.NO_OUTCOME, joust.UNSTOPPED, joust.NO_SOURCE, joust.NO_ADDRESS):
        assert isinstance(reason, str) and reason


@pytest.mark.parametrize("tool", ["caldera-import", "invoke-atomic"])
def test_an_import_of_another_teams_log_is_no_step_however_it_ends_and_an_atomic_test_beside_it_is(tool):
    # Failed before: the finished import was a step waiting for a verdict, so the next pull would have told
    # the client that the defender missed, or saw, an attack nobody made with it.
    named = {"lane": "emulate", "tool": tool, "run_id": "r1", "target": "caldera.lab.test"}
    held = {**named, "resolved_address": DEST, "source_address": SOURCE}
    entries = [{"seq": n, "kind": kind, "time": f"2026-12-25T10:00:{n:02d}.000000Z", "data": data} for n, (kind, data) in enumerate([
        (audit.CALL_STARTED, {**named, "call_id": "c-done"}), ("call", {**held, "call_id": "c-done", "status": "done", "start_entry": 1}),
        (audit.CALL_STARTED, {**named, "call_id": "c-failed"}), ("call", {**held, "call_id": "c-failed", "status": "failed", "start_entry": 3}),
        ("call", {**named, "call_id": "c-refused", "status": "refused"}),
        (audit.CALL_STARTED, {**named, "call_id": "c-lost"})], start=1)]
    judged, unjudged = joust.steps(entries)
    listed = ([row["call_id"] for row in judged], [row["call_id"] for row in unjudged])
    assert listed == (([], []) if tool == "caldera-import" else (["c-done"], ["c-failed", "c-refused", "c-lost"]))
    assert joust.LOG_IMPORT == profile.CALDERA_TOOL


@needs_opa
def test_a_call_entry_recorded_before_the_source_address_field_is_listed_in_words_that_say_it_records_none(step):
    # Such a call was listed as one whose guard's source address was not read. Its entry never
    # recorded one, and the words say so.
    started = audit.append("lab-001", audit.CALL_STARTED, {"call_id": "c-old", "run_id": "r7", "target": "juice-shop.lab.test", "address": DEST})
    old = audit.append("lab-001", "call", {"call_id": "c-old", "run_id": "r7", "status": "done", "target": "juice-shop.lab.test",
                                           "resolved_address": DEST, "start_entry": started["seq"]})
    assert joust.steps(audit.entries("lab-001"))[1] == [{"call_entry": old["seq"], "start_entry": started["seq"], "call_id": "c-old", "run_id": "r7",
                                                         "target": "juice-shop.lab.test", "reason": joust.NO_SOURCE}]
    # A call whose guard's address could not be read records none either, and the
    # words name both causes.
    assert joust.NO_SOURCE == ("its call entry records no source address its guard gave it, since that address could not be read or the call"
                               " was recorded before the field existed, so no alert can match it")


def test_the_reasons_a_pull_speaks_for_no_step_say_what_the_pull_counted():
    # NOT_WATCHED said no alert named the address after the outcome when the file held
    # one dated after the pull, which `_watched` leaves out; NO_KNOWN_SOURCE said the pull could speak for no step
    # where it still adds alerts with no usable address to a call already `invisible`.
    # `_watched` counts only an alert whose destination is the address, so the words say
    # so, and a file of the host's own outbound alerts, which name the address as source, is not read as false.
    assert joust.NOT_WATCHED == ("no alert in this pull dated at or before the pull names its address as destination both at or before its start"
                                 " and at or after its outcome, so this pull cannot say its sensor was watching it")
    assert joust.NO_KNOWN_SOURCE.endswith("so its sensor may sit behind address translation and the pull cannot speak for any step's status")


@needs_opa
def test_an_abandoned_call_is_not_judged_and_names_its_own_reason(verified, home, monkeypatch, clock, capsys):  # noqa: F811
    # The process that ran a call died after its commit, and knight reconcile closed the start as
    # `abandoned`. That entry has no address, so it was listed as one whose address is not an IP address, a false cause.
    # Its window ends at reconcile's clock, and the tool recorded no outcome: that is the reason the operator reads.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=DEST))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML

    def child():
        audit.append = _dying_append("call", 19)
        run.execute(dict(SCAN), verified[0], verified[2])

    _dies(child, 19)
    (start,) = [e for e in audit.entries("lab-001") if e["kind"] == audit.CALL_STARTED]
    assert start["data"]["source"] == {"address": SOURCE, "reason": None}
    assert cli.main(["reconcile", "lab-001"]) == 0
    capsys.readouterr()
    abandoned = audit.entries("lab-001")[-1]
    assert abandoned["kind"] == "call" and abandoned["data"]["status"] == reconcile.ABANDONED == joust.ABANDONED_STATUS
    assert abandoned["data"]["start_entry"] == start["seq"] and "resolved_address" not in abandoned["data"]
    assert joust.steps(audit.entries("lab-001")) == ([], [
        {"call_entry": abandoned["seq"], "start_entry": start["seq"], "call_id": start["data"]["call_id"], "run_id": "r1",
         "target": "juice-shop.lab.test", "reason": joust.ABANDONED},
    ])


def _unjudged_row(call, start, reason):
    return {"call_entry": call["seq"], "start_entry": start["seq"], "call_id": call["data"]["call_id"], "run_id": call["data"]["run_id"],
            "target": "juice-shop.lab.test", "reason": reason}


@needs_opa
def test_a_call_whose_tool_never_started_after_its_commit_is_not_judged(verified, home, docker, idle_daemons, monkeypatch, clock):  # noqa: F811
    # A halt that lands once the commit is written keeps the tool from starting, and the call's outcome
    # names the start, the address and the guard's source address. It was judged and came out `invisible`: a step that
    # sent no packet read as one the sensor missed.
    real = audit.append

    def halt_after(engagement, kind, data, *a, **k):
        entry = real(engagement, kind, data, *a, **k)
        if kind == audit.CALL_STARTED:
            audit.halt("lab-001", "drill", "tester")
        return entry

    with monkeypatch.context() as patched:
        patched.setattr(audit, "append", halt_after)
        result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.reasons == ["engagement halted by kill switch before the tool started"]
    assert _tools_run(docker) == []
    entries = audit.entries("lab-001")
    (start,) = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = [e for e in entries if e["kind"] == "call"][-1]
    assert call["data"]["start_entry"] == start["seq"] and (call["data"]["resolved_address"], call["data"]["source_address"]) == (DEST, SOURCE)
    assert joust.steps(entries) == ([], [_unjudged_row(call, start, joust.TOOL_NEVER_STARTED)])
    # So an alert in its window, from another call's traffic out of a reused address, makes no verdict for it.
    assert joust.ingest("lab-001", alerts(line(shifted(start["time"]), "Emergency"), line(shifted(call["time"]), "Emergency")), "Warning", "a" * 64, SCOPE_SHA256)[0] == []


@needs_opa
def test_a_call_halted_while_its_tool_ran_is_not_judged(verified, home, docker, idle_daemons, monkeypatch, clock):  # noqa: F811
    real = docker.__call__

    def halting(cmd, **kwargs):
        # The tool's own docker run: neither the lab lookup nor the read of its guard's address before the commit.
        if cmd[0] == "/usr/bin/docker" and "-sL" not in cmd and dockerargv.sub(cmd) != "inspect":
            audit.halt("lab-001", "drill", "tester")
        return real(cmd, **kwargs)

    monkeypatch.setattr(run.subprocess, "run", halting)
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "halted"
    entries = audit.entries("lab-001")
    (start,) = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = [e for e in entries if e["kind"] == "call"][-1]
    # Its outcome does not say whether the tool got as far as sending anything, so no verdict is given.
    assert joust.steps(entries) == ([], [_unjudged_row(call, start, joust.UNKNOWN_RUN)])


@needs_opa
def test_a_failed_call_is_judged_only_when_its_failure_came_from_the_tool_it_ran(verified, home, docker, clock):  # noqa: F811
    # The tool ran and exited 1: its traffic left the guard, so the step is judged.
    docker.returncode = 1
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "failed"
    # docker run's own exit 125 is the daemon failing (run.DOCKER_EXITS), so whether the tool started is not known.
    docker.returncode = 125
    assert run.execute(dict(SCAN, run_id="r2"), verified[0], verified[2]).status == "failed"
    entries = audit.entries("lab-001")
    ran, daemon = [e for e in entries if e["kind"] == "call"]
    starts = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    assert (ran["data"]["failure_class"], daemon["data"]["failure_class"]) == ("tool", "infra_transient")
    judged, not_judged = joust.steps(entries)
    assert [s["call_entry"] for s in judged] == [ran["seq"]]
    assert not_judged == [_unjudged_row(daemon, starts[1], joust.UNKNOWN_RUN)]


@needs_opa
@pytest.mark.parametrize("after", ["parser_refused", "fields_broken", "loot_refused", "replay_other"])
def test_a_call_that_failed_after_its_tool_ran_is_judged(verified, home, docker, monkeypatch, clock, after):  # noqa: F811
    # Each failure below is written once the tool has returned its output, so its traffic left the
    # guard. The parser's refusal (target_caused) and a record its declaration does not allow (infra_fatal) were
    # judged with no test; the loot store's refusal (infra_transient, Knight's own store) and a replay that wrote
    # another request (no class) read as UNKNOWN_RUN, and the sensor's view of a step that ran was thrown away.
    call = dict(SCAN)
    if after == "parser_refused":
        docker.stdout = b"<notnmap/>"
    elif after == "fields_broken":
        monkeypatch.setattr(run.sandbox, "parse", lambda entry, output, **_: (_ for _ in ()).throw(parsers.FieldError("a field it does not declare")))
    elif after == "loot_refused":
        monkeypatch.setattr(loot, "scrub", lambda *a, **k: (_ for _ in ()).throw(loot.LootError("no room")))
        monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
        docker.stdout = ZAP_SESSION_VALUES.read_bytes()
        call = dict(ZAP_SCAN)
    if after == "replay_other":
        (ftp,) = [f for f in zap_findings(verified, docker, monkeypatch) if f["location"]["path"] == "/ftp"]
        docker.stdout = replies(findings.request_bytes("GET", "/", "juice-shop.lab.test:3000")[1])
        result = replay(verified, docker, ftp["id"])
    else:
        result = run.execute(call, verified[0], verified[2])
    assert result.status == "failed", (result.status, result.reasons)
    entries = audit.entries("lab-001")
    ran = [e for e in entries if e["kind"] == "call"][-1]
    assert ran["data"].get("failure_class") == {"parser_refused": "target_caused", "fields_broken": "infra_fatal", "loot_refused": "infra_transient",
                                                "replay_other": None}[after]
    if after == "loot_refused":
        # The words joust.LOOT_REFUSED holds are the ones run.execute writes for the store's refusal.
        assert ran["data"]["reasons"] == [f"{joust.LOOT_REFUSED}no room"]
    judged, not_judged = joust.steps(entries)
    assert ran["seq"] in [s["call_entry"] for s in judged] and not_judged == []


@needs_opa
def test_a_call_whose_window_ended_before_its_tool_started_is_not_judged_as_never_started(verified, home, monkeypatch, clock):  # noqa: F811
    # The window ended once the commit was written and before the tool started, so the call is halted
    # with the cause window_closed and its tool sent nothing. It read as UNKNOWN_RUN, as a halt while the tool ran does.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: NMAP_XML
    _slow_commit(monkeypatch, verified[0], 30, 0, 40)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "halted" and fake.tools == []
    entries = audit.entries("lab-001")
    (start,) = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = [e for e in entries if e["kind"] == "call"][-1]
    assert call["data"]["cause"] == joust.WINDOW_CLOSED == credential.WINDOW_CLOSED and joust.WINDOW_BEFORE_TOOL.fullmatch(call["data"]["reasons"][0])
    assert joust.steps(entries) == ([], [_unjudged_row(call, start, joust.TOOL_NEVER_STARTED)])


@needs_opa
def test_a_call_whose_window_ended_while_its_tool_ran_stays_unknown(verified, home, monkeypatch, clock):  # noqa: F811
    # The window cut a tool that had started: whether it sent anything before the kill is not known.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.hang = lambda r: not r.resolving
    _seconds_before_the_window_end(monkeypatch, verified[0], 90)
    assert run.execute(dict(SCAN), verified[0], verified[2]).status == "halted"
    entries = audit.entries("lab-001")
    (start,) = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = [e for e in entries if e["kind"] == "call"][-1]
    assert call["data"]["cause"] == "window_closed" and "while the tool ran" in call["data"]["reasons"][0]
    assert joust.steps(entries) == ([], [_unjudged_row(call, start, joust.UNKNOWN_RUN)])


def test_a_call_the_wrapper_refused_before_its_tool_started_is_not_judged(verified, home, monkeypatch):  # noqa: F811
    # The in-image wrapper refused an input member and never started the tool: a failure of class `tool` that sent nothing.
    fake = _hashed_nmap(monkeypatch, cap=len(WORDS) + 8)
    pin = hashlib.sha256(WORDS).hexdigest()
    (home / "inputs").mkdir(parents=True)
    (home / "inputs" / pin).write_bytes(WORDS)
    real_check = run.check_input_members

    def swapped(prof, values, *args, **kwargs):
        why = real_check(prof, values, *args, **kwargs)
        for held in [*args, *kwargs.values()]:
            held["wordlist"] = b"other words\n"
        return why

    monkeypatch.setattr(run, "check_input_members", swapped)
    result = run.execute(dict(SCAN, inputs={"port_profile": "top100", "wordlist": pin}), verified[0], verified[2])
    assert result.status == "failed" and result.reasons == [run.WRAPPER_REFUSED] == [joust.WRAPPER_REFUSED]
    assert fake.tools
    entries = audit.entries("lab-001")
    (start,) = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    call = entries[-1]
    assert call["data"]["failure_class"] == "tool" and call["data"]["source_address"] == SOURCE
    assert joust.steps(entries) == ([], [_unjudged_row(call, start, joust.TOOL_NEVER_STARTED)])


def test_a_call_container_argv_refused_for_no_seccomp_copy_is_not_judged():
    # container_argv refuses a profile that names a seccomp profile when its caller passed no checked copy,
    # after the commit (a stand-in backend that skipped _seccomp_copy; the shipped backend always passes it). run.py
    # classes the refusal infra_fatal, which is a class only a started tool gives (AFTER_TOOL), so without a fix the
    # Joust would read it as a tool that ran against a sensor that saw nothing. It reads it as never started instead.
    from knight import container, daemons, failure, profile

    # Drive the refusal through container_argv itself, and hold its one reason equal across the two modules.
    named = profile.Profile({**profile.load("scout", "nmap").data, "seccomp": "zap-active"})
    with pytest.raises(container.SeccompError) as exc:
        container.container_argv(named, ["nmap"], "net", "n", "r1", "lab-001", "scout", image="img", daemon=daemons.lanes(), seccomp=None)
    reason = str(exc.value)
    assert reason == container.SECCOMP_NO_COPY == joust.SECCOMP_NO_COPY
    # The record that refusal leaves: the commit wrote a start, then the call failed infra_fatal with that one reason.
    start = {"seq": 0, "kind": audit.CALL_STARTED, "time": "2026-11-09T10:00:00.000000Z",
             "data": {"call_id": "c-s", "run_id": "r1", "target": "juice-shop.lab.test"}}
    call = {"seq": 1, "kind": "call", "time": "2026-11-09T10:00:01.000000Z",
            "data": {"call_id": "c-s", "run_id": "r1", "target": "juice-shop.lab.test", "status": "failed",
                     "failure_class": failure.INFRA_FATAL, "reasons": [reason], "start_entry": 0,
                     "resolved_address": DEST, "source_address": SOURCE}}
    assert joust._ran(call["data"]) is False
    assert joust.steps([start, call]) == ([], [_unjudged_row(call, start, joust.TOOL_NEVER_STARTED)])


@needs_opa
def test_a_pull_judges_only_the_steps_inside_its_span_and_lists_the_rest_as_not_covered(verified, home, docker, clock):  # noqa: F811
    # Ingest judged every step against any file, so a rotated or partial file wrote `invisible` for a
    # step it could not have seen and superseded the verdict of a file that saw it.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    # A file that starts after the first step's outcome covers the second step only.
    written, not_judged, _ = joust.ingest("lab-001", alerts(line(inside(two), "Emergency"), *edges(two)), "Warning", "b" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in written] == [(two["call_entry"], "alerted")]
    assert not_judged == [{**{name: one[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED}]
    # One alert spans one instant, so this pull covers no window, yet it matched step one, and a match
    # is a detection whatever the span: step one is judged `alerted`. Step two matched nothing, and a pull that does not
    # cover its window cannot say it went unseen, so its verdict stands.
    written, not_judged, _ = joust.ingest("lab-001", alerts(line(inside(one), "Emergency")), "Warning", "c" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["supersedes"]) for v in written] == [(one["call_entry"], "alerted", None)]
    assert not_judged == [{**{name: two[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED}]


@needs_opa
def test_a_pull_whose_span_ends_exactly_at_a_steps_window_covers_it(step):
    # Both ends of the span are inclusive, and nothing held that through ingest. The same holds
    # for the alerts on the step's address: from a documentation address to it at exactly the
    # step's start and its outcome, they show it watched, so its no-match is written `invisible`; moved one microsecond
    # inward, they do not, and nothing is written. One alert from the step's own source address to another host, well
    # before the start, names a source the chain knows (condition 5).
    known = line(shifted(step["start"], -3_600 * 10**6), "Debug", sip="192.0.2.20")
    watch = {"cip": "192.0.2.10", "sip": DEST}
    inward, not_judged, _ = joust.ingest("lab-001", alerts(known, line(shifted(step["start"], 1), "Debug", **watch), line(shifted(step["end"], -1), "Debug", **watch)), "Warning", "d" * 64, SCOPE_SHA256)
    # The span ends a microsecond before the outcome, so the reason is the span's.
    assert inward == [] and not_judged == [{**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED}]
    written, not_judged, _ = joust.ingest("lab-001", alerts(known, line(shifted(step["start"]), "Debug", **watch), line(shifted(step["end"]), "Debug", **watch)), "Warning", "e" * 64, SCOPE_SHA256)
    assert [(v["data"]["status"], v["data"]["matched"]) for v in written] == [("invisible", 0)] and not_judged == []


@needs_opa
def test_a_span_that_ends_exactly_at_a_steps_window_gives_the_watch_reason_and_one_a_microsecond_short_the_span_reason(step):
    # Nothing pinned the span's two inclusive ends in the reason a step is listed under.
    # A file from the step's own source address to another host only, its first alert exactly at the step's start and
    # its last exactly at its outcome, holds the window in its span and names no alert on its address: NOT_WATCHED.
    # Either end moved a microsecond inward leaves the window outside the span: NOT_COVERED.
    away = {"sip": "192.0.2.20"}
    for digest, (early, late), reason in (("a", (0, 0), joust.NOT_WATCHED), ("b", (1, 0), joust.NOT_COVERED), ("c", (0, -1), joust.NOT_COVERED)):
        seen = alerts(line(shifted(step["start"], early), "Debug", **away), line(shifted(step["end"], late), "Debug", **away))
        written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and not_judged == [{**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": reason}], digest


@needs_opa
def test_a_sensor_that_alerts_only_on_knights_traffic_gets_its_detection_recorded(step):
    # A lab Falco whose rules fire only on Knight's traffic writes no alert outside the step's window,
    # so the pull's span lies inside the window. The three alerts it wrote for the step were thrown away and ingest
    # wrote nothing.
    seen = alerts(line(shifted(step["start"], 200_000), "Warning"), line(shifted(step["start"], 500_000), "Warning"), line(shifted(step["end"], -1), "Warning"))
    assert joust.span(seen)[0] > datetime.strptime(step["start"], FORMAT).replace(tzinfo=UTC)
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "e" * 64, SCOPE_SHA256)
    assert [(v["data"]["status"], v["data"]["matched"], v["data"]["highest_priority"]) for v in written] == [("alerted", 3, "Warning")]
    assert not_judged == []


@needs_opa
def test_a_pull_that_does_not_cover_a_step_never_lowers_its_older_verdict(step):
    # A cut file that holds only a step's low alerts may have lost its high one, so it does not supersede a verdict
    # above what it found; a match at or above the older verdict still does. A file that covers
    # the window does not lower it either.
    low, high = line(inside(step), "Debug"), line(inside(step), "Critical")
    (first,) = joust.ingest("lab-001", alerts(low, *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert (first["data"]["status"], first["data"]["supersedes"]) == ("logged_silent", None)
    # From logged_silent, an uncovered match of the same status or above supersedes it. One equal to it in every part
    # would write nothing new, so this one matches the low alert twice.
    (same,) = joust.ingest("lab-001", alerts(low, low), "Warning", "b" * 64, SCOPE_SHA256)[0]
    assert (same["data"]["status"], same["data"]["supersedes"]) == ("logged_silent", first["seq"])
    (up,) = joust.ingest("lab-001", alerts(high), "Warning", "c" * 64, SCOPE_SHA256)[0]
    assert (up["data"]["status"], up["data"]["supersedes"]) == ("alerted", same["seq"])
    for seen, digest in ((alerts(low), "d"), (alerts(low, *edges(step)), "e")):
        written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and [row["reason"] for row in not_judged] == [joust.WOULD_LOWER]
    # Each pull leaves its own entry; no verdict was written.
    assert statuses(step) == ["logged_silent", "logged_silent", "alerted"] and audit.entries("lab-001")[-1]["kind"] == joust.PULL
    (again,) = joust.ingest("lab-001", alerts(high, high), "Warning", "f" * 64, SCOPE_SHA256)[0]
    assert (again["data"]["status"], again["data"]["supersedes"]) == ("alerted", up["seq"])


# --- a sensor shown watching a step's address --------------------------------------------


# A second lab host, whose steps are appended as the run path writes a finished call's two entries.
HOST_B = "172.18.0.9"


def on_host_b(call_id: str) -> dict:
    """A finished step against HOST_B from the steps' source address, as `steps` judges it."""
    start = audit.append("lab-001", audit.CALL_STARTED, {"call_id": call_id, "run_id": "r5", "target": "b.lab.test", "address": HOST_B})
    audit.append("lab-001", "call", {"call_id": call_id, "run_id": "r5", "status": "done", "target": "b.lab.test", "resolved_address": HOST_B,
                                     "source_address": SOURCE, "start_entry": start["seq"]})
    return next(one for one in joust.steps(audit.entries("lab-001"))[0] if one["call_id"] == call_id)


def unwatched(step) -> dict:
    """The step as a pull that holds no alert on its address both at or before its start and at or after its outcome lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_WATCHED}


@needs_opa
def test_a_file_from_one_hosts_sensor_writes_no_invisible_for_a_step_on_another_host(step):
    # A file from host a's sensor, three alerts from the guard's address to host a,
    # the first before the run and the last after it, covered the whole run by its span, and both steps on host b were
    # written `invisible`. Nothing in the file showed a sensor watching host b. Host a's step is judged as before.
    b1, b2 = on_host_b("c-b1"), on_host_b("c-b2")
    seen = alerts(line(shifted(step["start"], -1), "Debug"), line(inside(step), "Critical"), line(shifted(b2["end"], 1), "Debug"))
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in written] == [(step["call_entry"], "alerted")]
    assert statuses(b1) == statuses(b2) == [] and entry["data"]["known_source_alerts"] == 3
    assert not_judged == [unwatched(b1), unwatched(b2)]


@needs_opa
def test_a_two_line_file_dated_in_year_1_and_year_9999_writes_no_invisible_on_a_fresh_chain(verified, home, docker, clock):  # noqa: F811
    # A chain with no verdict yet, and a two-line file, year 1 and year 9999, one
    # line from a guard's source address. Its span covered every step, and every step was written `invisible`. With
    # neither line on the steps' address, nothing shows a sensor watching them; with both on it, the year 9999 line is
    # dated after the pull's own time, so it extends no span, and the pull entry counts it. The
    # span the pull entry records and the one ingest reads count no such line either, so the span ends in year 1
    # and every step lies outside it (NOT_COVERED).
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    for digest, dest in (("a", "192.0.2.20"), ("b", DEST)):
        bracket = alerts(line("0001-01-01T00:00:00Z", "Debug", sip=dest), line("9999-12-31T23:59:59Z", "Debug", cip="192.0.2.10", sip=dest))
        assert [at.year for at in joust.span(bracket)] == [1, 9999]
        written, not_judged, entry = joust.ingest("lab-001", bracket, "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and statuses(one) == statuses(two) == [], dest
        assert entry["data"]["known_source_alerts"] == 1 and entry["data"]["future_alerts"] == 1
        assert entry["data"]["last_alert"] == "0001-01-01T00:00:00.000000Z"
        assert not_judged == [{**{name: s[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED} for s in (one, two)]


@needs_opa
def test_an_aggregated_file_whose_alerts_on_a_steps_host_stop_before_it_writes_no_invisible_for_it(step):
    # One file aggregated from two hosts' sensors. Host a's alerts stop before its step starts,
    # host b's go on past it, so the file's span covered the step on host a and it was written `invisible`. Each step
    # needs its own address in the file on both sides of its window: the step on host b has it and is `invisible`.
    other = on_host_b("c-b1")
    host_a = [line(shifted(step["start"], -10**6), "Debug", cip="192.0.2.10")]
    host_b = [line(shifted(step["start"], -10**6), "Debug", sip=HOST_B), line(shifted(other["end"], 10**6), "Debug", sip=HOST_B)]
    written, not_judged, _ = joust.ingest("lab-001", alerts(*host_a, *host_b), "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in written] == [(other["call_entry"], "invisible")]
    assert statuses(step) == [] and not_judged == [unwatched(step)]


@needs_opa
def test_a_files_only_late_alert_on_a_steps_address_dated_after_the_pull_extends_no_span(step):
    # The file's only alert on the step's address after its outcome is stamped long after the
    # pull, by a sensor clock that runs ahead or by a forged line, and the step was written `invisible`. That alert
    # extends no span, and the pull entry counts it in `future_alerts`. Dated before the pull, the same alert shows
    # the sensor watching the address after the outcome, and the step is `invisible`.
    future = (BASE + timedelta(days=1)).strftime(FORMAT)[:-1] + "000Z"
    before = line(shifted(step["start"], -1), "Debug")
    # The late alert extends no span either, so a line to another host just after the
    # outcome keeps the step inside the file's span, and the reason is the one about its address.
    elsewhere = line(shifted(step["end"], 1), "Debug", sip="192.0.2.20")
    written, not_judged, entry = joust.ingest("lab-001", alerts(before, elsewhere, line(future, "Debug", cip="192.0.2.10")), "Warning", "a" * 64, SCOPE_SHA256)
    assert written == [] and statuses(step) == []
    assert entry["data"]["future_alerts"] == 1 and entry["time"] < chain_time(future)
    assert not_judged == [unwatched(step)]
    written, not_judged, entry = joust.ingest("lab-001", alerts(before, line(shifted(step["end"], 1), "Debug", cip="192.0.2.10")), "Warning", "b" * 64, SCOPE_SHA256)
    assert [v["data"]["status"] for v in written] == ["invisible"] and not_judged == [] and entry["data"]["future_alerts"] == 0


@needs_opa
def test_an_alert_dated_at_the_clock_reading_the_pulls_check_takes_is_not_future_and_one_a_microsecond_later_is(step):
    # Every future alert test dated its late alert far from the clock reading
    # `record_pull` takes under the lock, so the `>` and `<=` that split future alerts from the span were unpinned. The
    # held clock ticks one second per reading, and the check reads it once before the pull entry's own time.
    def reading(microseconds: int = 0) -> str:
        return shifted(audit.entries("lab-001")[-1]["time"], 10**6 + microseconds)

    before = line(shifted(step["start"], -1), "Debug")
    at = reading()
    written, not_judged, entry = joust.ingest("lab-001", alerts(before, line(at, "Debug", cip="192.0.2.10")), "Warning", "a" * 64, SCOPE_SHA256)
    assert (entry["data"]["future_alerts"], entry["data"]["last_alert"]) == (0, chain_time(at)) and entry["time"] > chain_time(at)
    assert [v["data"]["status"] for v in written] == ["invisible"] and not_judged == []
    # A line to another host just after the outcome keeps the step inside the span, so the reason is the watch one.
    late = reading(1)
    elsewhere = line(shifted(step["end"], 1), "Debug", sip="192.0.2.20")
    written, not_judged, entry = joust.ingest("lab-001", alerts(before, elsewhere, line(late, "Debug", cip="192.0.2.10")), "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unwatched(step)] and entry["data"]["future_alerts"] == 1


@needs_opa
def test_a_pull_entrys_span_counts_no_alert_dated_after_the_pull_so_a_blind_one_never_names_a_later_calls_reason(verified, home, docker, clock):  # noqa: F811
    # Only `_watched` left out the alerts dated after the pull. The pull entry's
    # last_alert was the year 9999 line, so a blind pull of a year 1 and year 9999 file, entered before any call, still
    # covered every later call, and `not_judged` listed each under NO_KNOWN_SOURCE, blaming a pull a call never met.
    # The span the entry records counts no such alert, so the call is listed under NO_PULL.
    bracket = alerts(line("0001-01-01T00:00:00Z", "Debug", cip="192.0.2.10"), line("9999-12-31T23:59:59Z", "Debug", cip="192.0.2.10"))
    blind = pulled("a", seen=bracket)
    assert (blind["data"]["known_source_alerts"], blind["data"]["future_alerts"]) == (0, 1)
    assert (blind["data"]["first_alert"], blind["data"]["last_alert"]) == ("0001-01-01T00:00:00.000000Z", "0001-01-01T00:00:00.000000Z")
    committed(verified)
    (one,) = joust.steps(audit.entries("lab-001"))[0]
    assert joust.not_judged(audit.entries("lab-001")) == [{**{name: one[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NO_PULL}]


@needs_opa
def test_a_pull_entered_before_a_call_never_gives_it_a_reason_even_when_all_its_alerts_are_dated_over_its_window(verified, home, docker, clock):  # noqa: F811
    # A file whose every alert is dated after the pull keeps them all in its span, and
    # this blind one's span, from half a second after the held clock's start to an hour on, holds the window of a call
    # run after it. A pull judges only the calls recorded before it, so it is no call's reason when it came first.
    soon, hour = (BASE + timedelta(milliseconds=500)).strftime(FORMAT), (BASE + timedelta(hours=1)).strftime(FORMAT)
    blind = pulled("a", seen=alerts(line(soon[:-1] + "000Z", "Debug", cip="192.0.2.10"), line(hour[:-1] + "000Z", "Debug", cip="192.0.2.10")))
    assert (blind["data"]["future_alerts"], blind["data"]["first_alert"], blind["data"]["last_alert"]) == (2, soon, hour)
    committed(verified)
    (one,) = joust.steps(audit.entries("lab-001"))[0]
    assert blind["data"]["first_alert"] <= one["start"] and one["end"] <= blind["data"]["last_alert"]
    assert joust.not_judged(audit.entries("lab-001")) == [{**{name: one[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NO_PULL}]


# --- a pull never lowers a verdict ----------------------------------------


def statuses(step) -> list[str]:
    """The status of each verdict entry the chain holds for the step, oldest first."""
    return [e["data"]["status"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT and e["data"]["call_entry"] == step["call_entry"]]


def lowered(step) -> dict:
    """The step as a pull that would have lowered its verdict lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.WOULD_LOWER}


@needs_opa
def test_a_two_line_file_that_brackets_every_step_never_lowers_an_alerted_verdict(step):
    # Failed before: a file of two Debug alerts, one in year 1 and one in year
    # 9999, brackets every window and matches nothing, and it wrote `invisible` over a step a real file had `alerted`.
    # A matched alert is evidence of detection; no alert in another file is no evidence against it.
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert first["data"]["status"] == "alerted"
    # From the step's own source address, so the chain knows the source, to its address outside its window, so the
    # file shows a sensor watching it. A line dated after the pull's own time extends no span
    # since then, so the late line is dated a microsecond after the step's outcome and not in year 9999.
    bracket = alerts(line("0001-01-01T00:00:00Z", "Debug"), line(shifted(step["end"], 1), "Debug"))
    assert joust.span(bracket)[0].year == 1
    written, not_judged, _ = joust.ingest("lab-001", bracket, "Warning", "b" * 64, SCOPE_SHA256)
    assert statuses(step) == ["alerted"]
    assert written == [] and not_judged == [lowered(step)]


@needs_opa
def test_a_file_with_a_quiet_stretch_over_a_step_never_lowers_its_alerted_verdict(step):
    # Scenario B: the sensor dropped events for a stretch while the step ran. Its file holds alerts before the
    # stretch and after it, so the step lies inside the file's span with no match, and it was written `invisible` over
    # the `alerted` an older file gave it.
    joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)
    # The step's own source address and address, outside its window, so they match nothing and show it watched.
    far = {"cip": SOURCE, "sip": DEST}
    before_gap = [line(shifted(step["start"], -(10**6) * n), "Notice", **far) for n in (3, 2, 1)]
    after_gap = [line(shifted(step["end"], 10**6 * n), "Notice", **far) for n in (1, 2, 3)]
    written, not_judged, _ = joust.ingest("lab-001", alerts(*before_gap, *after_gap), "Warning", "b" * 64, SCOPE_SHA256)
    assert statuses(step) == ["alerted"]
    assert written == [] and not_judged == [lowered(step)]


@needs_opa
def test_a_full_file_and_a_cut_one_leave_a_step_alerted_in_either_order(verified, home, docker, clock):  # noqa: F811
    # The full file holds a step's Critical alert and the Debug one beside it; the cut file lost the Critical line and
    # keeps the same span. Step one is pulled full then cut, step two cut then full, in the same two pulls. The cut
    # file wrote `logged_silent` over step one's `alerted`; now the step keeps it, and the rest of the pull, step two's
    # higher verdict, is still written and supersedes its older one.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]

    def full(s):
        return [line(inside(s), "Debug"), line(inside(s), "Critical")]

    def cut(s):
        return [line(inside(s), "Debug")]

    first, _, _ = joust.ingest("lab-001", alerts(*full(one), *cut(two), *edges(one, two)), "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in first] == [(one["call_entry"], "alerted"), (two["call_entry"], "logged_silent")]
    written, not_judged, _ = joust.ingest("lab-001", alerts(*cut(one), *full(two), *edges(one, two)), "Warning", "b" * 64, SCOPE_SHA256)
    assert statuses(one) == ["alerted"] and statuses(two) == ["logged_silent", "alerted"]
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["supersedes"]) for v in written] == [(two["call_entry"], "alerted", first[1]["seq"])]
    assert not_judged == [lowered(one)]


@needs_opa
def test_a_verdict_judged_before_a_higher_one_landed_is_not_written_over_it(step, monkeypatch):
    # Ingest read the step's older verdicts before it took the chain's lock. A pull that judged `logged_silent`
    # while the step had no verdict wrote it over an `alerted` another ingest wrote in between. The newest older
    # verdict the lock finds decides.
    real = joust.write

    def raced(engagement, verdicts, pull):
        # Another ingest writes the higher verdict after this one judged and before it writes.
        real(engagement, [joust.judge(step, alerts(line(inside(step), "Critical")), "Warning")], pulled("c"))
        return real(engagement, verdicts, pull)

    with monkeypatch.context() as patched:
        patched.setattr(joust, "write", raced)
        written, not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Debug")), "Warning", "b" * 64, SCOPE_SHA256)
    assert statuses(step) == ["alerted"]
    assert written == [] and not_judged == [lowered(step)]
    # Written straight to the chain, a verdict judged against no older one is held to the newest found under the lock.
    result = joust.write("lab-001", [joust.judge(step, alerts(line(inside(step), "Debug")), "Warning")], pulled("a"))
    assert statuses(step) == ["alerted"]
    assert result == ([], [lowered(step)])


@needs_opa
def test_logged_silent_never_lands_over_alerted_and_invisible_never_over_either(step):
    judged = {"invisible": joust.judge(step, [], "Warning"), "logged_silent": joust.judge(step, alerts(line(inside(step), "Debug")), "Warning"),
              "alerted": joust.judge(step, alerts(line(inside(step), "Critical")), "Warning")}
    results = [joust.write("lab-001", [judged[status]], joust.record_pull("lab-001", joust.prepare(alerts(line(inside(step)))), "Warning", f"{n:064x}", SCOPE_SHA256))
               for n, status in enumerate(("invisible", "invisible", "logged_silent", "invisible", "logged_silent", "alerted", "logged_silent",
                                           "invisible", "alerted"))]
    # A higher status is written and supersedes the newest older verdict; a lower one is not written, and nor is one
    # equal to the newest in every part, since it says nothing new.
    assert statuses(step) == ["invisible", "logged_silent", "alerted"]
    entries = [e for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT]
    assert [e["data"]["supersedes"] for e in entries] == [None, *(e["seq"] for e in entries[:-1])]
    assert [len(written) for written, _ in results] == [1, 0, 1, 0, 0, 1, 0, 0, 0]
    assert [skipped for _, skipped in results] == [[], [unchanged(step)], [], [lowered(step)], [unchanged(step)], [], [lowered(step)], [lowered(step)],
                                                    [unchanged(step)]]
    # Every other refusal is raised: a closed engagement takes no verdict, lower or not.
    last = pulled("f")
    shut = audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
    for status in joust.STATUSES:
        with pytest.raises(audit.AuditError, match=f"^engagement lab-001 was closed at audit chain entry {shut['seq']}"):
            joust.write("lab-001", [judged[status]], last)


@needs_opa
def test_an_invisible_verdict_never_supersedes_one_that_counted_a_more_severe_alert_with_no_usable_address(step):
    # File A covered the step, matched nothing, and held a Critical alert of a process rule
    # inside its window, so its verdict was `invisible` with that alert counted. File B, a second host's, also covered
    # the step and held no such alert. Its `invisible` with nothing counted superseded A's, and show printed the step as
    # plainly invisible while a Critical alert had fired inside its window. Between two `invisible` verdicts, the one
    # whose unattributed alerts are less severe, none being least, is the lower.
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")

    def counted(priority, digest):
        return joust.ingest("lab-001", alerts(no_address(inside(step), priority), *edges(step), known), "Warning", digest * 64, SCOPE_SHA256)

    plain = joust.ingest("lab-001", alerts(*edges(step), known), "Warning", "0" * 64, SCOPE_SHA256)
    assert [v["data"]["unattributed"] for v in plain[0]] == [NONE_COUNTED]
    # More severe, from none to Debug to Critical, is written and supersedes; equal in every part writes nothing
    # new.
    for priority, digest in (("Debug", "1"), ("Critical", "2")):
        (entry,), not_judged, _ = counted(priority, digest)
        assert not_judged == [] and entry["data"]["unattributed"] == {"count": 1, "highest_priority": priority}
    assert counted("Critical", "3")[:2] == ([], [unchanged(step)])
    held = statuses(step)
    # Less severe, or none, is not written, and the step keeps the verdict that counted the Critical alert.
    for written, not_judged, _ in (counted("Error", "4"), joust.ingest("lab-001", alerts(*edges(step), known), "Warning", "5" * 64, SCOPE_SHA256)):
        assert written == [] and not_judged == [lowered(step)]
    assert statuses(step) == held == ["invisible"] * 3
    (newest,) = joust.newest(audit.entries("lab-001"))
    assert newest["data"]["unattributed"] == {"count": 1, "highest_priority": "Critical"}
    # A matched alert still raises the step over any `invisible`, whatever either counts apart.
    (entry,), not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Debug"), *edges(step)), "Warning", "6" * 64, SCOPE_SHA256)
    assert not_judged == [] and (entry["data"]["status"], entry["data"]["unattributed"]) == ("logged_silent", NONE_COUNTED)


def unreadable(step) -> dict:
    """The step as a pull that found an older verdict of it this Knight cannot read lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.UNREADABLE_OLDER}


@needs_opa
@pytest.mark.parametrize("odd", [{"status": "seen"}, {"status": "ALERTED"}, {"status": None},
                                 {"unattributed": {"count": 1, "highest_priority": "Loud"}},
                                 {"unattributed": {"count": 1, "highest_priority": ["Critical"]}}, {"unattributed": "Critical"},
                                 # A highest priority, a `one_address` part and a count.
                                 {"highest_priority": "Bogus"}, {"one_address": {"count": 1, "highest_priority": "Loud"}}, {"one_address": "Critical"},
                                 {"unattributed": {"count": -1, "highest_priority": "Critical"}}, {"one_address": {"count": "1", "highest_priority": "Error"}},
                                 # A match count, at a lower status and at the highest.
                                 {"matched": "3"}, {"matched": -1}, {"status": "alerted", "highest_priority": "Critical", "matched": "3"}])
def test_no_verdict_is_written_over_an_older_one_whose_status_priority_or_count_this_knight_cannot_read(step, odd):
    # The mutation run over the fixes pinned the other answer: a status Knight does not write ranked nowhere and a
    # priority Falco does not name counted as none, so any verdict was written over such an entry. A
    # later Knight may write a status this one cannot read, and the chain takes an entry `write` would refuse
    # from a direct append, so no verdict of any status is written over one, and the step is listed UNREADABLE_OLDER.
    # `_unreadable` did not read `matched`, so a higher status was written over a match
    # count this Knight cannot read, and an equal one was listed WOULD_LOWER.
    judged = {"invisible": joust.judge(step, [], "Warning"), "logged_silent": joust.judge(step, alerts(line(inside(step), "Debug")), "Warning"),
              "alerted": joust.judge(step, alerts(line(inside(step), "Critical")), "Warning")}
    (first,), kept = joust.write("lab-001", [judged["invisible"]], pulled("a"))
    assert kept == [] and first["data"]["status"] == "invisible"
    audit.append("lab-001", joust.VERDICT, {**first["data"], **odd})
    for status, digest in zip(joust.STATUSES, "bcd", strict=True):
        assert joust.write("lab-001", [judged[status]], pulled(digest)) == ([], [unreadable(step)]), status
    assert len(statuses(step)) == 2


@needs_opa
def test_an_older_alerted_verdict_whose_highest_priority_this_knight_cannot_read_is_listed_unreadable(step):
    # `_unreadable` read the status and the unattributed priority alone, so an `alerted`
    # holding the highest priority `Bogus` ranked above Critical, a Critical verdict was listed WOULD_LOWER, and the
    # reader was told a verdict Knight cannot read stands as one this pull would lower.
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Notice"), *edges(step)), "Notice", "a" * 64, SCOPE_SHA256)[0]
    assert (first["data"]["status"], first["data"]["highest_priority"]) == ("alerted", "Notice")
    audit.append("lab-001", joust.VERDICT, {**first["data"], "highest_priority": "Bogus", "supersedes": first["seq"]})
    written, not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Notice", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unreadable(step)]
    assert joust.UNREADABLE_OLDER == "an older verdict of it holds a status or a priority or count this Knight cannot read, so no verdict is written over it"


@needs_opa
def test_an_older_verdict_from_before_the_unattributed_count_existed_is_still_read(step):
    # A guard on R3's refusal: a verdict written in the shape of 889e18e2, before `unattributed` and `one_address`
    # existed, holds no unattributed priority, which reads as none counted, so a new verdict still supersedes it.
    nothing = joust.judge(step, [], "Warning")
    (first,), kept = joust.write("lab-001", [nothing], pulled("a"))
    older = audit.append("lab-001", joust.VERDICT, {k: v for k, v in first["data"].items() if k not in ("unattributed", "one_address")})
    (second,), kept = joust.write("lab-001", [nothing], pulled("b"))
    assert kept == [] and second["data"]["supersedes"] == older["seq"]


@needs_opa
def test_an_older_verdict_of_a_status_this_knight_cannot_read_keeps_a_bracketing_file_off_the_step(step):
    # Scenario S7: the step holds `alerted`, a verdict entry for it with status `ALERTED` is
    # appended, and a two-line file that brackets the step, with one known source address, wrote `invisible` over both.
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    audit.append("lab-001", joust.VERDICT, {**first["data"], "status": "ALERTED"})
    bracket = alerts(line("0001-01-01T00:00:00Z", "Debug"), line(shifted(step["end"], 1), "Debug"))
    written, not_judged, _ = joust.ingest("lab-001", bracket, "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unreadable(step)]
    assert statuses(step) == ["alerted", "ALERTED"]


@needs_opa
def test_an_older_verdict_whose_call_entry_is_written_as_a_fraction_does_not_hide_an_older_alerted_one(step):
    # R3, the `call_entry` 3.0 variant of S7: `write` found the step's older verdicts by an equal call entry, so an
    # appended `invisible` naming it as 3.0 was its newest older verdict and a bracketing file wrote `invisible` over
    # the `alerted` that `newest`, which takes only a whole number, still showed. Every older verdict is compared now.
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    audit.append("lab-001", joust.VERDICT, {**first["data"], "call_entry": float(step["call_entry"]), "status": "invisible", "highest_priority": None,
                                            "matched": 0})
    bracket = alerts(line("0001-01-01T00:00:00Z", "Debug"), line(shifted(step["end"], 1), "Debug"))
    written, not_judged, _ = joust.ingest("lab-001", bracket, "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [lowered(step)]
    assert [e["seq"] for e in joust.newest(audit.entries("lab-001"))] == [first["seq"]]


@needs_opa
def test_an_older_alerted_verdict_behind_a_newer_logged_silent_one_is_never_lowered(step):
    # R3: only the newest older verdict was compared, so a `logged_silent` appended after the step's `alerted` let
    # another `logged_silent` land. The highest status among all older verdicts decides; one as high still supersedes
    # the newest.
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    quiet = audit.append("lab-001", joust.VERDICT, {**first["data"], "status": "logged_silent", "highest_priority": "Debug", "supersedes": first["seq"]})
    written, not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Debug"), *edges(step)), "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [lowered(step)]
    (entry,), not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Critical"), *edges(step)), "Warning", "c" * 64, SCOPE_SHA256)
    assert not_judged == [] and (entry["data"]["status"], entry["data"]["supersedes"]) == ("alerted", quiet["seq"])
    assert statuses(step) == ["alerted", "logged_silent", "alerted"]


# --- an equal status never weakens the detail --------------------------------------------


@needs_opa
def test_a_pull_of_equal_status_never_drops_a_more_severe_highest_priority_or_unattributed_note(step):
    # Scenario S10: the step holds `logged_silent`, highest Notice, with a Critical alert of no usable address
    # counted in its window. A file giving `logged_silent`, highest Debug, counting nothing apart, was written over it,
    # and show no longer said a Critical alert fired in the window. At an equal status a less severe highest priority,
    # or a less severe or (at one priority) smaller unattributed count, lowers the verdict, even beside a louder part.
    loud = no_address(inside(step), "Critical")
    (first,) = joust.ingest("lab-001", alerts(line(inside(step), "Notice"), loud, *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert (first["data"]["status"], first["data"]["highest_priority"], first["data"]["unattributed"]) == (
        "logged_silent", "Notice", {"count": 1, "highest_priority": "Critical"})
    for digest, seen in (("b", [line(inside(step), "Debug")]), ("c", [line(inside(step), "Debug"), loud]), ("d", [line(inside(step), "Notice")]),
                         ("e", [line(inside(step), "Notice"), no_address(inside(step), "Error")]), ("f", [line(inside(step), "Debug"), loud, loud])):
        written, not_judged, _ = joust.ingest("lab-001", alerts(*seen, *edges(step)), "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and not_judged == [lowered(step)], digest
    assert statuses(step) == ["logged_silent"]
    # As loud in every part, and louder in one, is written and supersedes.
    (louder,), not_judged, _ = joust.ingest("lab-001", alerts(line(inside(step), "Notice"), loud, loud, *edges(step)), "Warning", "0" * 64, SCOPE_SHA256)
    assert not_judged == [] and (louder["data"]["unattributed"], louder["data"]["supersedes"]) == ({"count": 2, "highest_priority": "Critical"}, first["seq"])


@needs_opa
def test_an_alerted_verdict_is_never_superseded_by_one_with_a_less_severe_highest_priority(step):
    # Scenario S10b: the step holds `alerted`, Critical, 3 matched. A file giving `alerted`, Warning, 1 matched,
    # was written over it. At an equal priority the match count is compared too, so a
    # cut file's one Critical match no longer supersedes three, and four do.
    critical = line(inside(step), "Critical")
    (first,) = joust.ingest("lab-001", alerts(critical, critical, critical, *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    for digest, seen in (("b", [line(inside(step), "Warning")]), ("c", [critical])):
        written, not_judged, _ = joust.ingest("lab-001", alerts(*seen, *edges(step)), "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and not_judged == [lowered(step)] and statuses(step) == ["alerted"], digest
    (again,), not_judged, _ = joust.ingest("lab-001", alerts(critical, critical, critical, critical, *edges(step)), "Warning", "d" * 64, SCOPE_SHA256)
    assert not_judged == [] and (again["data"]["highest_priority"], again["data"]["matched"], again["data"]["supersedes"]) == ("Critical", 4, first["seq"])


@needs_opa
def test_a_pull_of_equal_status_and_priority_never_drops_a_larger_match_count(step):
    # A file that matched two Debug alerts wrote `logged_silent`, 2 matched. A cut file of
    # the same sensor that kept one of them gave `logged_silent`, Debug, 1 matched, which was written over it, and show
    # said one alert was logged where two were.
    low = line(inside(step), "Debug")
    (first,) = joust.ingest("lab-001", alerts(low, low, *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert (first["data"]["status"], first["data"]["highest_priority"], first["data"]["matched"]) == ("logged_silent", "Debug", 2)
    written, not_judged, _ = joust.ingest("lab-001", alerts(low, *edges(step)), "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [lowered(step)] and statuses(step) == ["logged_silent"]


@needs_opa
def test_an_invisible_verdict_never_supersedes_one_that_counted_more_unattributed_alerts_of_the_same_priority(step):
    # R4: d375ab56 held `invisible` over `invisible` by the unattributed priority alone, so an equal priority with a
    # smaller count landed, from a file that watched the step and from one, with no known source, that adds only what
    # fired (R2) alike.
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")
    loud = no_address(inside(step), "Critical")
    (first,) = joust.ingest("lab-001", alerts(loud, loud, *edges(step), known), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert (first["data"]["status"], first["data"]["unattributed"]) == ("invisible", {"count": 2, "highest_priority": "Critical"})
    for digest, seen in (("b", [loud, *edges(step), known]), ("c", [loud])):
        written, not_judged, _ = joust.ingest("lab-001", alerts(*seen), "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and not_judged == [lowered(step)], digest
    assert statuses(step) == ["invisible"]


@needs_opa
def test_a_pull_of_equal_status_never_drops_a_more_severe_or_larger_one_address_count(step):
    # The same order for `one_address`: it never sets the status, and at an equal status a
    # less severe, or at one priority smaller, count of it lowers the verdict as `unattributed` does.
    critical, aside = line(inside(step), "Critical"), line(inside(step), "Critical", cip="10.9.9.9")
    (first,) = joust.ingest("lab-001", alerts(critical, aside, aside, *edges(step)), "Warning", "a" * 64, SCOPE_SHA256)[0]
    assert first["data"]["one_address"] == {"count": 2, "highest_priority": "Critical"}
    quieter = line(inside(step), "Error", cip="10.9.9.9")
    for digest, seen in (("b", [critical, aside]), ("c", [critical, quieter, quieter]), ("d", [critical])):
        written, not_judged, _ = joust.ingest("lab-001", alerts(*seen, *edges(step)), "Warning", digest * 64, SCOPE_SHA256)
        assert written == [] and not_judged == [lowered(step)], digest
    (louder,), not_judged, _ = joust.ingest("lab-001", alerts(critical, aside, aside, aside, *edges(step)), "Warning", "e" * 64, SCOPE_SHA256)
    assert not_judged == [] and (louder["data"]["one_address"]["count"], louder["data"]["supersedes"]) == (3, first["seq"])


# --- an equal verdict is not written -----------------------------------------------------


def unchanged(step) -> dict:
    """The step as a pull whose verdict equals its newest one lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NO_CHANGE}


@needs_opa
def test_the_same_alerts_in_files_that_differ_by_a_space_or_a_carriage_return_write_one_verdict_per_step(verified, home, docker, clock):  # noqa: F811
    # R6, scenario S19: repeats were stopped by the file's bytes alone, so the same three alerts in three files that
    # differ by one trailing space or one carriage return wrote 9 verdict entries for 3 steps, each superseding an equal
    # one. A verdict equal to the step's newest is not written, and the step is listed under NO_CHANGE.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    committed(verified, dict(SCAN, run_id="r2"))
    judged = joust.steps(audit.entries("lab-001"))[0]
    assert len(judged) == 3
    lines = [json.dumps(line(inside(one), "Warning")).encode() for one in judged]
    files = [b"\n".join(lines) + b"\n", b"\n".join(lines) + b" \n", b"\n".join(lines) + b"\r\n"]
    assert len({hashlib.sha256(raw).hexdigest() for raw in files}) == 3
    results = [joust.ingest("lab-001", parse.falco_json_v1(raw), "Warning", hashlib.sha256(raw).hexdigest(), SCOPE_SHA256) for raw in files]
    assert [len(written) for written, _, _ in results] == [3, 0, 0]
    assert [not_judged for _, not_judged, _ in results] == [[], [unchanged(one) for one in judged], [unchanged(one) for one in judged]]
    assert [statuses(one) for one in judged] == [["alerted"]] * 3 and len(pulls()) == 3
    # A verdict that differs from the newest in any one part it compares is still written: here the threshold alone.
    written, not_judged, _ = joust.ingest("lab-001", parse.falco_json_v1(files[0]), "Notice", "0" * 64, SCOPE_SHA256)
    assert not_judged == [] and [(v["data"]["status"], v["data"]["threshold"]) for v in written] == [("alerted", "Notice")] * 3


@needs_opa
def test_a_pull_with_no_alert_is_refused_and_writes_nothing(step):
    before = audit.read_text("lab-001")
    with pytest.raises(joust.JoustError, match=f"^{joust.NO_ALERTS}$"):
        joust.ingest("lab-001", [], "Warning", "d" * 64, SCOPE_SHA256)
    assert audit.read_text("lab-001") == before


@needs_opa
def test_a_bad_alert_is_refused_in_the_same_words_by_judge_and_ingest_before_any_pull_entry_is_written(step):
    # Alerts are read once, by prepare, before record_pull, so a bad one must be
    # refused before the chain is touched, in the words judge uses. No test held either: a prepare that dropped such an
    # alert, or a pull entry written over a partly read list, would have passed.
    good = alerts(line(inside(step)), *edges(step))
    for bad, words in ((dict(good[0], time=good[0]["time"][:-1]), "a sensor alert's time is not a UTC time"),
                       (dict(good[0], priority="critical"), "a sensor alert's priority is not a Falco priority name"),
                       ("not a record", "a sensor alert is not a record")):
        held = audit.read_text("lab-001")
        with pytest.raises(joust.JoustError, match=f"^{words}$"):
            joust.ingest("lab-001", [*good, bad], "Warning", "a" * 64, SCOPE_SHA256)
        assert audit.read_text("lab-001") == held and pulls() == []
        with pytest.raises(joust.JoustError, match=f"^{words}$"):
            joust.judge(step, [*good, bad], "Warning")


@needs_opa
def test_alerts_that_can_be_read_only_once_are_never_judged_as_no_alert(step):
    # The mutation run over the fixes: prepare reads the alerts twice, their times first and then the rest, and pairs
    # the two strictly. Alerts handed as an iterator are used up by the first reading, and without the strict pairing
    # the step would be judged as if the pull held no alert: `invisible`, from alerts that held a Critical match.
    # Today the strict pairing stops the call with an error of its own. A prepare that read such alerts into a list
    # first would judge them. Either is held here; `invisible` is not.
    seen = alerts(line(inside(step), "Critical"))
    assert joust.judge(step, seen, "Warning")["status"] == "alerted"
    try:
        verdict = joust.judge(step, iter(seen), "Warning")
    except (ValueError, joust.JoustError):
        pass
    else:
        assert verdict["status"] == "alerted"


@needs_opa
def test_a_pull_reads_each_alerts_time_rank_and_addresses_once_whatever_the_number_of_steps(verified, home, docker, monkeypatch, clock):  # noqa: F811
    # Failed before: judge read every alert's time, priority and two addresses again for
    # each step, so a file at its cap against many steps cost alerts times steps parses before any write. ingest now
    # reads each alert once, before the step loop, and its verdicts are the ones judge gives each step alone.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    committed(verified, dict(SCAN, run_id="r2"))
    judged = joust.steps(audit.entries("lab-001"))[0]
    assert len(judged) == 3
    # Each alert's addresses are in a spelling no step's chain entry holds, so a parse of one is told apart by its value.
    mapped = [dict(record, source_ip=f"::ffff:{one['source_address']}", dest_ip=f"::ffff:{one['address']}")
              for one, priority in zip(judged, ("Critical", "Notice", "Warning"), strict=True) for record in alerts(line(inside(one), priority))]
    around = [dict(record, dest_ip=f"::ffff:{record['dest_ip']}") for record in alerts(*edges(judged[0], judged[-1]))]
    seen = [around[0], *mapped, around[1]]
    from_alerts = {a[name] for a in seen for name in ("source_ip", "dest_ip")}
    expected = [joust.judge(one, seen, "Warning") for one in judged]
    counted = {"time": 0, "priority": 0, "address": 0}
    real_time, real_rank, real_address = joust._time, joust._rank, joust._address

    def time(value, what):
        counted["time"] += what == "a sensor alert's time"
        return real_time(value, what)

    def rank(priority, what):
        counted["priority"] += what == "a sensor alert's priority"
        return real_rank(priority, what)

    def address(value):
        counted["address"] += value in from_alerts
        return real_address(value)

    monkeypatch.setattr(joust, "_time", time)
    monkeypatch.setattr(joust, "_rank", rank)
    monkeypatch.setattr(joust, "_address", address)
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert counted == {"time": len(seen), "priority": len(seen), "address": 2 * len(seen)}
    assert not_judged == [] and [(v["data"]["status"], v["data"]["highest_priority"], v["data"]["matched"]) for v in written] == [
        (v["status"], v["highest_priority"], v["matched"]) for v in expected] == [("alerted", "Critical", 1), ("logged_silent", "Notice", 1), ("alerted", "Warning", 1)]


@needs_opa
def test_every_verdict_names_a_fidelity_from_the_closed_set(step):
    assert joust.FIDELITIES == ("tool_signature", "behavior", "emulated")
    assert joust.STATUSES == ("alerted", "logged_silent", "invisible")
    for seen in ([], alerts(line(inside(step), "Debug")), alerts(line(inside(step), "Emergency"))):
        verdict = joust.judge(step, seen, "Warning")
        # Every runnable profile runs a real tool, so every verdict of this pull request is the tool's own signature.
        assert verdict["fidelity"] == "tool_signature" and verdict["fidelity"] in joust.FIDELITIES and verdict["status"] in joust.STATUSES
    pull = pulled()
    (entry,), _ = joust.write("lab-001", [verdict], pull)
    assert entry["data"]["fidelity"] == "tool_signature"
    for bad in ("signature", "", None, "Tool_signature"):
        with pytest.raises(joust.JoustError, match="^a verdict's fidelity is not one Knight names$"):
            joust.write("lab-001", [dict(verdict, fidelity=bad)], pull)
    # The status, the highest priority, the match count and the threshold must agree, as judge gives them.
    alerted = joust.judge(step, alerts(line(inside(step), "Error")), "Warning")
    for bad in (dict(alerted, status="logged_silent"), dict(alerted, highest_priority="Debug"), dict(alerted, threshold="Critical"), dict(alerted, matched=0),
                dict(verdict, status="invisible"), dict(verdict, highest_priority=None), dict(verdict, status="unseen")):
        with pytest.raises(joust.JoustError, match="^a verdict's status"):
            joust.write("lab-001", [bad], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 1


# --- writing verdicts -------------------------------------------------------------------------------------------


@needs_opa
def test_a_second_pull_writes_a_newer_verdict_that_supersedes_the_first_and_edits_nothing(step):
    a, b, c = pulled("a"), pulled("b"), pulled("c")
    (first,), _ = joust.write("lab-001", [joust.judge(step, [], "Warning")], a)
    before = audit.read_text("lab-001")
    assert first["kind"] == joust.VERDICT and set(first["data"]) == VERDICT_KEYS
    assert first["data"]["supersedes"] is None and first["data"]["status"] == "invisible"
    # The pull's time is its own entry's, written before any verdict of it.
    assert first["data"]["pull"] == named(a) == {"entry": a["seq"], "time": a["time"], "file_sha256": "a" * 64, "alerts_read": 1} and a["time"] < first["time"]
    (second,), _ = joust.write("lab-001", [joust.judge(step, alerts(line(inside(step))), "Warning")], b)
    after = audit.read_text("lab-001")
    # Appended after every byte the chain held; the first verdict is still there as it was written.
    assert after.startswith(before) and after.count("\n") == before.count("\n") + 1
    assert second["data"]["supersedes"] == first["seq"] and second["data"]["status"] == "alerted"
    # A pull never lowers a verdict, so the third is `alerted` too.
    (third,), _ = joust.write("lab-001", [joust.judge(step, alerts(line(inside(step), "Critical")), "Warning")], c)
    assert third["data"]["supersedes"] == second["seq"]
    assert audit.verify(audit.chain_path("lab-001")) == third["seq"] + 1
    for bad in ({"file_sha256": "a" * 64, "alerts_read": 1}, None, dict(a, seq=True), dict(a, seq=-1), dict(a, time="yesterday"), dict(a, data=None),
                *(dict(a, data=dict(a["data"], **change)) for change in ({"file_sha256": "A" * 64}, {"file_sha256": "a" * 63}, {"alerts_read": -1},
                                                                         {"alerts_read": True}, {"alerts_read": None}))):
        with pytest.raises(joust.JoustError, match=f"^{joust.NOT_A_PULL}$"):
            joust.write("lab-001", [joust.judge(step, [], "Warning")], bad)


@needs_opa
def test_a_verdict_supersedes_only_its_own_steps_verdict_and_names_only_its_own_call(verified, home, docker, clock):  # noqa: F811
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    (a,), _ = joust.write("lab-001", [joust.judge(one, [], "Warning")], pulled("a"))
    pull = pulled("b")
    # Step one's second verdict differs from its first, so it is written.
    (b, c), _ = joust.write("lab-001", [joust.judge(two, [], "Warning"), joust.judge(one, alerts(line(inside(one))), "Warning")], pull)
    assert (a["data"]["call_entry"], b["data"]["call_entry"], c["data"]["call_entry"]) == (one["call_entry"], two["call_entry"], one["call_entry"])
    assert (b["data"]["supersedes"], c["data"]["supersedes"]) == (None, a["seq"])
    assert b["data"]["pull"] == c["data"]["pull"] != a["data"]["pull"]
    assert b["data"]["attack_ids"] == ["T1046"] and a["data"]["attack_ids"] == ["T1046", "T1595.001"]
    # A verdict carried to another call, or with any step field changed, names no judged step of this chain.
    length = len(audit.entries("lab-001"))
    good = joust.judge(one, [], "Warning")
    for forged in (dict(good, call_entry=two["call_entry"]), dict(good, start_entry=two["start_entry"]), dict(good, source_address="172.18.0.251"),
                   dict(good, address="172.18.0.3"), dict(good, call_id="c-other"), dict(good, attack_ids=["T1595"]),
                   dict(good, window=dict(good["window"], end=two["end"])), dict(good, call_entry=b["seq"])):
        with pytest.raises(audit.AuditError, match="^the verdict does not name a judged step of this chain$"):
            joust.write("lab-001", [forged], pull)
    with pytest.raises(joust.JoustError, match="^a pull names one step twice$"):
        joust.write("lab-001", [good, good], pull)
    assert len(audit.entries("lab-001")) == length


@needs_opa
def test_a_closed_engagement_takes_no_verdict(step):
    verdict = joust.judge(step, [], "Warning")
    pull = pulled()
    shut = audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
    with pytest.raises(audit.AuditError, match=f"^engagement lab-001 was closed at audit chain entry {shut['seq']}"):
        joust.write("lab-001", [verdict], pull)
    assert audit.entries("lab-001")[-1]["seq"] == shut["seq"]


@needs_opa
def test_a_closed_engagement_takes_no_pull_entry(step):
    # Every closed engagement test wrote its pull before the close entry, so nothing held
    # that the pull entry itself is refused once the chain is closed.
    shut = audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
    held = audit.read_text("lab-001")
    far = {"cip": "192.0.2.10", "sip": "192.0.2.20"}
    # A file that would judge no step, from no known source address, and one that would write a verdict.
    for seen in (alerts(line(inside(step), "Critical", **far), *edges(step)), alerts(line(inside(step), "Critical"), *edges(step))):
        with pytest.raises(audit.AuditError, match=f"^engagement lab-001 was closed at audit chain entry {shut['seq']}"):
            joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
        assert audit.read_text("lab-001") == held and audit.entries("lab-001")[-1]["seq"] == shut["seq"]


def marked() -> str:
    """The closed marker of lab-001 written alone, with no engagement_closed entry in its chain, and the words the
    chain refuses an entry in then (audit.marker_refusal)."""
    marker = audit.closed_path("lab-001")
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("")
    assert audit.closed_entry(audit.entries("lab-001")) is None
    return (f"engagement lab-001 is closed ({marker}): it takes no call, no claim and no new key, whatever its audit "
            "chain holds; reopening it needs a new engagement id")


@needs_opa
def test_an_engagement_with_a_closed_marker_alone_takes_no_verdict(step):
    # A5: audit.not_closed refuses on the closed marker as well as on the engagement_closed entry. The marker alone:
    # the verdict is refused in the marker's words and the chain is left byte for byte as it was. Failed first with
    # the check taken out of write's append.
    verdict = joust.judge(step, [], "Warning")
    pull = pulled()
    words = marked()
    held = audit.read_text("lab-001")
    with pytest.raises(audit.AuditError) as refused:
        joust.write("lab-001", [verdict], pull)
    assert str(refused.value) == words
    assert audit.read_text("lab-001") == held


@needs_opa
def test_an_engagement_with_a_closed_marker_alone_takes_no_pull_entry(step):
    # A5, as above, for the pull entry: with the marker alone, a file that would judge no step and one that would
    # write a verdict are each refused in the marker's words before any pull entry, and the chain is left byte for
    # byte as it was. Failed first with the check taken out of record_pull's append.
    words = marked()
    held = audit.read_text("lab-001")
    far = {"cip": "192.0.2.10", "sip": "192.0.2.20"}
    for seen in (alerts(line(inside(step), "Critical", **far), *edges(step)), alerts(line(inside(step), "Critical"), *edges(step))):
        with pytest.raises(audit.AuditError) as refused:
            joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
        assert str(refused.value) == words
        assert audit.read_text("lab-001") == held


@needs_opa
def test_a_pull_entry_is_refused_for_a_threshold_a_hash_or_alerts_out_of_shape_and_nothing_is_written(step):
    # The mutation run over the fixes: `ingest` and the command line check each of these before `record_pull` is
    # reached, so nothing held that the pull entry's own writer refuses them. An entry read for ever takes no threshold
    # Falco does not name, no hash that is not a SHA-256, and no alerts that `prepare` did not read.
    read = joust.prepare(alerts(line(inside(step), "Debug", cip=SOURCE, sip="192.0.2.20")))
    held = audit.read_text("lab-001")
    for threshold, file_sha256, scope_sha256, seen, words in (
            ("Loud", "a" * 64, SCOPE_SHA256, read, "the alert threshold is not a Falco priority name"),
            ("Warning", "a" * 63, SCOPE_SHA256, read, "the pull's file hash is not a SHA-256"),
            ("Warning", "a" * 64, "5" * 63, read, "the pull's scope hash is not a SHA-256"),
            ("Warning", "a" * 64, SCOPE_SHA256, [], joust.NO_ALERTS),
            # The alerts in a tuple, and beside one that is still the record the parser gave.
            ("Warning", "a" * 64, SCOPE_SHA256, tuple(read), joust.NO_ALERTS),
            ("Warning", "a" * 64, SCOPE_SHA256, [*read, *alerts(line(inside(step)))], joust.NO_ALERTS)):
        with pytest.raises(joust.JoustError, match=f"^{words}$"):
            joust.record_pull("lab-001", seen, threshold, file_sha256, scope_sha256)
        assert audit.read_text("lab-001") == held
    assert joust.record_pull("lab-001", read, "Warning", "a" * 64, SCOPE_SHA256)["data"]["known_source_alerts"] == 1


@needs_opa
def test_no_text_from_any_alert_field_reaches_the_chain(step):
    planted = line(inside(step), "Critical", rule=f"rule {CANARY}", output=f"output {CANARY}", tags=[f"tag {CANARY}", CANARY, "network"],
                   hostname=f"{CANARY}.lab.test", source=CANARY)
    planted["output_fields"].update({"proc.name": CANARY, "proc.cmdline": f"nmap {CANARY}", CANARY: CANARY})
    seen = alerts(planted)
    assert CANARY in json.dumps(seen)
    verdict = joust.judge(step, seen, "Warning")
    assert verdict["status"] == "alerted" and CANARY not in json.dumps(verdict)
    (entry,), _ = joust.write("lab-001", [verdict], pulled())
    assert set(entry["data"]) == VERDICT_KEYS
    assert CANARY not in audit.read_text("lab-001")


# --- a pull has an entry of its own ---------------------------------------


def already(step) -> dict:
    """The step as a pull of a file that already judged it lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.ALREADY_PULLED}


@needs_opa
def test_a_pull_writes_its_own_entry_first_with_exactly_the_keys_its_shape_names(step):
    # A pull left no entry of its own, so nothing named its threshold's scope, and each verdict carried only
    # a file hash and a count. Its entry is written first, and each verdict names it by number and time.
    far = {"cip": "192.0.2.10", "sip": "192.0.2.20"}
    seen = alerts(line(shifted(step["start"], -1), "Debug", cip=SOURCE, sip="192.0.2.20"), line(inside(step), "Critical"),
                  line(shifted(step["end"], 1), "Notice", **far), line("0001-01-01T00:00:00Z", "Debug", **far))
    held = len(audit.entries("lab-001"))
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert joust.PULL == "joust_pull" and entry["kind"] == joust.PULL and entry == pulls()[0] == audit.entries("lab-001")[held]
    # Two of the four alerts come from the step's own source address, which its call entry records.
    assert entry["data"] == {"file_sha256": "a" * 64, "alerts_read": 4, "first_alert": "0001-01-01T00:00:00.000000Z",
                             "last_alert": chain_time(shifted(step["end"], 1)), "threshold": "Warning", "scope_sha256": SCOPE_SHA256,
                             "known_source_alerts": 2, "future_alerts": 0, "unattributed": NONE_COUNTED}
    assert tuple(sorted(entry["data"])) == tuple(sorted(joust.PULL_FIELDS)) and joust.PULL_FIELDS[-2:] == ("future_alerts", "unattributed")
    (verdict,) = written
    assert not_judged == [] and verdict["seq"] == entry["seq"] + 1 and verdict["data"]["status"] == "alerted"
    assert verdict["data"]["pull"] == named(entry) == {"entry": entry["seq"], "time": entry["time"], "file_sha256": "a" * 64, "alerts_read": 4}


class Unpadded(datetime):
    """A time whose strftime writes a year below 1000 with no leading zeros, as the C library on Linux does for the
    Python before 3.14 that CI runs, so a test on a newer Python still sees what that one writes."""

    def strftime(self, fmt):
        return super().strftime(fmt.replace("%Y", str(self.year)))


@needs_opa
def test_a_pull_entry_holds_its_first_and_last_alert_in_the_chains_time_form_for_any_year(step):
    # record_pull wrote the pull's span with strftime, so a file whose alerts are stamped in the year 1
    # wrote a first_alert of '1-01-01T00:00:00.000000Z' on CI's Python, outside the chain's time form, into an entry
    # read for ever. Each time is now written field by field, as parse._falco_time writes one.
    assert Unpadded(1, 1, 1).strftime("%Y") == "1"
    debug = parse.FALCO_RANK["Debug"]
    read = [joust.Alert(Unpadded(999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC), debug, SOURCE, "192.0.2.20"),
            joust.Alert(Unpadded(1, 1, 1, tzinfo=UTC), debug, SOURCE, "192.0.2.20")]
    entry = joust.record_pull("lab-001", read, "Warning", "a" * 64, SCOPE_SHA256)
    assert (entry["data"]["first_alert"], entry["data"]["last_alert"]) == ("0001-01-01T00:00:00.000000Z", "0999-12-31T23:59:59.999999Z")
    assert all(joust.TIME.fullmatch(entry["data"][name]) for name in ("first_alert", "last_alert"))


@needs_opa
def test_a_verdict_whose_pull_names_no_pull_entry_of_this_chain_or_disagrees_with_it_is_refused(step):
    entry = pulled("a")
    good = joust.judge(step, alerts(line(inside(step))), "Warning")
    call = next(e for e in audit.entries("lab-001") if e["kind"] == "call")
    held = audit.read_text("lab-001")
    for wrong in (dict(entry, seq=call["seq"]), dict(entry, seq=entry["seq"] + 1), dict(entry, time=call["time"]),
                  dict(entry, data=dict(entry["data"], file_sha256="b" * 64)), dict(entry, data=dict(entry["data"], alerts_read=2))):
        with pytest.raises(audit.AuditError, match=f"^{joust.PULL_DISAGREES}$"):
            joust.write("lab-001", [good], wrong)
    # A verdict judged at another threshold than the one its pull entry records.
    with pytest.raises(audit.AuditError, match=f"^{joust.PULL_DISAGREES}$"):
        joust.write("lab-001", [joust.judge(step, alerts(line(inside(step))), "Critical")], entry)
    assert audit.read_text("lab-001") == held
    # The case above that names the call entry is refused on its time and data whatever its kind, so
    # an entry of another kind holding the pull entry's very data is named here, its number and time with it: the kind
    # alone decides it.
    other = audit.append("lab-001", "note", dict(entry["data"]))
    held = audit.read_text("lab-001")
    with pytest.raises(audit.AuditError, match=f"^{joust.PULL_DISAGREES}$"):
        joust.write("lab-001", [good], dict(entry, seq=other["seq"], time=other["time"]))
    assert audit.read_text("lab-001") == held
    (written,), _ = joust.write("lab-001", [good], entry)
    assert written["data"]["pull"] == named(entry)


@needs_opa
def test_the_same_file_pulled_again_writes_one_pull_entry_more_and_no_second_verdict(verified, home, docker, clock):  # noqa: F811
    # The same file ingested twice wrote a second verdict per step, each superseding the first. A step that
    # holds any verdict from this file, the newest or an older one, is skipped.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    seen = alerts(line(inside(one), "Warning"), *edges(one, two))
    first, _, a = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert [v["data"]["status"] for v in first] == ["alerted", "invisible"]
    # Another file raises step two; step two's newest verdict is then from it, and its older one from the first file.
    (raised,), _, _ = joust.ingest("lab-001", alerts(line(inside(two), "Critical")), "Warning", "b" * 64, SCOPE_SHA256)
    assert raised["data"]["call_entry"] == two["call_entry"]
    before = [e["seq"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT]
    written, not_judged, again = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [already(one), already(two)]
    assert [e["seq"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT] == before
    assert [e["seq"] for e in pulls()] == [a["seq"], a["seq"] + 3, again["seq"]] and again["seq"] == audit.entries("lab-001")[-1]["seq"]


@needs_opa
def test_a_pull_cut_short_by_a_failed_write_is_finished_by_ingesting_the_file_again(verified, home, docker, monkeypatch, clock):  # noqa: F811
    # Verdicts are one append each, so a lock timeout or a close after the third left three of four in the
    # chain. The same file ingested again writes only the missing step.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    committed(verified, dict(SCAN, run_id="r2"))
    committed(verified, dict(SCAN, tool="naabu", run_id="r2"))
    judged = joust.steps(audit.entries("lab-001"))[0]
    assert len(judged) == 4
    seen = alerts(*(line(inside(one), "Warning") for one in judged))
    real, counted = audit.append, itertools.count(1)

    def failing(engagement, kind, data, *a, **k):
        if kind == joust.VERDICT and next(counted) == 4:
            raise audit.AuditError("the audit chain's lock was not taken in time")
        return real(engagement, kind, data, *a, **k)

    with monkeypatch.context() as patched:
        patched.setattr(audit, "append", failing)
        with pytest.raises(audit.AuditError, match="^the audit chain's lock was not taken in time$"):
            joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert [e["data"]["call_entry"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT] == [one["call_entry"] for one in judged[:3]]
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["pull"]) for v in written] == [(judged[3]["call_entry"], "alerted", named(entry))]
    assert not_judged == [already(one) for one in judged[:3]] and len(pulls()) == 2
    assert [statuses(one) for one in judged] == [["alerted"]] * 4


@needs_opa
def test_a_pull_that_judges_no_step_still_leaves_its_entry(step):
    # A file that covers no step was sealed, and no chain entry named it. Its alerts are from the step's own
    # source address to another host, so the pull names a source the chain knows (condition 5) and covers no step.
    far = {"cip": SOURCE, "sip": "192.0.2.20"}
    seen = alerts(line(shifted(step["end"], 10**6), "Debug", **far), line(shifted(step["end"], 2 * 10**6), "Debug", **far))
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [{**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED}]
    assert pulls() == [entry] and entry == audit.entries("lab-001")[-1]
    assert (entry["data"]["file_sha256"], entry["data"]["alerts_read"], entry["data"]["known_source_alerts"]) == ("a" * 64, 2, 2)


@needs_opa
def test_another_scope_for_the_same_file_cannot_rewrite_a_verdict_and_each_pull_records_its_own_scope(step):
    # A scope for the same engagement with another alert_priority, given with the same file, rewrote every matched
    # step, and nothing tied a verdict to the scope. Here the second scope would raise the step: it is not written.
    seen = alerts(line(inside(step), "Warning"), *edges(step))
    (first,), _, _ = joust.ingest("lab-001", seen, "Emergency", "a" * 64, "5" * 64)
    assert first["data"]["status"] == "logged_silent"
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "a" * 64, "6" * 64)
    assert written == [] and not_judged == [already(step)] and statuses(step) == ["logged_silent"]
    assert [(e["data"]["threshold"], e["data"]["scope_sha256"]) for e in pulls()] == [("Emergency", "5" * 64), ("Warning", "6" * 64)]


# --- a pull with no known source address ----------------------------------


def no_source(step) -> dict:
    """The step as a pull in which no alert names a source address the engagement's calls used lists it."""
    return {**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NO_KNOWN_SOURCE}


@needs_opa
def test_an_alert_with_no_source_address_is_never_a_known_source_beside_a_call_refused_before_its_commit(verified, home, docker, clock):  # noqa: F811
    # A call refused before its commit records no source address, so the set of known
    # source addresses held a missing one, and only its removal kept an alert with no source address (a process or a
    # file rule) from counting as known. Every other test had calls that all carried one.
    committed(verified)
    refused = run.execute(dict(SCAN, tool="testssl"), verified[0], verified[2])
    assert refused.status == "refused"
    entries = audit.entries("lab-001")
    assert next(e for e in reversed(entries) if e["kind"] == "call")["data"].get("source_address") is None
    (one,) = joust.steps(entries)[0]
    seen = alerts(line(inside(one), "Critical", cip="192.0.2.10"), no_address(inside(one), "Critical"), *edges(one))
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0 and written == [] and statuses(one) == []
    assert [row["reason"] for row in not_judged] == [joust.NO_KNOWN_SOURCE, joust.NOT_COMMITTED] and not_judged[0] == no_source(one)
    assert [row["reason"] for row in joust.not_judged(audit.entries("lab-001"))] == [joust.NO_KNOWN_SOURCE, joust.NOT_COMMITTED]


@needs_opa
def test_write_refuses_a_verdict_whose_pull_entry_counts_no_alert_from_a_known_source_address(step):
    # Condition 5 was held only by ingest, which skips write for such a pull. write, the documented
    # writer, checked the pull entry's time, hash, count and threshold under the lock, and wrote `invisible` from a pull
    # of a sensor behind address translation when a caller handed it one. Its own check now refuses the verdict.
    # The refusal lists the step, as never-lowers does, so the rest of a pull is still
    # written; a pull entry whose count is not a whole number is still raised.
    translated = pulled("b", seen=alerts(line(inside(step), "Critical", cip="192.0.2.10"), line(shifted(step["end"], 1), "Debug", cip="192.0.2.10")))
    assert translated["data"]["known_source_alerts"] == 0
    held = audit.read_text("lab-001")
    for verdict in (joust.judge(step, [], "Warning"), joust.judge(step, alerts(line(inside(step), "Critical")), "Warning")):
        assert joust.write("lab-001", [verdict], translated) == ([], [no_source(step)])
    assert audit.read_text("lab-001") == held
    odd = audit.append("lab-001", joust.PULL, {**translated["data"], "file_sha256": "d" * 64, "known_source_alerts": "1"})
    with pytest.raises(audit.AuditError, match=f"^{joust.NO_KNOWN_SOURCE}$"):
        joust.write("lab-001", [joust.judge(step, [], "Warning")], odd)
    # One alert from the step's own source address in the pull is enough.
    known = pulled("c", seen=alerts(line(inside(step), "Critical", cip="192.0.2.10"), line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")))
    assert known["data"]["known_source_alerts"] == 1
    (entry,), kept = joust.write("lab-001", [joust.judge(step, [], "Warning")], known)
    assert kept == [] and entry["data"]["pull"] == named(known)


@needs_opa
def test_a_pull_whose_alerts_all_carry_another_source_address_judges_no_step_and_keeps_its_entry(verified, home, docker, clock):  # noqa: F811
    # Question 5, ruled: a sensor behind address translation logs every alert of Knight's traffic from the translated
    # address, so its alerts match no call, and its file covering two steps wrote `invisible` for both. That is a claim
    # the sensor cannot make: the pull judges nothing, says why for every judged step, and keeps its entry.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    (older,), _, _ = joust.ingest("lab-001", alerts(line(inside(one), "Critical"), *edges(one)), "Warning", "a" * 64, SCOPE_SHA256)
    assert older["data"]["status"] == "alerted"
    translated = "192.0.2.10"
    seen = alerts(line(inside(one), "Critical", cip=translated), line(inside(two), "Critical", cip=translated), *edges(one, two))
    held = [e["seq"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT]
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "b" * 64, SCOPE_SHA256)
    assert (entry["kind"], entry["data"]["file_sha256"], entry["data"]["alerts_read"], entry["data"]["known_source_alerts"]) == (joust.PULL, "b" * 64, 4, 0)
    # Every judged step is listed under the one reason, the step with an older verdict and the one with none alike.
    assert written == [] and not_judged == [no_source(one), no_source(two)]
    assert [e["seq"] for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT] == held and audit.entries("lab-001")[-1] == entry
    assert statuses(one) == ["alerted"] and statuses(two) == []
    # One alert from a source address a call used is enough: the same file with it beside the others is judged as
    # before, step two `invisible` and step one kept at its older `alerted`.
    known = alerts(line(inside(two), "Debug", cip=SOURCE, sip="192.0.2.20"))
    written, not_judged, entry = joust.ingest("lab-001", [*seen, *known], "Warning", "c" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 1
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in written] == [(two["call_entry"], "invisible")] and not_judged == [lowered(one)]


@needs_opa
def test_only_a_call_entrys_source_address_makes_an_alert_one_from_a_known_source(step):
    # The mutation run over the fixes: every test's source addresses came from call entries, so nothing held that a
    # source address an entry of another kind names is not a known one. Only a call entry records the address a guard
    # gave its tool.
    translated = "192.0.2.10"
    audit.append("lab-001", "note", {"source_address": translated})
    entry = pulled("a", seen=alerts(line(inside(step), "Critical", cip=translated), line(shifted(step["end"], 1), "Debug", cip=translated)))
    assert entry["data"]["known_source_alerts"] == 0
    assert pulled("b", seen=alerts(line(inside(step), "Critical", cip=translated), line(inside(step), "Debug")))["data"]["known_source_alerts"] == 1


@needs_opa
def test_a_step_with_no_verdict_is_listed_under_no_known_source_only_when_a_pull_entry_that_counts_none_covered_it(step):
    # The mutation run over the fixes: `not_judged` names NO_KNOWN_SOURCE for a step inside the span of a pull entry
    # that counts no alert from a known source address, and nothing held that no other entry does that.
    around = (shifted(step["start"], -1), shifted(step["end"], 1))

    def listed() -> list[str]:
        return [row["reason"] for row in joust.not_judged(audit.entries("lab-001"))]

    # A pull that knew a source address and covers the step, cut short before its verdict was written.
    known = pulled("a", seen=alerts(*(line(at, "Debug", cip=SOURCE, sip="192.0.2.20") for at in around)))
    assert known["data"]["known_source_alerts"] == 2 and listed() == [joust.NO_PULL]
    # An entry of another kind holding the data of a pull that counts none and covers the step: its kind alone rules it out.
    audit.append("lab-001", "note", {**known["data"], "known_source_alerts": 0})
    assert listed() == [joust.NO_PULL]
    # A pull entry that counts none and does not cover the step, its last alert inside the step's window.
    pulled("b", seen=alerts(line(around[0], "Debug", cip="192.0.2.10"), line(inside(step), "Debug", cip="192.0.2.10")))
    assert listed() == [joust.NO_PULL]
    # A pull entry that counts none and covers the step.
    blind = pulled("c", seen=alerts(*(line(at, "Debug", cip="192.0.2.10") for at in around)))
    assert blind["data"]["known_source_alerts"] == 0 and listed() == [joust.NO_KNOWN_SOURCE]


@needs_opa
def test_the_newest_pull_entry_that_covers_a_step_with_no_verdict_gives_its_reason(step):
    # Once a pull entry that counts no alert from a known source address covered a step,
    # the step was listed under NO_KNOWN_SOURCE for good, even after a later pull that knew one covered it too and wrote
    # nothing for it. The newest pull entry whose span covers the step gives the reason.
    around = (shifted(step["start"], -1), shifted(step["end"], 1))

    def listed() -> list[str]:
        return [row["reason"] for row in joust.not_judged(audit.entries("lab-001"))]

    pulled("a", seen=alerts(*(line(at, "Debug", cip="192.0.2.10") for at in around)))
    assert listed() == [joust.NO_KNOWN_SOURCE]
    pulled("b", seen=alerts(*(line(at, "Debug", cip=SOURCE, sip="192.0.2.20") for at in around)))
    assert listed() == [joust.NO_PULL]
    # A later pull entry that counts none and does not cover the step leaves the reason as the covering one gave it.
    pulled("c", seen=alerts(line(around[0], "Debug", cip="192.0.2.10"), line(inside(step), "Debug", cip="192.0.2.10")))
    assert listed() == [joust.NO_PULL]
    pulled("d", seen=alerts(*(line(at, "Debug", cip="192.0.2.10") for at in around)))
    assert listed() == [joust.NO_KNOWN_SOURCE]


# --- alerts with no usable address, whatever the pull's coverage -------------------------


def plainly_invisible(step) -> dict:
    """The step written `invisible` by a file from its own source address that shows its address watched on both sides
    of its window and holds no alert with no usable address."""
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")
    (entry,), _, _ = joust.ingest("lab-001", alerts(*edges(step), known), "Warning", "0" * 64, SCOPE_SHA256)
    assert (entry["data"]["call_entry"], entry["data"]["status"], entry["data"]["unattributed"]) == (step["call_entry"], "invisible", NONE_COUNTED)
    return entry


@needs_opa
def test_a_file_of_process_and_file_rule_alerts_adds_its_critical_one_to_a_step_already_invisible(step):
    # File A wrote the step `invisible`. File E holds only alerts of process and file rules,
    # which name no address, one of them Critical inside the step's window. E names no known source address, so it
    # judged nothing, and the step still read as plainly `invisible`. Its pull entry now counts the file's alerts with no
    # usable address, and the step gets a superseding `invisible` that carries the ones inside its window.
    older = plainly_invisible(step)
    process = alerts(no_address(shifted(step["start"], -10**6), "Debug"), no_address(inside(step), "Critical"), no_address(inside(step), "Notice"))
    written, not_judged, entry = joust.ingest("lab-001", process, "Warning", "e" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0 and not_judged == []
    assert [(v["data"]["status"], v["data"]["unattributed"], v["data"]["supersedes"], v["data"]["pull"]) for v in written] == [
        ("invisible", {"count": 2, "highest_priority": "Critical"}, older["seq"], named(entry))]
    assert entry["data"]["unattributed"] == {"count": 3, "highest_priority": "Critical"}
    # Never-lowers still holds it: a file of such alerts less severe than the one counted writes nothing.
    written, not_judged, _ = joust.ingest("lab-001", alerts(no_address(inside(step), "Error")), "Warning", "f" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [lowered(step)] and statuses(step) == ["invisible", "invisible"]


@needs_opa
def test_a_file_of_process_and_file_rule_alerts_pulled_before_the_step_is_invisible_adds_its_alert_when_pulled_again(step):
    # File E first, then file A. E judged nothing, A wrote `invisible`, and E's Critical
    # alert inside the window was recorded nowhere. E's pull entry counts it now; the step holds no verdict then, so
    # E writes none (condition 5). Pulled again once A wrote the step `invisible`, E adds it, and only once.
    process = alerts(no_address(inside(step), "Critical"))
    written, not_judged, first = joust.ingest("lab-001", process, "Warning", "e" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [no_source(step)] and first["data"]["unattributed"] == {"count": 1, "highest_priority": "Critical"}
    older = plainly_invisible(step)
    written, not_judged, again = joust.ingest("lab-001", process, "Warning", "e" * 64, SCOPE_SHA256)
    assert not_judged == [] and [(v["data"]["unattributed"], v["data"]["supersedes"], v["data"]["pull"]) for v in written] == [
        ({"count": 1, "highest_priority": "Critical"}, older["seq"], named(again))]
    written, not_judged, _ = joust.ingest("lab-001", process, "Warning", "e" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [already(step)] and statuses(step) == ["invisible", "invisible"]


@needs_opa
def test_a_file_that_starts_inside_an_invisible_steps_window_adds_its_alert_with_no_usable_address(verified, home, docker, clock):  # noqa: F811
    # File B starts inside step one's window with a Critical alert that names no address,
    # so step one was not covered (NOT_COVERED) and the alert was recorded nowhere. Step one already holds `invisible`,
    # so B adds it. Step two holds no verdict: B's alert of that kind inside its window writes nothing for it.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    older = plainly_invisible(one)
    # The pull entry counts over the whole file, and an alert with one of its two addresses missing counts too.
    seen = alerts(no_address(inside(one), "Critical"), no_address(inside(two), "Critical"), line(shifted(two["end"], 1), "Debug", sip="192.0.2.20"),
                  line(shifted(two["end"], 2), "Emergency", cip="192.0.2.10", sip=None))
    written, not_judged, entry = joust.ingest("lab-001", seen, "Warning", "b" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 1 and entry["data"]["unattributed"] == {"count": 3, "highest_priority": "Emergency"}
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["unattributed"], v["data"]["supersedes"]) for v in written] == [
        (one["call_entry"], "invisible", {"count": 1, "highest_priority": "Critical"}, older["seq"])]
    assert not_judged == [unwatched(two)] and statuses(two) == []


@needs_opa
def test_a_pull_with_no_known_source_adds_to_an_invisible_step_and_writes_nothing_for_any_other(verified, home, docker, clock):  # noqa: F811
    # The one exception: a pull that names no known source address writes only an
    # `invisible` that adds its alerts with no usable address over a step whose newest verdict is `invisible`. For a
    # step with no verdict, or one `alerted` or `logged_silent`, it writes nothing, and write's own check holds it.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    committed(verified, dict(SCAN, run_id="r2"))
    committed(verified, dict(SCAN, tool="naabu", run_id="r2"))
    none, loud, quiet, plain = joust.steps(audit.entries("lab-001"))[0]
    first, _, _ = joust.ingest("lab-001", alerts(line(inside(loud), "Critical"), line(inside(quiet), "Debug"), *edges(plain)), "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in first] == [
        (loud["call_entry"], "alerted"), (quiet["call_entry"], "logged_silent"), (plain["call_entry"], "invisible")]
    process = alerts(*(no_address(inside(one), "Critical") for one in (none, loud, quiet, plain)))
    written, not_judged, entry = joust.ingest("lab-001", process, "Warning", "e" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["unattributed"]) for v in written] == [
        (plain["call_entry"], "invisible", {"count": 1, "highest_priority": "Critical"})]
    assert not_judged == [no_source(none), no_source(loud), no_source(quiet)]
    assert [statuses(one) for one in (none, loud, quiet, plain)] == [[], ["alerted"], ["logged_silent"], ["invisible", "invisible"]]
    # Handed straight to write with such a pull, any other verdict is refused under the lock, and the step is listed.
    blind = pulled("f", seen=process)
    held = audit.read_text("lab-001")
    for one, verdict in ((none, joust.judge(none, process, "Warning")), (loud, joust.judge(loud, process, "Warning")),
                         (quiet, joust.judge(quiet, process, "Warning")), (plain, joust.judge(plain, [], "Warning")),
                         (plain, joust.judge(plain, alerts(line(inside(plain), "Critical")), "Warning"))):
        assert joust.write("lab-001", [verdict], blind) == ([], [no_source(one)])
    assert audit.read_text("lab-001") == held


@needs_opa
def test_a_file_of_process_and_file_rule_alerts_adds_its_alert_to_a_step_whose_invisible_counted_a_one_address_alert(step):
    # File A watched the step, matched nothing and counted a Critical
    # alert to the step's address from another source in `one_address`. File E holds only process and file rule alerts,
    # one Critical inside the window. E names no usable address pair, so its verdict counted no `one_address` alert,
    # never-lowers held that part quieter, the step was listed WOULD_LOWER, and E's alert was recorded against no step.
    # A pull that only adds what fired keeps the older `one_address`, which it cannot speak for.
    aside = {"count": 1, "highest_priority": "Critical"}
    (older,), _, _ = joust.ingest("lab-001", watched_with(step, line(inside(step), "Critical", cip="198.51.100.9")), "Warning", "a" * 64, SCOPE_SHA256)
    assert (older["data"]["status"], older["data"]["one_address"], older["data"]["unattributed"]) == ("invisible", aside, NONE_COUNTED)
    written, not_judged, entry = joust.ingest("lab-001", alerts(no_address(inside(step), "Critical")), "Warning", "e" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0 and not_judged == []
    assert [(v["data"]["status"], v["data"]["unattributed"], v["data"]["one_address"], v["data"]["supersedes"]) for v in written] == [
        ("invisible", {"count": 1, "highest_priority": "Critical"}, aside, older["seq"])]


@needs_opa
def test_a_blind_pull_whose_one_exception_no_longer_holds_under_the_lock_lists_the_step_and_writes_the_rest(verified, home, docker, clock):  # noqa: F811
    # Ingest takes the steps whose newest verdict is `invisible` before the lock, and
    # `newest` reads only a whole call entry, while `write` finds the older verdicts by an equal one. With an `alerted`
    # appended for step one as call entry 1.0, the pull's exception no longer held under the lock, write's check refused
    # with nothing listed, the refusal was raised, and step two's verdict after it was never written. The step is now
    # listed under NO_KNOWN_SOURCE and the rest of the pull is written.
    committed(verified)
    committed(verified, dict(SCAN, tool="naabu"))
    one, two = joust.steps(audit.entries("lab-001"))[0]
    first, _, _ = joust.ingest("lab-001", alerts(*edges(one, two), line(shifted(two["end"], 1), "Debug", sip="192.0.2.20")), "Warning", "a" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in first] == [(one["call_entry"], "invisible"), (two["call_entry"], "invisible")]
    audit.append("lab-001", joust.VERDICT, {**first[0]["data"], "call_entry": float(one["call_entry"]), "status": "alerted", "highest_priority": "Critical",
                                            "matched": 1})
    written, not_judged, entry = joust.ingest("lab-001", alerts(no_address(inside(one), "Critical"), no_address(inside(two), "Critical")), "Warning",
                                              "e" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0 and not_judged == [no_source(one)]
    assert [(v["data"]["call_entry"], v["data"]["unattributed"], v["data"]["supersedes"]) for v in written] == [
        (two["call_entry"], {"count": 1, "highest_priority": "Critical"}, first[1]["seq"])]


@needs_opa
def test_a_watched_pull_that_adds_a_critical_alert_with_no_usable_address_keeps_the_older_one_address_count(step):
    # File A watched the step and counted a Warning alert to its address from another
    # source in `one_address`. File B, from a known source, watched it too and held a Critical process rule alert in its
    # window and no such alert. Only a blind pull kept the louder older count, so B's verdict was quieter in
    # `one_address`, listed WOULD_LOWER, and its Critical alert was recorded against no step.
    aside = {"count": 1, "highest_priority": "Warning"}
    (older,), _, _ = joust.ingest("lab-001", watched_with(step, line(inside(step), "Warning", cip="198.51.100.9")), "Warning", "a" * 64, SCOPE_SHA256)
    assert (older["data"]["status"], older["data"]["one_address"], older["data"]["unattributed"]) == ("invisible", aside, NONE_COUNTED)
    written, not_judged, entry = joust.ingest("lab-001", watched_with(step, no_address(inside(step), "Critical")), "Warning", "b" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 1 and not_judged == []
    assert [(v["data"]["status"], v["data"]["unattributed"], v["data"]["one_address"], v["data"]["supersedes"]) for v in written] == [
        ("invisible", {"count": 1, "highest_priority": "Critical"}, aside, older["seq"])]


@needs_opa
def test_a_blind_pull_whose_one_address_is_louder_keeps_the_older_louder_unattributed_count(step):
    # The step holds `invisible` with a Critical alert of no usable address counted. A
    # file from a sensor behind address translation holds one such Warning alert and two Critical alerts to the step's
    # address from the translated source in its window. `_kept_aside` kept only the older `one_address`, so the verdict
    # was quieter in `unattributed`, listed WOULD_LOWER, and the Critical sighting of the step's own traffic was dropped.
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")
    (older,), _, _ = joust.ingest("lab-001", alerts(no_address(inside(step), "Critical"), *edges(step), known), "Warning", "a" * 64, SCOPE_SHA256)
    assert older["data"]["unattributed"] == {"count": 1, "highest_priority": "Critical"}
    translated = line(inside(step), "Critical", cip="198.51.100.9")
    written, not_judged, entry = joust.ingest("lab-001", alerts(no_address(inside(step), "Warning"), translated, translated), "Warning", "e" * 64, SCOPE_SHA256)
    assert entry["data"]["known_source_alerts"] == 0 and not_judged == []
    assert [(v["data"]["status"], v["data"]["unattributed"], v["data"]["one_address"], v["data"]["supersedes"]) for v in written] == [
        ("invisible", {"count": 1, "highest_priority": "Critical"}, {"count": 2, "highest_priority": "Critical"}, older["seq"])]


@needs_opa
def test_a_blind_pull_that_adds_nothing_under_another_threshold_writes_no_verdict(step):
    # The step holds `invisible` with a Critical alert of no usable address counted,
    # from a known pull under threshold Warning. A rotated copy of a file with no known source, one line longer, holds
    # the same alert, and is pulled under threshold Error. Its verdict differed from the newest in threshold alone, so
    # NO_CHANGE missed it and it was written, naming a blind pull that added nothing. It is listed NO_KNOWN_SOURCE.
    known = line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")
    joust.ingest("lab-001", alerts(no_address(inside(step), "Critical"), *edges(step), known), "Warning", "a" * 64, SCOPE_SHA256)
    rotated = alerts(no_address(shifted(step["start"], -10**6), "Debug"), no_address(inside(step), "Critical"))
    written, not_judged, _ = joust.ingest("lab-001", rotated, "Error", "e" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [no_source(step)]
    # Under the same threshold it equals the newest, as before.
    written, not_judged, _ = joust.ingest("lab-001", rotated, "Warning", "f" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unchanged(step)] and statuses(step) == ["invisible"]


@needs_opa
def test_a_known_pull_that_does_not_watch_an_invisible_step_and_counts_no_alert_with_no_usable_address_writes_nothing(step):
    # The R2 exception holds only for a pull whose alerts with no usable address fall in
    # the step's window. This one names a known source and an alert to the step's address from another source inside
    # its window, and none on its address outside it, so it shows the step unwatched and adds nothing R2 allows.
    plainly_invisible(step)
    seen = alerts(line(shifted(step["start"], -1), "Debug", sip="192.0.2.20"), line(shifted(step["end"], 1), "Debug", sip="192.0.2.20"),
                  line(inside(step), "Critical", cip="198.51.100.9"))
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "b" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unwatched(step)] and statuses(step) == ["invisible"]


@needs_opa
def test_a_blind_pull_over_an_invisible_whose_one_address_this_knight_cannot_read_is_listed_unreadable(step):
    # `_kept_aside` leaves an older `one_address` it cannot read for `write`, which lists
    # the step UNREADABLE_OLDER, and the rest of the pull is written. No test ran that path through `ingest`.
    older = plainly_invisible(step)
    audit.append("lab-001", joust.VERDICT, {**older["data"], "one_address": "Critical", "supersedes": older["seq"]})
    written, not_judged, _ = joust.ingest("lab-001", alerts(no_address(inside(step), "Critical")), "Warning", "e" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unreadable(step)]


# --- alerts that name one of a step's two addresses with another usable one --------------


def watched_with(step, *more: dict) -> list[dict]:
    """A file that shows the step's address watched on both sides of its window, names the step's source address once
    just after it, and holds `more`."""
    return alerts(*edges(step), line(shifted(step["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20"), *more)


@needs_opa
def test_an_alert_on_a_steps_address_from_another_source_inside_its_window_is_counted_in_one_address(step):
    # A Critical alert inside the step's window whose destination is the step's address and
    # whose source is another host, as a sensor behind address translation logs the step's own traffic. It matched
    # nothing and was counted nowhere, so the step read as plainly `invisible`. It is still `invisible`, since the status
    # rule is unchanged, and the verdict counts the alert in `one_address` with its priority.
    (entry,), not_judged, _ = joust.ingest("lab-001", watched_with(step, line(inside(step), "Critical", cip="198.51.100.9")), "Warning", "a" * 64, SCOPE_SHA256)
    assert not_judged == [] and set(entry["data"]) == VERDICT_KEYS
    assert (entry["data"]["status"], entry["data"]["matched"], entry["data"]["unattributed"]) == ("invisible", 0, NONE_COUNTED)
    assert entry["data"]["one_address"] == {"count": 1, "highest_priority": "Critical"}


@needs_opa
def test_an_alert_from_a_steps_source_to_another_destination_inside_its_window_is_counted_in_one_address(step):
    # The mirror, the step's own source address to another destination.
    (entry,), not_judged, _ = joust.ingest("lab-001", watched_with(step, line(inside(step), "Error", sip="198.51.100.20")), "Warning", "a" * 64, SCOPE_SHA256)
    assert not_judged == [] and (entry["data"]["status"], entry["data"]["matched"]) == ("invisible", 0)
    assert entry["data"]["one_address"] == {"count": 1, "highest_priority": "Error"} and entry["data"]["unattributed"] == NONE_COUNTED


@needs_opa
def test_an_alert_on_a_steps_address_from_source_0_0_0_0_is_counted_in_one_address_and_not_unattributed(step):
    # Source 0.0.0.0 is an address `_address` reads as usable, so the alert lands in
    # `one_address` beside the step's address, and never in `unattributed`.
    assert joust._address("0.0.0.0") == "0.0.0.0"
    (entry,), _, _ = joust.ingest("lab-001", watched_with(step, line(inside(step), "Critical", cip="0.0.0.0")), "Warning", "a" * 64, SCOPE_SHA256)
    assert (entry["data"]["status"], entry["data"]["one_address"], entry["data"]["unattributed"]) == (
        "invisible", {"count": 1, "highest_priority": "Critical"}, NONE_COUNTED)


@needs_opa
def test_one_address_counts_only_alerts_inside_the_window_and_never_changes_the_status(step):
    other = "198.51.100.9"
    # Both kinds together, with the most severe priority among them kept.
    verdict = joust.judge(step, alerts(line(inside(step), "Notice", cip=other), line(inside(step), "Alert", sip=other), line(inside(step), "Debug", cip=other)), "Warning")
    assert (verdict["status"], verdict["one_address"]) == ("invisible", {"count": 3, "highest_priority": "Alert"})
    # The window is the one a match uses: both ends inclusive, widened by the skew, and nothing outside it counts.
    for at in (step["start"], step["end"]):
        assert joust.judge(step, alerts(line(shifted(at), "Debug", cip=other)), "Warning")["one_address"] == {"count": 1, "highest_priority": "Debug"}
    for at in (shifted(step["start"], -1), shifted(step["end"], 1)):
        assert joust.judge(step, alerts(line(at, "Emergency", cip=other), line(at, "Emergency", sip=other)), "Warning")["one_address"] == NONE_COUNTED
    early = alerts(line(shifted(step["start"], -10**6), "Debug", cip=other))
    assert joust.judge(step, early, "Warning", skew_seconds=1)["one_address"]["count"] == 1
    # A matched alert, one with an address missing, and one between two other hosts are counted elsewhere or not at all.
    for cip, sip in ((SOURCE, DEST), (f"::ffff:{SOURCE}", DEST), (None, DEST), (SOURCE, None), (f"{SOURCE}%eth0", DEST), ("192.0.2.10", "192.0.2.20")):
        assert joust.judge(step, alerts(line(inside(step), "Emergency", cip=cip, sip=sip)), "Debug")["one_address"] == NONE_COUNTED, (cip, sip)
    assert joust.judge(step, [], "Warning")["one_address"] == NONE_COUNTED
    # An alert that names the step's two addresses the other way round names neither as the step uses it.
    assert joust.judge(step, alerts(line(inside(step), "Emergency", cip=DEST, sip=SOURCE)), "Debug")["one_address"] == NONE_COUNTED
    # Beside a matched alert, the match alone decides the status, however severe the alerts `one_address` counts.
    verdict = joust.judge(step, alerts(line(inside(step), "Debug"), line(inside(step), "Emergency", cip=other)), "Warning")
    assert (verdict["status"], verdict["highest_priority"], verdict["matched"], verdict["one_address"]) == (
        "logged_silent", "Debug", 1, {"count": 1, "highest_priority": "Emergency"})


@needs_opa
def test_a_verdict_whose_one_address_count_and_priority_disagree_is_refused(step):
    verdict = joust.judge(step, alerts(line(inside(step), "Critical", cip="198.51.100.9")), "Warning")
    pull = pulled()
    no_key = {name: value for name, value in verdict.items() if name != "one_address"}
    with pytest.raises(joust.JoustError, match="^a verdict's one_address alerts are not a count and a priority$"):
        joust.write("lab-001", [no_key], pull)
    for bad in (None, 1, [1, "Critical"], {}, {"count": 1}, {"count": 1, "highest_priority": "Critical", "more": 1}, {"count": -1, "highest_priority": None},
                {"count": True, "highest_priority": "Critical"}, {"count": 1.0, "highest_priority": "Critical"}, {"count": 1, "highest_priority": None},
                {"count": 0, "highest_priority": "Critical"}, {"count": 1, "highest_priority": "critical"}, {"count": 1, "highest_priority": 2}):
        with pytest.raises(joust.JoustError, match="^a verdict's one_address "):
            joust.write("lab-001", [dict(verdict, one_address=bad)], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0
    (entry,), _ = joust.write("lab-001", [verdict], pull)
    assert entry["data"]["one_address"] == {"count": 1, "highest_priority": "Critical"} and set(entry["data"]) == VERDICT_KEYS


# --- an alert two steps matched -------------------------------------------


def held_at(monkeypatch, at: str, microseconds: int) -> None:
    """The chain's clock held from the chain time `at` on, each entry written `microseconds` after the one before.

    Moved back inside an earlier step's window, it writes a second call's entries as they are written when that call
    runs while the first one's window is still open, as with `knight run --per-target 2`."""
    origin = datetime.strptime(at, FORMAT).replace(tzinfo=UTC)
    ticks = itertools.count()
    monkeypatch.setattr(audit, "_now", lambda: (origin + timedelta(microseconds=microseconds * next(ticks))).strftime(FORMAT))


def later(at: str, microseconds: int) -> str:
    """A chain time moved by `microseconds`, in the chain's own form."""
    return (datetime.strptime(at, FORMAT).replace(tzinfo=UTC) + timedelta(microseconds=microseconds)).strftime(FORMAT)


def overlapping(verified, docker, monkeypatch, other_source=None):  # noqa: F811 - the fixtures' values
    """Two steps on one target with one source address, the second's window inside the first's; and, when
    `other_source` is given, a third on that target whose guard was given `other_source`, its window inside the first's
    too. Each is written by the real run path on the fake Docker."""
    committed(verified)
    (first,) = joust.steps(audit.entries("lab-001"))[0]
    # Call A's tool exited and its guard's address was freed; call B's guard was handed that address and committed
    # while A's output was still parsed, so B's window opens a millisecond after A's and closes before A's does.
    held_at(monkeypatch, later(first["start"], 1000), 1)
    committed(verified, dict(SCAN, tool="naabu"))
    if other_source is not None:
        with monkeypatch.context() as patched:
            # The guard's address on the lab network, as the fake daemon's inspect of it prints.
            patched.setitem(docker.networks["knight-lab"], "IPAddress", other_source)
            held_at(monkeypatch, later(first["start"], 2000), 1)
            committed(verified, dict(SCAN, run_id="r2"))
    judged, not_judged = joust.steps(audit.entries("lab-001"))
    assert not_judged == [] and judged[0]["call_entry"] == first["call_entry"]
    for one in judged[1:]:
        assert first["start"] < one["start"] < one["end"] < first["end"] and one["address"] == first["address"]
    assert [one["source_address"] for one in judged] == [SOURCE, SOURCE, *([other_source] if other_source else [])]
    return judged


@needs_opa
def test_an_alert_two_steps_on_one_target_from_one_source_address_both_matched_is_marked_shared_in_both_verdicts(verified, home, docker, monkeypatch, clock):  # noqa: F811
    # With more than one call at once against a target,
    # call A's guard is removed, and its address freed, before A's window ends, and Docker hands the next guard on the
    # network the lowest free address. Call B can then record A's target and source address while A's window is open,
    # and an alert in the overlap matched both steps, each verdict counting it as its own with nothing to say so. Each
    # verdict now counts, in `shared`, its matched alerts that another judged step of the pull matched too. A step on the
    # same target in the same stretch whose guard had another source address shares nothing.
    other = "172.18.0.251"
    a, b, c = overlapping(verified, docker, monkeypatch, other_source=other)
    only_a = line(shifted(a["start"], 1), "Notice")
    both = line(shifted(b["start"]), "Warning")
    only_c = line(shifted(c["start"]), "Warning", cip=other)
    seen = alerts(only_a, both, only_c, *edges(a))
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert not_judged == []
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["matched"], v["data"]["shared"]) for v in written] == [
        (a["call_entry"], "alerted", 2, 1), (b["call_entry"], "alerted", 1, 1), (c["call_entry"], "alerted", 1, 0)]
    # The status rule does not change: a shared match still counts for both steps.
    assert [v["data"]["highest_priority"] for v in written] == ["Warning"] * 3
    # One step judged alone has no other step to share with.
    assert [joust.judge(one, seen, "Warning")["shared"] for one in (a, b, c)] == [0, 0, 0]
    # An alert inside both windows from another source address, or to another host, matches neither, so neither shares it.
    # Steps two and three, alerted already, keep their verdicts. The chain's clock is held inside step one's window, so
    # the alert just after its outcome is dated after the pull and extends no span; one on the
    # target at step three's outcome shows steps two and three watched.
    far = [line(shifted(b["start"], 1), "Warning", cip="172.18.0.252"), line(shifted(b["start"], 1), "Warning", sip="172.18.0.3")]
    watch = line(shifted(c["end"]), "Debug", cip="192.0.2.10")
    written, not_judged, entry = joust.ingest("lab-001", alerts(line(shifted(a["start"], 1), "Critical"), *far, watch, *edges(a)), "Warning", "b" * 64, SCOPE_SHA256)
    assert entry["data"]["future_alerts"] == 1
    assert [(v["data"]["call_entry"], v["data"]["matched"], v["data"]["shared"]) for v in written] == [(a["call_entry"], 1, 0)]
    assert not_judged == [lowered(b), lowered(c)]


@needs_opa
def test_a_match_is_shared_with_a_step_whose_own_verdict_this_pull_does_not_write(verified, home, docker, monkeypatch, clock):  # noqa: F811
    # `shared` is counted over every judged step of the pull, so a step whose verdict is kept from an older pull, because
    # this one would lower it, still marks the alert it matched in the verdict that is written.
    a, b = overlapping(verified, docker, monkeypatch)
    (older,), not_judged, _ = joust.ingest("lab-001", alerts(line(shifted(a["start"], 1), "Critical")), "Warning", "a" * 64, SCOPE_SHA256)
    assert (older["data"]["call_entry"], older["data"]["status"], older["data"]["shared"]) == (a["call_entry"], "alerted", 0)
    assert [row["reason"] for row in not_judged] == [joust.NOT_COVERED]
    written, not_judged, _ = joust.ingest("lab-001", alerts(line(shifted(b["start"]), "Debug"), *edges(a)), "Warning", "b" * 64, SCOPE_SHA256)
    assert not_judged == [lowered(a)]
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["matched"], v["data"]["shared"]) for v in written] == [
        (b["call_entry"], "logged_silent", 1, 1)]


@needs_opa
def test_at_one_call_per_target_an_alert_at_the_instant_one_window_ends_and_the_next_starts_is_shared(verified, home, docker, monkeypatch, clock):  # noqa: F811
    # Question 1's edge at the default of one call per target: call B commits only once A's outcome is written, yet
    # both come from the chain's clock, and both ends of a window are inclusive. When B's start carries the microsecond
    # of A's outcome and B's guard was handed A's address, an alert stamped at that instant matches both steps.
    committed(verified)
    (a,) = joust.steps(audit.entries("lab-001"))[0]
    # B's entries up to its tool's start carry A's outcome's time; the clock moves on once its tool runs, the name
    # lookup's run aside.
    held_at(monkeypatch, a["end"], 0)
    answer = docker.answer

    def ran(argv):
        if "-sL" not in argv:
            held_at(monkeypatch, later(a["end"], 10**6), 10**6)
        return answer(argv)

    monkeypatch.setattr(docker, "answer", ran)
    committed(verified, dict(SCAN, tool="naabu"))
    _, b = joust.steps(audit.entries("lab-001"))[0]
    assert b["start"] == a["end"] < b["end"] and b["source_address"] == a["source_address"]
    seen = alerts(line(shifted(a["end"]), "Warning"), *edges(a, b))
    written, not_judged, _ = joust.ingest("lab-001", seen, "Warning", "a" * 64, SCOPE_SHA256)
    assert not_judged == [] and [(v["data"]["matched"], v["data"]["shared"]) for v in written] == [(1, 1), (1, 1)]
    # One microsecond later the alert is in B's window alone.
    seen = alerts(line(shifted(a["end"], 1), "Critical"), *edges(a, b))
    written, _, _ = joust.ingest("lab-001", seen, "Warning", "b" * 64, SCOPE_SHA256)
    assert [(v["data"]["call_entry"], v["data"]["matched"], v["data"]["shared"]) for v in written] == [(b["call_entry"], 1, 0)]


@needs_opa
def test_a_verdict_whose_shared_count_is_not_a_whole_number_from_0_to_its_match_count_is_refused(step):
    verdict = joust.judge(step, alerts(line(inside(step), "Warning"), line(inside(step), "Critical")), "Warning")
    assert (verdict["matched"], verdict["shared"]) == (2, 0)
    pull = pulled()
    missing = {name: value for name, value in verdict.items() if name != "shared"}
    for bad in (missing, *(dict(verdict, shared=value) for value in (None, -1, 3, True, 1.0, "1", [1]))):
        with pytest.raises(joust.JoustError, match="^a verdict's shared count is not a whole number from 0 to its match count$"):
            joust.write("lab-001", [bad], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0
    (entry,), _ = joust.write("lab-001", [dict(verdict, shared=2)], pull)
    assert entry["data"]["shared"] == 2 and set(entry["data"]) == VERDICT_KEYS
    invisible = joust.judge(step, [], "Warning")
    with pytest.raises(joust.JoustError, match="^a verdict's shared count"):
        joust.write("lab-001", [dict(invisible, shared=1)], pulled("b"))


def test_shared_refuses_a_list_of_matches_shorter_than_its_verdicts():
    # The zip in `_shared` is strict, so a list it is handed short is refused rather than cut.
    with pytest.raises(ValueError):
        joust._shared([{"call_entry": 1}, {"call_entry": 1}], [set()])


# --- planning never reads a verdict -----------------------------------------------------------------------------


@needs_opa
def test_a_verdict_entry_does_not_make_a_plan_stale(verified, home, docker, clock):  # noqa: F811
    committed(verified)
    doc = plan.make("lab-001", verified[3], verified[2])
    (one,) = joust.steps(audit.entries("lab-001"))[0]
    joust.write("lab-001", [joust.judge(one, alerts(line(shifted(one["start"], 1))), "Warning")], pulled())
    chained = plan.against_chain(doc)
    assert chained["problems"] == [] and chained["behind"] == 0
    assert chained["newer"][-1].endswith("(changes no fact)") and joust.VERDICT in chained["newer"][-1]


def test_the_verdict_kind_in_no_fact_is_the_one_the_joust_writes():
    assert joust.VERDICT == "joust_verdict"
    assert decision.NO_FACT.count(joust.VERDICT) == 1


def test_the_pull_kind_in_no_fact_is_the_one_the_joust_writes():
    assert joust.PULL == "joust_pull"
    assert decision.NO_FACT.count(joust.PULL) == 1


@needs_opa
def test_a_pull_entry_does_not_make_a_plan_stale(verified, home, docker, clock):  # noqa: F811
    committed(verified)
    doc = plan.make("lab-001", verified[3], verified[2])
    (one,) = joust.steps(audit.entries("lab-001"))[0]
    # A pull that judges nothing leaves its entry alone.
    joust.ingest("lab-001", alerts(line(shifted(one["end"], 10**6), "Debug")), "Warning", "a" * 64, SCOPE_SHA256)
    assert audit.entries("lab-001")[-1]["kind"] == joust.PULL
    chained = plan.against_chain(doc)
    assert chained["problems"] == [] and chained["behind"] == 0
    assert chained["newer"][-1].endswith("(changes no fact)") and joust.PULL in chained["newer"][-1]


# --- triage probes ------------------------------------------------------------------------------------------------



@needs_opa
def test_a_file_whose_every_alert_is_dated_after_the_pull_is_entered_and_lists_the_step_as_not_covered(step):
    """A file whose every alert is dated after the pull still spans its alerts, so its pull
    is entered and the step is listed as not covered."""
    late = alerts(line("9999-12-31T23:59:58Z", "Debug"), line("9999-12-31T23:59:59Z", "Debug", cip="192.0.2.10"))
    written, not_judged, entry = joust.ingest("lab-001", late, "Warning", "a" * 64, SCOPE_SHA256)
    assert (written, entry["data"]["future_alerts"]) == ([], 2)
    assert not_judged == [{**{name: step[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NOT_COVERED}]


@needs_opa
def test_a_pull_over_an_invisible_whose_unattributed_priority_this_knight_cannot_read_lists_it_unreadable(step):
    """A priority name this Knight cannot read ranks below every name, so a pull over such an
    `invisible` lists the step as unreadable instead of raising."""
    older = plainly_invisible(step)
    audit.append("lab-001", joust.VERDICT, {**older["data"], "unattributed": {"count": 1, "highest_priority": "Loud"}, "supersedes": older["seq"]})
    written, not_judged, _ = joust.ingest("lab-001", alerts(no_address(inside(step), "Critical")), "Warning", "e" * 64, SCOPE_SHA256)
    assert written == [] and not_judged == [unreadable(step)]


def test_a_sensor_alerts_time_that_is_not_text_not_zero_padded_or_not_a_calendar_date_is_refused_in_fixed_words():
    """An alert's time that is not text, not zero padded or not a calendar date is refused in
    fixed words."""
    for bad in (None, 20261109, "2026-1-9T1:2:3.5Z", "2026-02-30T00:00:00.000000Z"):
        with pytest.raises(joust.JoustError, match="^a sensor alert's time is not a UTC time$"):
            joust.span([{"time": bad}])


def test_an_osint_query_takes_the_start_it_names_out_of_the_steps_even_when_that_start_names_no_lane():
    """Not equivalent: a chain recorded before OSINT starts carried their lane (0253701a)
    holds starts with no lane, and the OSINT lookup that names one still takes it out of the steps."""
    entries = [{"seq": 0, "kind": audit.CALL_STARTED, "time": "2026-11-09T10:00:00.000000Z", "data": {"call_id": "c-osint-old", "run_id": "r5"}},
               {"seq": 1, "kind": osint.QUERY, "time": "2026-11-09T10:00:01.000000Z",
                "data": {"call_id": "c-osint-old", "run_id": "r5", "status": "done", "start_entry": 0}}]
    assert joust.steps(entries) == ([], [])


def test_a_failed_replay_whose_evidence_hash_is_not_a_sha256_is_not_judged_as_a_tool_that_ran():
    """A failed replay's evidence hash counts only in the sha256 form Knight writes."""
    for evidence in (None, "A" * 64, "a" * 63, 7):
        start = {"seq": 0, "kind": audit.CALL_STARTED, "time": "2026-11-09T10:00:00.000000Z",
                 "data": {"call_id": "c-r", "run_id": "r1", "target": "juice-shop.lab.test"}}
        call = {"seq": 1, "kind": "call", "time": "2026-11-09T10:00:01.000000Z",
                "data": {"call_id": "c-r", "run_id": "r1", "target": "juice-shop.lab.test", "status": "failed", "replay_of": {"finding": "f"},
                         "evidence_sha256": evidence, "start_entry": 0, "resolved_address": DEST, "source_address": SOURCE}}
        assert joust.steps([start, call]) == ([], [_unjudged_row(call, start, joust.UNKNOWN_RUN)]), evidence


@needs_opa
def test_a_verdict_that_is_not_a_record_or_lacks_a_step_field_is_refused(step):
    """`write` refuses a verdict that is not a record or lacks a step field in fixed words."""
    verdict, pull = joust.judge(step, [], "Warning"), pulled()
    for bad in (None, ["call_id"], {name: value for name, value in verdict.items() if name != "target"}):
        with pytest.raises(joust.JoustError, match="^a verdict is not a judged step$"):
            joust.write("lab-001", [bad], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0


@needs_opa
def test_a_verdict_whose_match_count_is_not_a_whole_number_or_whose_status_knight_never_writes_is_refused(step):
    """`write` refuses a match count that is not a whole number and a status Knight never
    writes, each in the words of that check."""
    alerted, logged = (joust.judge(step, alerts(line(inside(step), priority)), "Warning") for priority in ("Error", "Debug"))
    pull = pulled()
    for bad in (dict(alerted, matched=True), dict(alerted, matched=-1), dict(logged, status="unseen")):
        with pytest.raises(joust.JoustError, match="^a verdict's status or match count is not one Knight writes$"):
            joust.write("lab-001", [bad], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0


@needs_opa
def test_a_verdict_whose_window_is_not_exactly_a_start_an_end_and_a_skew_is_refused(step):
    """`write` refuses a window that is not exactly a start, an end and a skew."""
    verdict, pull = joust.judge(step, [], "Warning"), pulled()
    for window in (None, [], {**verdict["window"], "tolerance": 1}, {"start": step["start"], "end": step["end"]}):
        with pytest.raises(joust.JoustError, match="^a verdict's window is not a start, an end and a skew$"):
            joust.write("lab-001", [dict(verdict, window=window)], pull)
    assert [e["kind"] for e in audit.entries("lab-001")].count(joust.VERDICT) == 0
