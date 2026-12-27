"""A browser map through knight-net's route off the lab keeps its recorder's report when the route fails the call.

run.through_route raises a container.RunError
after the tool ran when the net relay ended early, when the route expired, and in _fail_not_carried's two ways in
(nothing was carried, or every dial failed on this Mac). That error held none of the outcome's `egress`, `relay` and
`relay_guard`, so the run loop, which reads all three off a RunError, wrote no `relay` key: the record did not say a
recorder ran, and the recorder's sealed log, the one independent word on what left, was dropped. Each case below fails
before the fix (no `relay` in the record or the chain entry) and passes after it (run._route_error).

The call is a browser map of an address off the lab on knight-net, on the stand-ins for the route
(tests/test_run.py _two_daemons, _net_rows, _route), and those for the relay (tests/test_run_api_map.py).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import sealed
import test_run as tr
import test_run_api_map as tm
from knight import audit, container, daemons, guard, run
from test_run import home, listed_documentation_range, quiet_host  # noqa: F401 (fixtures)
from test_run_egress import allow

OFF = "203.0.113.7"
CAPTURE_SHA = hashlib.sha256(tm.CAPTURE).hexdigest()
COUNTS = guard.Counts(v4=3, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0)


def _browser_through_the_route(monkeypatch, tmp_path, close):
    """A browser map of OFF on knight-net, its relay saying tm.RELAY_REPORT and its guard COUNTS, the route's close
    answered by `close(route)`, which may mark the route ended or expired and gives the relay's counts."""
    lanes, net, sock = tr._two_daemons(monkeypatch, tmp_path)
    tr._net_rows(monkeypatch)
    tr._route(monkeypatch, net)
    monkeypatch.setattr(daemons, "close_route", lambda route, deadline=None: (close(route), []))
    allow(monkeypatch)
    # Stand-ins for the relay, as the relay's own tests give them. The Mac's old hold before the gate is gone with the lift, so
    # relay_refusal runs as it is: a hold that came back there would turn these red.
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    monkeypatch.setattr(run, "relay_image", lambda box, engagement, bound: tm.RELAY_IMAGE)
    # The one shape a Mac runs a relay call on: knight-net's rootless daemon with no remap, under a listed guard folder;
    # the listing is stood in, so no case hangs on this checkout's guard folder.
    net.rootless, net.userns = True, False
    monkeypatch.setattr(run, "_guard_measured", lambda: True)
    net.relay_guard = COUNTS
    net.relay_report = tm.RELAY_REPORT
    net.answers["api-map.browser"] = lambda r: tm.MAPPED
    # The crawl of the target the page list is built from, as tm.crawl writes one, for OFF and made at OFF, the address the
    # call reaches: a map reads only the crawls made at its target's present address, and refuses before it starts
    # otherwise, before any route could fail.
    tm.crawl([{**tm.page("/p0"), "target": OFF}, {**tm.page("/p1"), "target": OFF}], target=OFF, resolved_address=OFF)
    return net


def _ended(route):
    route.ended = "its listener failed (EINVAL)"
    return {"connections": 1, "refused": 0, "to_target": 3, "from_target": 0}


def _expired(route):
    route.expired = True
    return {"connections": 1, "refused": 0, "to_target": 3, "from_target": 0}


def _carried_nothing(route):
    return {"connections": 0, "refused": 0, "to_target": 0, "from_target": 0}


def _dials_local(route):
    return {"connections": 0, "refused": 0, "failed": 2, "local": 2, "to_target": 0, "from_target": 0}


@tr.needs_opa
@pytest.mark.parametrize("close, words", [
    (_ended, "net relay ended before the call did"),
    (_expired, "hard deadline passed while it ran"),
    (_carried_nothing, None),
    (_dials_local, None),
], ids=["ended", "expired", "carried-nothing", "every-dial-failed-here"])
def test_a_route_that_fails_the_call_keeps_the_recorders_report_and_seals_its_log(home, tmp_path, monkeypatch, quiet_host,
                                                                                   listed_documentation_range, close, words):
    _browser_through_the_route(monkeypatch, tmp_path, close)
    call = dict(tm.BROWSER, target=OFF)
    result = run.execute(call, tr._net_off_lab_scope(), Path("unused.pub"), prover=tr.World().prover(), reader=run.replay_reader([call], tm.ENGAGEMENT))
    assert result.status == "failed", result.reasons
    if words:
        assert words in result.reasons[0], result.reasons
    record = json.loads(sealed.text(result.record))
    said = record.get("relay")
    assert said is not None, "the record does not say a recorder ran"
    assert said["capture_sha256"] == CAPTURE_SHA and said["guard"] == {"connections": 3}
    assert sealed.evidence_bytes(tm.ENGAGEMENT, CAPTURE_SHA) == tm.CAPTURE
    entry = [e["data"] for e in audit.read(tm.ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == call["run_id"]][-1]
    assert entry.get("relay", {}).get("capture_sha256") == CAPTURE_SHA


def test_a_route_error_holds_the_outcomes_three_reports():
    outcome = container.Outcome(relay=tm.RELAY_REPORT, relay_guard=COUNTS)
    error = run._route_error("the net relay ended", outcome)
    assert type(error) is container.RunError and str(error) == "the net relay ended"
    assert (error.relay, error.relay_guard, error.egress) == (tm.RELAY_REPORT, COUNTS, None)
    # An outcome that is no Outcome, as a test's stand-in tool returns, carries nothing and raises nothing.
    bare = run._route_error("x", "ran")
    assert (bare.relay, bare.relay_guard, bare.egress, bare.browse_guard) == (None, None, None, None)


def test_a_route_error_holds_a_plain_browses_guard_count():
    """The run loop reads a plain browse's count off the route's error, which copied
    three reports and not this one, so an off-lab browse whose route failed lost its count without a word. Failed
    before: the error had no browse_guard."""
    outcome = container.Outcome(browse_guard=COUNTS)
    assert run._route_error("the net relay ended", outcome).browse_guard == COUNTS
    assert run.relay_record("lab-001", run._route_error("x", container.Outcome(browse_guard="guard counts unread: x"))) == {
        "browse_guard": {"unread": "guard counts unread: x"}}
