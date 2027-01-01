"""The guard's count for a plain browse.

A plain browse, playwright.browse, goes out past no relay, and against a hostile page the browser's own record can be
made to miss a request it sent (docs/engineering/known-gaps.md). Its guard counts every connection it lets out to the approved address
and port, and every packet its drop policy takes. Both backends now read those counts while the guard still stands, once
the browser's container is confirmed gone, and the run record, the call entry and section 9 of the report set them
beside the number of requests the browser's own record holds. So a page that kept requests out of the record can show
as a difference. One connection can carry many requests, so no count names a request, and a count at or under the
record's shows nothing hidden or not; the report says so once.

Each test here failed before this change: no backend read a plain browse's guard, and nothing carried the count.
"""

from __future__ import annotations

import pytest
import yaml
from opabin import needs_opa

import fakebackend
import test_report as tr
import test_run as tru
import sealed
from knight import audit, container, guard, profile, run, scope
from test_container import ARGV, GUARDED, NAME, UNWRAPPED, backend  # noqa: F401 - backend is the contract fixture
from test_container_relay import COUNTED, GUARD_NAME, unremoved
from test_run import home, verified  # noqa: F401 - fixtures

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

# A plain browse's profile on the contract backends: nmap's, unwrapped, with the browser's capture parser, so the
# backends run their own tool stand-ins.
BROWSE = profile.Profile({**UNWRAPPED.data, "parser": "playwright_har_v1"})
UNREAD = "guard counts unread: docker exec exited with 1"


def counting(box, log, monkeypatch, counted=COUNTED):
    """guard.counts on Docker, logging ("counts", <guard>) and giving `counted`, or raising it when it is an exception;
    the fake logs the same event itself and gives its own browse_guard."""
    if isinstance(box, fakebackend.FakeBackend):
        box.browse_guard = counted if not isinstance(counted, Exception) else str(counted)
        return

    def counts(name, *, daemon, seconds=guard.COUNTS_SECONDS):
        assert daemon == box.daemon
        log.append(("counts", name))
        if isinstance(counted, Exception):
            raise counted
        return counted

    monkeypatch.setattr(guard, "counts", counts)


# --- the backends ------------------------------------------------------------------------------------------------------


def test_only_a_profile_that_records_its_own_browser_capture_and_maps_no_pages_is_a_plain_browse():
    assert container.BROWSE_PARSER == "playwright_har_v1"
    assert container.counts_browse(profile.load("web", "playwright", catalog_profile="browse"))
    assert not container.counts_browse(profile.load("web", "api-map", catalog_profile="browser"))
    assert not container.counts_browse(UNWRAPPED) and container.counts_browse(BROWSE)


@pytest.mark.parametrize("tool", ["finishes", "hangs"])
def test_a_plain_browse_reads_its_guards_counts_after_the_tool_and_before_the_guards_removal(backend, monkeypatch, tool):
    box, log, switch = backend
    counting(box, log, monkeypatch)
    if tool == "hangs":
        switch()
        with pytest.raises(container.RunError, match=r"^tool did not finish in 7 seconds and was killed$") as info:
            box.run(BROWSE, ARGV, "knight-nmap:test", GUARDED, name=NAME, timeout=7)
        said = info.value
    else:
        said = box.run(BROWSE, ARGV, "knight-nmap:test", GUARDED, name=NAME)
        assert said.proc.returncode == 0 and not said.unstopped
    assert said.browse_guard == COUNTED and said.relay_guard is None and said.relay is None
    assert log[-2:] == [("counts", GUARD_NAME), ("remove", GUARD_NAME)]


def test_a_plain_browse_whose_browser_may_still_send_reads_no_count(backend, monkeypatch):
    box, log, _ = backend
    counting(box, log, monkeypatch)
    unremoved(box, monkeypatch)
    outcome = box.run(BROWSE, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert outcome.unstopped and outcome.browse_guard == container.BROWSE_COUNTS_LEFT
    assert ("counts", GUARD_NAME) not in log and log[-1] == ("remove", GUARD_NAME)


@pytest.mark.parametrize("backend", ["docker"], indirect=True)
@pytest.mark.parametrize("raised", [guard.GuardError(UNREAD), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")],
                         ids=["guard-error", "not-utf-8"])
def test_a_plain_browse_count_that_cannot_be_read_is_unread_and_the_guard_is_still_removed(backend, monkeypatch, raised):
    box, log, _ = backend
    counting(box, log, monkeypatch, raised)
    outcome = box.run(BROWSE, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert outcome.browse_guard == (UNREAD if isinstance(raised, guard.GuardError) else "guard counts unread: the read raised UnicodeDecodeError")
    assert log[-2:] == [("counts", GUARD_NAME), ("remove", GUARD_NAME)]


def test_a_call_that_is_not_a_plain_browse_reads_no_guard_count(backend, monkeypatch):
    box, log, _ = backend
    monkeypatch.setattr(guard, "counts", lambda *a, **k: pytest.fail("a call that is not a plain browse read its guard's counts"))
    outcome = box.run(UNWRAPPED, ARGV, "knight-nmap:test", GUARDED, name=NAME)
    assert outcome.proc.returncode == 0 and outcome.browse_guard is None and ("counts", GUARD_NAME) not in log


# --- the run record, the call entry and section 9 ----------------------------------------------------------------------


@pytest.fixture
def net_verified(tmp_path):
    """The lab scope with web_daemon knight-net, signed and verified, in the shape test_report's helpers take."""
    path = tmp_path / "net.yaml"
    doc = yaml.safe_load(tru.EXAMPLE.read_text())
    doc["scope"]["web_daemon"] = "knight-net"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "net.key", tmp_path / "net.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


ORIGIN = "http://juice-shop.lab.test:3000"
HAR = tru._har((f"{ORIGIN}/", 200), (f"{ORIGIN}/main.js", 200), (f"{ORIGIN}/slow", -1))


@pytest.fixture
def net(home, monkeypatch, tmp_path):
    """knight-net's fake backend, its rows passing, the lanes daemon's fake beside it (test_run._two_daemons)."""
    _lanes, net, _ = tru._two_daemons(monkeypatch, tmp_path)
    tru._net_rows(monkeypatch)
    net.answers["playwright.browse"] = lambda r: HAR
    return net


def browsed(net, net_verified, counted=COUNTED, run_id="b1"):
    """A plain browse on knight-net through run.execute, the real gate asked, the fake browser answering HAR and its
    guard holding `counted`: (result, its call entry)."""
    net.browse_guard = counted
    result = run.execute(dict(tru.BROWSE, run_id=run_id), net_verified[0], net_verified[2])
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call" and e["data"]["run_id"] == run_id][-1]
    return result, entry


@needs_opa
def test_a_plain_browse_keeps_its_guards_counts_beside_the_requests_its_record_holds(net, net_verified, home):
    result, entry = browsed(net, net_verified)
    assert result.status == "done", result.reasons
    assert sealed.body(result.record)["browse_guard"] == {"connections": 3, "dropped": 0}
    assert entry["data"]["browse_guard"] == {"connections": 3, "dropped": 0, "requests": 3, "answered": 2}
    assert "relay" not in entry["data"]


@needs_opa
def test_a_plain_browse_whose_count_was_not_read_says_why_in_its_record_alone(net, net_verified, home):
    result, entry = browsed(net, net_verified, UNREAD)
    assert result.status == "done", result.reasons
    assert sealed.body(result.record)["browse_guard"] == {"unread": UNREAD}
    assert entry["data"]["browse_guard"] == {"unread": True, "requests": 3, "answered": 2}


@needs_opa
def test_a_call_that_is_not_a_plain_browse_carries_no_guard_count(net, net_verified, home):
    result = run.execute(dict(tru.ZAP_SCAN), net_verified[0], net_verified[2])
    assert result.status == "done", result.reasons
    entry = [e for e in audit.read("lab-001") if e["kind"] == "call"][-1]
    assert "browse_guard" not in entry["data"] and "browse_guard" not in sealed.body(result.record)


FOURTEEN = "knight.report/14"


@needs_opa
def test_section_9_sets_a_plain_browses_guard_count_beside_its_record_and_names_a_difference(net, net_verified, home, monkeypatch):
    # More connections than requests is said as either of its two causes, never as a
    # record that may not hold everything; no connection beside answered requests is said in words of its own.
    same = guard.Counts(v4=2, v6=1, dropped4=4, dropped6=0, cb4=0, cb6=0)
    more = guard.Counts(v4=5, v6=0, dropped4=0, dropped6=1, cb4=0, cb6=0)
    none = guard.Counts(v4=0, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0)
    _, first = browsed(net, net_verified, same, "b1")
    _, second = browsed(net, net_verified, more, "b2")
    _, third = browsed(net, net_verified, UNREAD, "b3")
    _, fourth = browsed(net, net_verified, none, "b4")
    full, clean = tr.mcp_both_tiers(net_verified, renderer=FOURTEEN)
    from knight import report

    for tier in (full, clean):
        rows = [r[0] for r in tr.rows_with(tier, 9, "Plain browse at audit chain entry")]
        assert rows == [
            f"Plain browse at audit chain entry {first['seq']}, run b1, tool playwright, profile browse: the browser's own "
            "record holds 3 requests on the call's origin; its guard let out 3 connections and dropped 4 packets.",
            f"Plain browse at audit chain entry {second['seq']}, run b2, tool playwright, profile browse: the browser's own "
            "record holds 3 requests on the call's origin; its guard let out 5 connections and dropped 1 packet; "
            f"{report.BROWSED_DIFFERS}.",
            f"Plain browse at audit chain entry {third['seq']}, run b3, tool playwright, profile browse: the browser's own "
            "record holds 3 requests on the call's origin; its guard's count was not read.",
            f"Plain browse at audit chain entry {fourth['seq']}, run b4, tool playwright, profile browse: the browser's own "
            "record holds 3 requests on the call's origin; its guard let out 0 connections and dropped 0 packets; "
            f"{report.BROWSED_NONE_OUT}.",
        ], tier
        shown = tr.text_of(tr.section(tier, 9).encode())
        assert shown.count(report_lead()) == 1 and UNREAD not in shown
        assert "may not hold everything the browser sent" not in shown
    assert "a request kept out of the record or a connection that carried none both give" in report.BROWSED_DIFFERS
    assert "send no request on it, a spare one when the first is slow or one the page asked for" in report.BROWSED_LEAD
    assert "a lost packet can be counted twice" in report.BROWSED_LEAD and "whose call kept its guard's count" in report.BROWSED_LEAD
    (row,) = tr.rows_with(full, 9, f"Plain browse at audit chain entry {second['seq']}")
    assert tr.seqs_of(full, row[1]) == {second["seq"]}


@needs_opa
@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/9", "knight.report/12"])
def test_no_version_before_14_prints_a_plain_browse_line(net, net_verified, home, renderer):
    """A report an older version wrote renders and lints as it did, so versions before
    13 print neither the lead nor a line. Failed before: every version printed them."""
    from knight import report

    browsed(net, net_verified, guard.Counts(v4=5, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0))
    assert renderer in report.NO_BROWSE_GUARD and set(report.RENDERERS) - set(report.NO_BROWSE_GUARD) == {"knight.report/14", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20"}
    model = report.build("lab-001", net_verified[0], None, report.load_notes(tr.NOTES), renderer=renderer, public_key=net_verified[2])
    raw = report.render(model, "full")
    assert tr.rows_with(raw, 9, "Plain browse at audit chain entry") == [] and report_lead() not in tr.text_of(tr.section(raw, 9).encode())


def test_a_plain_browse_stopped_before_its_browser_started_reads_no_count(backend, monkeypatch):
    """A stop once the guard is up keeps the browser from starting, and a browse that
    never started is no count to read. Failed before: the guard was read and the report said 0 connections."""
    box, log, _ = backend
    counting(box, log, monkeypatch)
    outcome = box.run(BROWSE, ARGV, "knight-nmap:test", GUARDED, name=NAME, stopped=lambda after: "a halt" if after else None)
    assert outcome.stopped and outcome.browse_guard is None and ("counts", GUARD_NAME) not in log


def test_section_9_says_nothing_of_plain_browses_when_the_chain_holds_none(home, verified, monkeypatch):
    tr.refused_call()
    full, _clean = tr.mcp_both_tiers(verified, renderer=FOURTEEN)
    assert report_lead() not in tr.text_of(tr.section(full, 9).encode())
    assert tr.rows_with(full, 9, "Plain browse at audit chain entry") == []


def report_lead() -> str:
    from knight import report

    return report.BROWSED_LEAD


def test_limitations_says_a_plain_browses_guard_count_stands_beside_its_record_and_names_no_request():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text()
    (row,) = [line for line in text.splitlines() if line.startswith("| A hostile page can keep requests out of the browser's own record |")]
    for phrase in ("Each plain browse's guard counts stand beside its record",
                   "the connections the guard let out and the packets it dropped before the guard is removed",
                   "section 9 of the report sets them beside the number of requests the browser's record holds on the origin",
                   "when the guard let out more connections than the record holds requests",
                   "from report version 14, says so",
                   "also what a connection that carried none gives, a spare one or one a page asked for, so it names no request",
                   "One connection can carry many requests"):
        assert phrase in row, phrase
