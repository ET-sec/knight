"""The workflow judge: verify/workflow.judge over the records of one variant call, as
parse.workflow_variant_v1 writes them and the run loop files them. Each test failed before this commit: there was no
such module.

The records are built by hand in the parser's shape, and one test reads them from the real browser's recorded output
(tests/fixtures/workflow_variant/). What a real target answers is the live test's to show.
"""

from __future__ import annotations

import ast
import copy
import itertools
from pathlib import Path

import pytest
import yaml

from knight import parse
from knight.verify import workflow

ROOT = Path(__file__).resolve().parents[1]
FLOW = ("sign_in", "open", "click", "open", "click", "open", "click")
SKIP = 5
MARKER_LINES = (True, False)


def one_run(name: str, types=FLOW, status=200, marker=True, ran=None, changes=None, page=True, before=False, check=None, lands="/shop/thanks") -> list[dict]:
    """Run `name`'s records: each step ran up to `ran`, and `changes` names the state changing requests by step, each
    answered 303 unless it gives a status of its own. `page` says the last step loaded a page, `before` that the marker
    stood in the page before it, `check` what the check path answered after the run. Each change of the last step answered
    with a redirect is followed by the GET of the page it led to, at `lands`, as the browser records it."""
    ran = len(types) if ran is None else ran
    steps = [{"kind": "step", "step": n, "type": kind, "ran": n <= ran, "reached": n <= ran,
              "marker_seen": marker if n == len(types) else None} for n, kind in enumerate(types, 1)]
    requests = [{"kind": "request", "step": n, "method": method, "path_template": path, "status": more[0] if more else 303,
                 "relay_answer": False, "blocked": False, "body": "none", "state_changing": True} for n, method, path, *more in changes or []]
    seen = {"kind": "request", "step": 2, "method": "GET", "path_template": "/shop/cart", "status": 200, "relay_answer": False,
            "blocked": False, "body": "none", "state_changing": False}
    requests = [each for r in requests for each in ([r, {**seen, "step": r["step"], "path_template": lands, "status": status}]
                                                    if r["step"] == len(types) and r["status"] == 303 else [r])]
    return [{**r, "run": name} for r in ({"kind": "run", "final_status": status, "final_page": page, "marker_before": before, "check_status": check}, *steps, seen, *requests)]


CHANGES = [(3, "POST", "/shop/add"), (5, "POST", "/shop/pay"), (7, "POST", "/shop/confirm")]
SECOND = [(3, "POST", "/shop/add"), (6, "POST", "/shop/confirm")]
SIDE = "/metrics"  # a request a page sends beside the order


def pair(full=None, skipped=None, skip=SKIP) -> list[dict]:
    """A variant's records: the flow in full, then without step `skip`, each with the changes given. The check path
    answers 200 after the second where the browser asks it: a whole run whose page does not hold the marker."""
    types, second = [*FLOW[:skip - 1], *FLOW[skip:]], {"changes": SECOND, **(skipped or {})}
    second.setdefault("check", None if second.get("marker", True) or second.get("ran", len(types)) < len(types) else 200)
    return [{"kind": "variant", "skip": skip}, *one_run("full", **{"changes": CHANGES, **(full or {})}),
            *one_run("skipped", types=types, **second)]


def test_a_flow_that_ends_the_same_without_its_step_waits_for_a_person_and_is_never_reproduced():
    assert workflow.judge(pair(), SKIP) == ("inconclusive", workflow.REACHED)
    assert workflow.judge(pair(full={"status": 299}, skipped={"status": 201}), SKIP) == ("inconclusive", workflow.REACHED)


@pytest.mark.parametrize("status, marker, want", [
    # The order was taken here, 303, and the page after it answers a request of its own: its 4xx is no refusal of the order
    #. Failed before: each dropped the finding.
    # A person is asked: the order was sent on to the full run's own page, which then failed.
    (404, False, ("inconclusive", "BROKE")), (409, False, ("inconclusive", "BLOCKED")),
    (400, True, ("inconclusive", "BROKE")), (499, True, ("inconclusive", "BROKE")),
    # The full run's own page with no marker may say the order was not placed, or that its payment is pending.
    (200, False, ("inconclusive", "SAME_PAGE")), (299, False, ("inconclusive", "SAME_PAGE")),
    (303, True, ("inconclusive", "UNCLEAR")), (500, False, ("inconclusive", "BROKE")),
    (399, False, ("inconclusive", "UNCLEAR")), (199, True, ("inconclusive", "UNCLEAR")),
    (None, True, ("inconclusive", "UNCLEAR")),
])
def test_the_page_the_second_run_ended_on_decides(status, marker, want):
    assert workflow.judge(pair(skipped={"status": status, "marker": marker}), SKIP) == (want[0], getattr(workflow, want[1]))


@pytest.mark.parametrize("full", [{"marker": False}, {"status": 409}, {"status": 303}, {"status": None}, {"ran": 6}])
def test_a_full_run_that_did_not_reach_its_end_shows_nothing(full):
    assert workflow.judge(pair(full=full), SKIP) == ("inconclusive", workflow.NO_BASELINE)


def test_a_flow_that_ends_by_reading_a_page_is_never_judged_on_it():
    # The last-order page: it shows the marker after any earlier order, the full run's own included.
    assert workflow.judge(pair(full={"changes": CHANGES[:2]}, skipped={"changes": SECOND[:1]}), SKIP) == ("inconclusive", workflow.FINAL_READS)


def test_leaving_out_a_step_that_changed_nothing_passes_no_check_by():
    # The answer key's own warning: a skipped open still ends on the marker, with no weakness behind it.
    left_out = pair(skip=4, skipped={"changes": [*CHANGES[:1], (4, "POST", "/shop/pay"), (6, "POST", "/shop/confirm")]})
    assert workflow.judge(left_out, 4) == ("inconclusive", workflow.SKIP_READS)


def test_a_second_run_that_stopped_says_what_the_page_offered_and_no_more():
    for marker in MARKER_LINES:
        assert workflow.judge(pair(skipped={"ran": 5, "marker": marker}), SKIP) == ("inconclusive", workflow.STOPPED)


@pytest.mark.parametrize("changes", [[], SECOND[:1], [(5, "POST", "/shop/confirm")], [(6, "PUT", "/shop/confirm")],
                                     [(6, "POST", "/shop/confirm/again")], [(6, None, "/shop/confirm")], [(6, "POST", None)]],
                         ids=["none", "another-step", "a-step-early", "another-method", "another-path", "no-method", "no-path"])
def test_a_marker_on_a_page_the_final_request_was_never_sent_for_is_no_proof(changes):
    assert workflow.judge(pair(skipped={"changes": changes}), SKIP) == ("inconclusive", workflow.NOT_SENT)
    # Nor is a page without it: nothing was asked, so nothing was refused.
    assert workflow.judge(pair(skipped={"changes": changes, "status": 409, "marker": False}), SKIP) == ("inconclusive", workflow.NOT_SENT)


def test_every_request_the_full_runs_final_step_sent_must_be_sent_again():
    two = [*CHANGES, (7, "POST", "/shop/confirm/token")]
    assert workflow.judge(pair(full={"changes": two}), SKIP) == ("inconclusive", workflow.NOT_SENT)
    more = [*SECOND, (6, "POST", "/shop/confirm/token"), (6, "POST", "/metrics")]
    assert workflow.judge(pair(full={"changes": two}, skipped={"changes": more}), SKIP) == ("inconclusive", workflow.REACHED)


# --- the final request's own answer comes before the page ---------------------
# A shop whose last button sends its order by script loads no page, so the last page's status is an earlier page's 200.
# Failed before the fix: with the marker in the page each of these read as reproduced, and without it as not_reproduced
# on a page the target never answered with.


def by_script(status, marker, **more):
    """A variant whose last step loads no page: the full run's order is taken 200, the second's answered `status`."""
    return pair(full={"page": False, "changes": [*CHANGES[:2], (*CHANGES[2], 200)]},
                skipped={"page": False, "marker": marker, "changes": [SECOND[0], (*SECOND[1], status)], **more})


@pytest.mark.parametrize("marker", MARKER_LINES)
@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
@pytest.mark.parametrize("status, want", [
    (400, "refused"), (402, "refused"), (499, "refused"),
    (500, ("inconclusive", workflow.UNCLEAR)), (199, ("inconclusive", workflow.UNCLEAR)), (None, ("inconclusive", workflow.UNCLEAR)),
    # Failed before: each was the order's own refusal, which dropped the finding.
    *((s, ("inconclusive", workflow.BLOCKED)) for s in (403, 406, 409, 422)),
])
def test_a_final_order_the_target_refused_never_reads_as_reproduced(status, want, page, marker):
    if want == "refused":  # and never dropped, since a filter may answer a repeated order so
        want = ("inconclusive", workflow.OTHER) if marker else ("inconclusive", workflow.REFUSED)
    assert workflow.judge(by_script(status, marker, page=page), SKIP) == want


# --- what was refused may not be the order -----------------------------------------------------


def unnamed(order, side, marker, page=True):
    """A variant whose last step sends an order the parser could not name and a side request it could, both taken in the
    full run; in the second the order is answered `order` and the side request `side`."""
    return pair(full={"page": page, "changes": [*CHANGES[:2], (7, "POST", None, 200), (7, "POST", SIDE, 200)]},
                skipped={"page": page, "marker": marker, "changes": [SECOND[0], (6, "POST", None, order), (6, "POST", SIDE, side)]})


@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
def test_a_refused_side_request_beside_an_order_knight_cannot_name_drops_nothing(page):
    # M1. Failed before: the side request alone was weighed, so its refusal was read as the order's.
    for marker in MARKER_LINES:
        assert workflow.judge(unnamed(200, 404, marker, page), SKIP) == ("inconclusive", workflow.OTHER), marker
        assert workflow.judge(unnamed(200, 403, marker, page), SKIP) == ("inconclusive", workflow.BLOCKED), marker
    # An unnamed request of the full run alone is enough: the second run may have sent it under another shape.
    rows = beside(404, order=404, marker=False)
    sent = {"kind": "request", "step": 7, "run": "full", "method": None, "path_template": "/x", "state_changing": True}
    assert workflow.judge([*rows, {**sent, "status": 404}], SKIP) == ("inconclusive", workflow.OTHER)
    # And one the target took there, that this run never sent, was not sent again.
    assert workflow.judge([*rows, {**sent, "status": 200}], SKIP) == ("inconclusive", workflow.NOT_SENT)


@pytest.mark.parametrize("order", [402, 403, 429, 500, None])
def test_an_order_knight_cannot_name_that_was_not_taken_never_reads_as_reproduced(order):
    # The other side of M1. Failed before: the order was left out, so a side request taken and the marker were enough.
    for page in (True, False):
        assert workflow.judge(unnamed(order, 200, True, page), SKIP) == ("inconclusive", workflow.OTHER), page
        assert workflow.judge(unnamed(200, 200, True, page), SKIP) == ("inconclusive", workflow.ELSEWHERE), page


@pytest.mark.parametrize("order", [401, 402, 403, 429, 500, None])
def test_an_order_knight_cannot_name_that_was_not_taken_is_no_drop_without_the_marker(order):
    # Failed before: the page had no marker, and the drop asked only the requests with a name.
    for page in (True, False):
        assert workflow.judge(unnamed(order, 200, False, page), SKIP) == ("inconclusive", workflow.OTHER), page


def test_an_order_knight_cannot_name_that_was_never_sent_is_not_sent():
    # Failed before: reproduced with the marker, and dropped without it.
    for marker, page in itertools.product(MARKER_LINES, (True, False)):
        rows = [r for r in unnamed(200, 200, marker, page) if not (r.get("run") == "skipped" and r.get("path_template") is None and r.get("kind") == "request")]
        assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.NOT_SENT), (marker, page)


def test_an_order_with_no_name_that_a_script_saw_redirected_is_unclear_as_a_named_one_is():
    # Failed before: reproduced.
    assert workflow.judge(unnamed(303, 200, True, page=False), SKIP) == ("inconclusive", workflow.UNCLEAR)
    assert workflow.judge(by_script(303, True), SKIP) == ("inconclusive", workflow.UNCLEAR)


STATUSES = (None, 200, 303, 402, 403, 404, 429, 401, 500)
# How the parser may name the order beside a side request: by a path of its own, by none, or by the one path an app such
# as a GraphQL one uses for everything.
ORDERS = {"named": "/shop/confirm", "unnamed": None, "one-path": SIDE}


@pytest.mark.parametrize("kind", ORDERS)
def test_every_verdict_that_says_something_meets_all_of_its_conditions(kind):
    """Every answer the target can give the order and a side request beside it, the order not sent and sent twice among
    them, with each page and marker. Failed before for each kind but the named one."""
    took, refused, seen = {200, 303}, {402, 404}, set()
    orders = [(), *((s,) for s in STATUSES), *itertools.product((401, 402, 200, 500), (200, 402))]
    for order, side, page, last, marker in itertools.product(orders, STATUSES, (True, False), (None, 200, 303, 404, 403, 500), MARKER_LINES):
        rows = pair(full={"page": page, "changes": [*CHANGES[:2], (7, "POST", ORDERS[kind], 200), (7, "POST", SIDE, 200)]},
                    skipped={"page": page, "marker": marker, "status": last,
                             "changes": [SECOND[0], *((6, "POST", ORDERS[kind], s) for s in order), (6, "POST", SIDE, side)]})
        result, why = workflow.judge(rows, SKIP)
        case = (order, side, page, last, marker, why)
        # The order's last answer; on one path for everything, the last that took it, since a second copy of it refused
        # after that is told from the side request by nothing, and the order was taken.
        final = next((s for s in reversed(order) if kind != "one-path" or s in took), None)
        assert result != "reproduced", case
        if why == workflow.REACHED:
            assert marker and last == 200 and final in took and side in took, case
            assert page or (final, side) == (200, 200), case
            # The full run's requests were answered with their own pages, so a redirect to another is no same end.
            assert side == 200 and kind != "unnamed" and 303 not in order, case
        elif why == workflow.REFUSED:
            assert not marker and order and {*order, side} <= refused, case
        elif why == workflow.NO_MARKER:
            assert not marker and order and page and last == 200 and {*order, side} <= took, case
        seen.add((result, why))
    # The walk is no empty one: each kind reaches both verdicts, and an order with no name is never called refused.
    assert {("inconclusive", workflow.ELSEWHERE), ("inconclusive", workflow.NO_MARKER)} <= seen
    assert (("inconclusive", workflow.REACHED) in seen) == (kind != "unnamed")
    assert (("inconclusive", workflow.REFUSED) in seen) == (kind != "unnamed")


# --- what else was sent beside a refused order, and a session that ended on the way -----------
# Failed before: a refusal was read from the requests the full run sent alone, so an order the page sent somewhere else
# instead, and the target took, was dropped; and the page a target shows a caller it signed out is a 2xx one
# without the marker, and that was read as the target's answer to the step left out.

ELSEWHERE = "/shop/confirm-express"  # a path the full run never sent its order to


@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
@pytest.mark.parametrize("extra", [200, 303, 401, 403, 429, 500, None])
def test_a_refused_order_beside_a_request_the_full_run_never_sent_drops_nothing(extra, page):
    second = [SECOND[0], (*SECOND[1], 402), (6, "POST", ELSEWHERE, extra)]
    rows = pair(full={"page": page, "changes": [*CHANGES[:2], (*CHANGES[2], 200)]}, skipped={"page": page, "marker": False, "changes": second})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.OTHER)
    # The same where the full run sent it and it failed there.
    rows = pair(full={"page": page, "changes": [*CHANGES[:2], (*CHANGES[2], 200), (7, "POST", ELSEWHERE, 500)]},
                skipped={"page": page, "marker": False, "changes": second})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.OTHER)


def test_a_refused_order_beside_another_the_target_refused_too_is_still_called_refused():
    rows = pair(skipped={"marker": False, "changes": [SECOND[0], (*SECOND[1], 402), (6, "POST", ELSEWHERE, 404)]})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.REFUSED)


@pytest.mark.parametrize("check", [302, 401, 403, 404, 500, None])
def test_a_page_without_the_marker_drops_nothing_once_the_session_ended(check):
    assert workflow.judge(pair(skipped={"marker": False, "check": check}), SKIP) == ("inconclusive", workflow.SIGNED_OUT)


# --- an ended session refuses the order too -------------------------------------------------
# Failed before: a signed-out caller's order is answered 400 or 419 where the form's token went with the session, and each
# was read as a refusal for the step left out. (A 403 or a 422 is a block, whatever the session did.)


@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
@pytest.mark.parametrize("status", [400, 402, 410, 419])
def test_a_refused_order_is_called_so_only_while_the_session_holds(status, page):
    for check in (200, 204, 299):
        assert workflow.judge(by_script(status, False, page=page, check=check), SKIP) == ("inconclusive", workflow.REFUSED), check
    for check in (302, 401, 403, 404, 500, None):
        assert workflow.judge(by_script(status, False, page=page, check=check), SKIP) == ("inconclusive", workflow.SIGNED_OUT), check


def test_a_block_or_a_refusal_that_may_be_anothers_keeps_its_own_reason_when_the_session_ended():
    assert workflow.judge(by_script(401, False, check=302), SKIP) == ("inconclusive", workflow.BLOCKED)
    assert workflow.judge(beside(404, order=200, marker=False, check=302), SKIP) == ("inconclusive", workflow.PARTLY)
    rows = pair(skipped={"marker": False, "check": 302, "changes": [SECOND[0], (*SECOND[1], 402), (6, "POST", ELSEWHERE, 200)]})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.OTHER)


@pytest.mark.parametrize("check", [200, 204, 299])
def test_a_page_without_the_marker_drops_nothing_and_says_what_else_answers_so(check):
    # The second run is the same order again within minutes, which a filter may answer 200 with a page
    # of its own while it lets the check path through. Failed before: not_reproduced, so a true hole was closed in silence.
    assert workflow.judge(pair(skipped={"marker": False, "check": check, "lands": "/orders"}), SKIP) == ("inconclusive", workflow.NO_MARKER)
    # Sent on to the very page the full run ended on, it may be an order that is pending. Failed before: a drop.
    assert workflow.judge(pair(skipped={"marker": False, "check": check}), SKIP) == ("inconclusive", workflow.SAME_PAGE)
    # The order was answered 303 here, so the reason says it was taken and calls the page alone 2xx.
    assert workflow.NO_MARKER.startswith("the target took the final request") and "page it led to was answered 2xx" in workflow.NO_MARKER


@pytest.mark.parametrize("status", [401, 403, 406, 409, 422, 429, 200, 303])
def test_a_filter_that_answers_the_repeated_order_never_drops_the_finding(status):
    """Both cases of a repeated order: the full run's order taken 200 with the marker, the second's answered with a block
    or with a page of the filter's own, the check path still 2xx. Failed before for 200 and 303 alone; the rest hold."""
    whole = {"changes": [*CHANGES[:2], (*CHANGES[2], 200)]}
    page = {} if status in (200, 303) else {"status": status}
    rows = pair(full=whole, skipped={"marker": False, "check": 200, "lands": "/challenge", "changes": [SECOND[0], (*SECOND[1], status)], **page})
    result, why = workflow.judge(rows, SKIP)
    assert (result, why) == ("inconclusive", workflow.NO_MARKER if status in (200, 303) else workflow.BLOCKED)
    # Nor is it a yes a person could give: neither run shows that the target took the order.
    assert why not in workflow.WAITS and "filter" in why


@pytest.mark.parametrize("kind", ORDERS)
def test_every_verdict_meets_its_conditions_beside_a_third_request_and_an_ended_session(kind):
    """The walk above sends only what the full run sent, which answers 200 there. This one adds a third request the full
    run never sent or that failed there, with each answer, the full run's order answered 303 too, and a session that held
    or did not. Failed before for both."""
    took, seen, some = {200, 303}, set(), (None, 200, 303, 402, 403, 429)
    for order, side, extra, there, whole, page, marker, check in itertools.product(
            some, some, some, ((), ((7, "POST", ELSEWHERE, 500),)), (200, 303), (True, False), MARKER_LINES, (200, 302, None)):
        full = [*CHANGES[:2], (7, "POST", ORDERS[kind], whole), (7, "POST", SIDE, whole), *there]
        second = [SECOND[0], (6, "POST", ORDERS[kind], order), (6, "POST", SIDE, side), (6, "POST", ELSEWHERE, extra)]
        result, why = workflow.judge(pair(full={"page": page, "changes": full},
                                          skipped={"page": page, "marker": marker, "check": check, "changes": second}), SKIP)
        case = (order, side, extra, there, whole, page, marker, check, why)
        refused = {402}  # never a 403: the first run is no control for a filter that stops a repeat
        assert result != "reproduced", case
        if why == workflow.REACHED:
            assert marker and {order, side} <= (took if page else {200}), case
            assert side == order == whole and kind != "unnamed", case
        elif why == workflow.REFUSED:
            assert not marker and {order, side} <= refused and extra == 402 and check == 200, case
        elif why == workflow.NO_MARKER:
            assert not marker and page and {order, side, extra} <= took and check == 200, case
        seen.add((result, why))
    assert {("inconclusive", workflow.NO_MARKER), ("inconclusive", workflow.SIGNED_OUT)} <= seen
    assert (("inconclusive", workflow.REACHED) in seen) == (kind != "unnamed")
    assert (("inconclusive", workflow.REFUSED) in seen) == (kind != "unnamed")


def test_an_order_sent_as_a_get_is_not_dropped_for_a_refused_side_request_when_its_marker_came():
    rows = pair(full={"changes": [*CHANGES[:2], (7, "POST", SIDE, 200)]}, skipped={"changes": [SECOND[0], (6, "POST", SIDE, 404)]})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.OTHER)


# --- the first fix leaned too far, and dropped a real skip for a side request or a block -------
# Each failed before: any 4xx on any of the last step's requests was not_reproduced, which drops the finding.


def beside(side, order=200, marker=True, page=False, **more):
    """A variant whose last step sends the order and a side request, both taken in the full run; the second run's side
    request answered `side` and its order `order`. `more` is the second run's alone, as its `check`."""
    return pair(full={"page": page, "changes": [*CHANGES[:2], (*CHANGES[2], 200), (7, "POST", SIDE, 200)]},
                skipped={"page": page, "marker": marker, "changes": [SECOND[0], (*SECOND[1], order), (6, "POST", SIDE, side)], **more})


@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
def test_a_side_request_refused_beside_a_marker_that_came_drops_nothing(page):
    assert workflow.judge(beside(404, page=page), SKIP) == ("inconclusive", workflow.PARTLY)
    assert workflow.judge(beside(429, page=page), SKIP) == ("inconclusive", workflow.BLOCKED)
    assert workflow.judge(beside(500, page=page), SKIP) == ("inconclusive", workflow.UNCLEAR)
    # Taken both, the same records reach the end: the refusal is what moved them.
    assert workflow.judge(beside(200, page=page), SKIP) == ("inconclusive", workflow.REACHED)


def test_one_refused_beside_one_taken_is_not_called_refused_since_neither_is_known_for_the_order():
    # A side request refused alone is inconclusive, and the record does not say which one is the side.
    for marker in MARKER_LINES:
        assert workflow.judge(beside(200, order=402, marker=marker), SKIP) == ("inconclusive", workflow.PARTLY)
        assert workflow.judge(beside(404, marker=marker), SKIP) == ("inconclusive", workflow.PARTLY)
    assert workflow.judge(beside(402, order=402, marker=False), SKIP) == ("inconclusive", workflow.REFUSED)
    # All refused and the marker came all the same: what carried the flow is something the judge does not see.
    assert workflow.judge(beside(402, order=402, marker=True), SKIP) == ("inconclusive", workflow.OTHER)
    # A fault beside it leaves which was which unknown.
    assert workflow.judge(beside(404, order=500, marker=False), SKIP) == ("inconclusive", workflow.UNCLEAR)
    # Nor is a page that was blocked or faulted beside it.
    for page_status in (401, 429, 500):
        rows = beside(404, order=303, marker=False, page=True)
        rows[[r.get("run") for r in rows].index("skipped")]["final_status"] = page_status
        assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.PARTLY), page_status


@pytest.mark.parametrize("marker", MARKER_LINES)
@pytest.mark.parametrize("status", [401, 403, 406, 407, 408, 409, 422, 429])
def test_a_block_is_never_a_drop(status, marker):
    """A status by which a target ends a session or limits a caller says nothing of the step left out. The
    second run comes right after the first, which is when a rate limit bites. So does a filter's 403 on a repeat, and the 409 or 422 a target gives for what the first run already did. The
    first run came before it, so it is no control. Failed before for those three: each dropped the finding."""
    for page in (True, False):
        assert workflow.judge(by_script(status, marker, page=page), SKIP) == ("inconclusive", workflow.BLOCKED), page
    assert workflow.judge(pair(skipped={"status": status, "marker": marker}), SKIP) == ("inconclusive", workflow.BLOCKED)


def test_a_block_beside_another_answer_stays_one():
    assert workflow.judge(beside(429, order=403, marker=False), SKIP) == ("inconclusive", workflow.BLOCKED)
    assert workflow.judge(beside(403, order=402, marker=False), SKIP) == ("inconclusive", workflow.BLOCKED)
    # Beside a request that was taken nothing says which was the order.
    assert workflow.judge(beside(403, order=200, marker=True), SKIP) == ("inconclusive", workflow.BLOCKED)
    # Sent again and taken in the same run, it is taken: that later request of the same kind is the control.
    again = {"changes": [SECOND[0], (*SECOND[1], 403), (*SECOND[1], 303)]}
    assert workflow.judge(pair(skipped=again), SKIP) == ("inconclusive", workflow.REACHED)


def test_an_order_sent_by_script_and_taken_is_judged_on_the_marker_it_brought():
    assert workflow.judge(by_script(200, True), SKIP) == ("inconclusive", workflow.REACHED)
    # Taken, with no page and no marker: the page may only be late, so nothing is dropped.
    assert workflow.judge(by_script(200, False), SKIP) == ("inconclusive", workflow.NO_PAGE)
    # A redirect a script followed ends on no page this judge can read.
    assert workflow.judge(by_script(303, True), SKIP) == ("inconclusive", workflow.UNCLEAR)


def test_a_marker_that_stood_in_the_page_before_the_last_step_shows_nothing():
    for change in ({"full": {"before": True}}, {"skipped": {"before": True}}):
        assert workflow.judge(pair(**change), SKIP) == ("inconclusive", workflow.MARKER_BEFORE), change
    assert workflow.judge(by_script(200, True, before=True), SKIP) == ("inconclusive", workflow.MARKER_BEFORE)


def test_what_the_target_refused_in_the_full_run_too_is_no_baseline():
    # The order itself refused, with its page still shown: the full run's last step changed nothing.
    assert workflow.judge(pair(full={"changes": [*CHANGES[:2], (*CHANGES[2], 403)]}), SKIP) == ("inconclusive", workflow.FINAL_READS)
    assert workflow.judge(pair(full={"changes": [CHANGES[0], (*CHANGES[1], 409), CHANGES[2]]}), SKIP) == ("inconclusive", workflow.SKIP_READS)
    # A side request refused in both runs says nothing of the order beside it.
    side = "/metrics"
    rows = pair(full={"changes": [*CHANGES, (7, "POST", side, 404)]}, skipped={"changes": [*SECOND, (6, "POST", side, 404)]})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.REACHED)


def test_a_request_sent_again_is_judged_on_its_last_answer_when_that_one_took_it():
    # A page that is answered 401, renews its token and sends the order again: both runs do so, and the order was taken.
    # Failed before: a request answered two ways was unclear whatever came last.
    renewed = {"changes": [*CHANGES[:2], (*CHANGES[2], 401), (*CHANGES[2], 200)]}
    again = {"changes": [SECOND[0], (*SECOND[1], 401), (*SECOND[1], 200)]}
    assert workflow.judge(pair(full=renewed, skipped=again), SKIP) == ("inconclusive", workflow.REACHED)
    # Taken and then refused, as a second click is: the first may have placed the order, so it is no refusal.
    twice = {"changes": [SECOND[0], (*SECOND[1], 200), (*SECOND[1], 409)]}
    for marker in MARKER_LINES:
        assert workflow.judge(pair(skipped={**twice, "marker": marker}), SKIP) == ("inconclusive", workflow.UNCLEAR)


def test_a_request_the_parser_could_not_name_is_no_baseline_of_its_own():
    unnamed = [*CHANGES[:2], (7, "POST", None)]
    assert workflow.judge(pair(full={"changes": unnamed}), SKIP) == ("inconclusive", workflow.FINAL_READS)


def changed(edit) -> list[dict]:
    rows = copy.deepcopy(pair())
    edit(rows)
    return rows


@pytest.mark.parametrize("rows, skip", [
    (None, SKIP), ([], SKIP), (["x"], SKIP), (pair()[1:], SKIP), (pair(), 3), (pair(), "5"), (pair(), True), (pair(), None),
    ([r for r in pair() if r.get("run") != "skipped"], SKIP), ([r for r in pair() if r.get("run") != "full"], SKIP),
    ([*pair(), {"kind": "step", "step": 1, "run": "third"}], SKIP),
    ([*pair(), {"kind": "run", "run": "full", "final_status": 200}], SKIP),
    ([*pair(), {"kind": "note", "run": "full"}], SKIP),
    (changed(lambda r: r[0].update(skip="5")), SKIP),
    (changed(lambda r: r[1].update(final_status="200")), SKIP), (changed(lambda r: r[1].update(final_status=True)), SKIP),
    (changed(lambda r: r[1].update(final_page=None)), SKIP), (changed(lambda r: r[1].pop("marker_before")), SKIP),
    (changed(lambda r: r[1].update(check_status="200")), SKIP), (changed(lambda r: r[1].update(check_status=True)), SKIP),
    (changed(lambda r: r[-1].update(status="403")), SKIP), (changed(lambda r: r[-1].update(status=True)), SKIP),
    (changed(lambda r: r[2].update(step=2)), SKIP), (changed(lambda r: r[2].update(ran=1)), SKIP),
    (changed(lambda r: r[8].update(marker_seen=None)), SKIP), (changed(lambda r: r[9].update(state_changing=None)), SKIP),
    ([{"kind": "variant", "skip": SKIP}, *one_run("full", changes=CHANGES), *one_run("skipped", changes=SECOND)], SKIP),
    ([{"kind": "variant", "skip": 7}, *pair()[1:]], 7), ([{"kind": "variant", "skip": 2}, *pair()[1:]], 2),
])
def test_records_that_are_no_finished_variant_calls_are_a_judge_error(rows, skip):
    with pytest.raises(workflow.JudgeError):
        workflow.judge(rows, skip)


# --- and what the full run left can read as a step skipped -----------
# Each failed before: the judge gave "reproduced", which verified the finding with no person asked, and never compared where
# the two runs landed.


def led(*requests, lands="/shop/thanks"):
    """A run's requests of the last step alone, (method, template, status) each, in the order the browser sent them."""
    return [{"kind": "request", "step": 7, "method": m, "path_template": p, "status": s, "blocked": False, "state_changing": m != "GET"} for m, p, s in requests]


def test_an_order_refused_by_the_page_that_lists_the_first_runs_order_is_no_same_end():
    # A taken order lands on /thanks; a refused one is sent back to /orders, where the first run's order holds the marker.
    assert workflow.judge(pair(skipped={"lands": "/orders"}), SKIP) == ("inconclusive", workflow.ELSEWHERE)
    assert workflow.judge(pair(skipped={"lands": None}), SKIP) == ("inconclusive", workflow.ELSEWHERE)
    assert workflow.judge(pair(full={"lands": None}, skipped={"lands": None}), SKIP) == ("inconclusive", workflow.ELSEWHERE)
    # With no marker there nothing says whose page it is, the shop's or a filter's, so no person is asked for a yes.
    assert workflow.judge(pair(skipped={"lands": "/orders", "marker": False}), SKIP) == ("inconclusive", workflow.NO_MARKER)
    # Nor does the page a drop was sent back from: the full run's own page with no marker drops nothing.
    assert workflow.judge(pair(skipped={"marker": False}), SKIP) == ("inconclusive", workflow.SAME_PAGE)
    # One page for both, a list of orders, says nothing of whose order it shows, so a person is asked.
    assert workflow.judge(pair(full={"lands": "/orders"}, skipped={"lands": "/orders"}), SKIP) == ("inconclusive", workflow.REACHED)
    # A redirect in one run and the order's own page in the other are two ends.
    direct = {"changes": [*CHANGES[:2], (*CHANGES[2], 200)]}
    assert workflow.judge(pair(full=direct), SKIP) == ("inconclusive", workflow.ELSEWHERE)


@pytest.mark.parametrize("requests, want", [
    ([("POST", "/order", 200)], ("/order", True)),
    ([("POST", "/order", 303), ("GET", "/thanks", 200), ("GET", "/logo", 200)], ("/thanks", True)),
    ([("POST", "/order", 302), ("POST", "/metrics", 204), ("GET", "/a", 301), ("GET", "/thanks", 299)], ("/thanks", True)),
    ([("POST", "/order", 307), ("GET", "/logo", 200), ("POST", "/order/2", 303), ("GET", "/thanks", 200)], ("/thanks", True)),
    ([("POST", "/order", 308), ("POST", "/order/2", 200), ("GET", "/logo", 200)], ("/order/2", True)),
    # A page that failed is still the page it led to.
    ([("POST", "/order", 303), ("GET", "/thanks", 404)], ("/thanks", False)), ([("POST", "/order", 303), ("GET", "/thanks", 500)], ("/thanks", False)),
    ([("POST", "/order", 303)], (None, False)), ([("POST", "/order", 303), ("GET", "/thanks", 302)], (None, False)),
    ([("POST", "/order", 303), ("GET", "/thanks", None), ("GET", "/logo", 200)], (None, False)),
    ([("POST", "/order", 303), ("GET", None, 200)], (None, True)), ([("POST", "/order", 402), ("GET", "/thanks", 200)], (None, False)),
])
def test_a_request_leads_to_the_page_its_redirects_end_on(requests, want):
    (end,) = workflow._landings(led(*requests), 7, {("POST", "/order")})[("POST", "/order")] or {(None, False)}
    assert end == want


def test_a_redirect_is_not_followed_into_another_step_or_a_blocked_request():
    rows = led(("POST", "/order", 303), ("GET", "/elsewhere", 200), ("GET", "/blocked", 200), ("GET", "/thanks", 200))
    rows[1]["step"], rows[2]["blocked"] = 6, True
    assert workflow.led_to(rows, 0) is rows[3]


def test_a_request_sent_twice_is_held_to_every_place_it_led_to():
    twice = [*CHANGES[:2], (*CHANGES[2], 303), (*CHANGES[2], 200)]
    assert workflow.judge(pair(skipped={"changes": [SECOND[0], (*SECOND[1], 303), (*SECOND[1], 200)]}), SKIP) == ("inconclusive", workflow.ELSEWHERE)
    assert workflow.judge(pair(full={"changes": twice}, skipped={"changes": [SECOND[0], (*SECOND[1], 303), (*SECOND[1], 200)]}), SKIP) == \
        ("inconclusive", workflow.REACHED)


def test_what_a_person_must_confirm_says_which_run_left_the_step_out_and_who_had_done_it():
    # Nor is one ever called not reproduced: a finding of exploit class is never dropped by
    # itself. Failed before: a plain 400 dropped it, by which a filter may stop the second run's repeated order too.
    assert workflow.RESULTS == ("inconclusive",) and tuple(workflow.REASONS) == workflow.RESULTS
    assert workflow.REFUSED not in workflow.WAITS and "filter" in workflow.REFUSED
    # And the two reasons that leave a finding for a person to reject say that a rejection is for good.
    # Failed before: "a person closes it", so one closed on a filter's word would have hidden a true hole from every later call.
    for why in (workflow.REFUSED, workflow.NO_MARKER):
        assert "run the variant again later before you reject it" in why and "no later call brings back" in why
    for words in ("the second run left the step out", "the first run had done the step as the same account", "a target that keeps it",
                  "a person must confirm it"):
        assert words in workflow.REACHED, words
    assert "did not check that the step was done" not in workflow.REACHED
    assert all(len(reason) <= 512 for each in workflow.REASONS.values() for reason in each)


# --- A page's own POST on every page, a fault on the way, and the whole table of verdicts ----------------


def with_track(rows, status=204):
    """Each step of both runs also sends the page's own POST, as a script that counts page views does on every page."""
    track = {"kind": "request", "method": "POST", "path_template": "/track", "status": status, "relay_answer": False, "blocked": False,
             "body": "sent", "state_changing": True}
    return [*rows, *({**track, "step": r["step"], "run": r["run"]} for r in rows if r.get("kind") == "step" and r["ran"] and r["step"] > 1)]


READING = (*FLOW[:6], "open")  # the last step opens /orders/latest


def reading(types, skip, changes, second):
    return [{"kind": "variant", "skip": skip}, *one_run("full", types=types, changes=changes),
            *one_run("skipped", types=[*types[:skip - 1], *types[skip:]], changes=second)]


@pytest.mark.parametrize("last", ["open", "capture"])
def test_case_a_a_flow_that_ends_by_reading_shows_nothing_whatever_its_pages_send(last):
    """Failed before: reproduced. The page's own POST stood for the last step's change, and the page it reads shows the
    first run's order."""
    rows = reading((*FLOW[:6], last), SKIP, CHANGES[:2], SECOND[:1])
    assert workflow.judge(rows, SKIP) == workflow.judge(with_track(rows), SKIP) == ("inconclusive", workflow.FINAL_READS)
    # Nor where the page's POST is its own alone, sent by no other step.
    own = reading((*FLOW[:6], last), SKIP, [*CHANGES[:2], (7, "POST", "/orders/seen", 204)], [SECOND[0], (6, "POST", "/orders/seen", 204)])
    assert workflow.judge(own, SKIP) == ("inconclusive", workflow.FINAL_READS)


def test_case_a_a_click_that_leads_to_a_page_and_changes_nothing_ends_by_reading_too():
    rows = pair(full={"changes": CHANGES[:2]}, skipped={"changes": SECOND[:1]})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.FINAL_READS)
    assert workflow.judge(with_track(rows), SKIP) == ("inconclusive", workflow.SHARED)


def test_case_d_a_read_only_step_left_out_passes_no_check_by_whatever_its_page_sends():
    """The skipped step. Failed before: reproduced."""
    changes = [CHANGES[0], (5, "POST", "/shop/pay"), CHANGES[2]]
    rows = pair(skip=4, full={"changes": changes}, skipped={"changes": [CHANGES[0], (4, "POST", "/shop/pay"), (6, "POST", "/shop/confirm")]})
    assert workflow.judge(with_track(rows), 4) == ("inconclusive", workflow.SKIP_READS)
    own = pair(skip=4, full={"changes": [*changes, (4, "POST", "/pay/seen", 204)]}, skipped={"changes": [CHANGES[0], (4, "POST", "/shop/pay"), (6, "POST", "/shop/confirm")]})
    assert workflow.judge(own, 4) == ("inconclusive", workflow.SKIP_READS)


def test_a_pages_own_post_beside_real_changes_hides_none_of_them():
    assert workflow.judge(with_track(pair()), SKIP) == ("inconclusive", workflow.REACHED)
    assert workflow.judge(with_track(pair(skipped={"marker": False, "lands": "/orders"})), SKIP) == ("inconclusive", workflow.NO_MARKER)
    # One path for every request, as a GraphQL app has, the queries of its pages among them: no step's change is told from a
    # page's, so nothing is judged, and the reason is the true one.
    one = [(n, "POST", "/graphql", 200) for n in (2, 3, 4, 5, 6, 7)]
    rows = pair(full={"changes": one, "page": False}, skipped={"changes": one[:-1], "page": False})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.SHARED)


@pytest.mark.parametrize("page", [True, False], ids=["a-page", "a-script"])
def test_a_checkout_whose_every_form_posts_to_one_path_is_judged(page):
    """Failed before: FINAL_READS, for a request any other step had taken too was no step's
    change. Only what an open or a capture had taken is a page's own."""
    status = 303 if page else 200
    one = [(n, "POST", "/checkout", status) for n in (3, 5, 7)]
    second = [(3, "POST", "/checkout", status), (6, "POST", "/checkout", status)]
    rows = pair(full={"changes": one, "page": page}, skipped={"changes": second, "page": page})
    assert workflow.judge(rows, SKIP) == workflow.judge(with_track(rows), SKIP) == ("inconclusive", workflow.REACHED)
    # A page a person only opens that posts there too takes it away again, for the last step and for the one left out.
    opened = [(4, "POST", "/checkout", 200)]
    assert workflow.judge(pair(full={"changes": [*one, *opened], "page": page}, skipped={"changes": second, "page": page}), SKIP) == ("inconclusive", workflow.SHARED)
    skipped_shares = [CHANGES[0], (4, "POST", "/shop/pay"), *CHANGES[1:]]
    assert workflow.judge(pair(full={"changes": skipped_shares}), SKIP) == ("inconclusive", workflow.SHARED)


@pytest.mark.parametrize("marker", MARKER_LINES)
@pytest.mark.parametrize("added", [500, 503, None, 402, 409])
@pytest.mark.parametrize("answer", [303, 400, 402])
def test_case_b_a_fault_at_an_earlier_step_of_the_second_run_is_no_answer_to_the_step_left_out(answer, added, marker):
    """Failed before: add to cart answered 500, then the confirm refused for an empty cart, dropped the finding. It holds
    back a drop alone: an order taken with the marker still asks a person. Failed between: EARLIER."""
    rows = pair(skipped={"marker": marker, "lands": "/shop/thanks" if marker else "/orders",
                         "changes": [(3, "POST", "/shop/add", added), (6, "POST", "/shop/confirm", answer)]})
    want = workflow.EARLIER if not marker else workflow.REACHED if answer == 303 else workflow.OTHER
    assert workflow.judge(rows, SKIP) == ("inconclusive", want)
    assert workflow.went_otherwise(rows, SKIP) == [3]


def test_an_order_taken_with_no_cart_and_no_payment_asks_a_person():
    """Its own case: the add step left out, the pay step refused 409, the order taken and the marker there."""
    rows = pair(skip=3, skipped={"changes": [(4, "POST", "/shop/pay", 409), (6, "POST", "/shop/confirm")]})
    assert workflow.judge(rows, 3) == ("inconclusive", workflow.REACHED) and workflow.went_otherwise(rows, 3) == [5]


def test_a_pages_own_beat_that_came_less_often_is_no_step_gone_otherwise():
    """Failed before: EARLIER, by the page's timer alone."""
    beat = [(n, "POST", "/beat", 204) for n in (2, 3, 3, 3, 4, 5, 6)]
    fewer = [(n, "POST", "/beat", 204) for n in (2, 3, 4)]
    for marker, want in ((True, ("inconclusive", workflow.REACHED)), (False, ("inconclusive", workflow.NO_MARKER))):
        rows = pair(full={"changes": [*CHANGES, *beat]}, skipped={"marker": marker, "lands": "/shop/thanks" if marker else "/orders", "changes": [*SECOND, *fewer]})
        assert workflow.judge(rows, SKIP) == want and workflow.went_otherwise(rows, SKIP) == []
    # Nor is a page only opened that sent what the full run's sent with no name.
    rows = pair(full={"changes": [*CHANGES, (4, "POST", None, 200)]}, skipped={"marker": False, "lands": "/orders"})
    assert workflow.judge(rows, SKIP) == ("inconclusive", workflow.NO_MARKER)


def test_a_later_step_refused_as_plainly_as_the_last_is_no_drop_either():
    """A gift card the full run spent is answered 400 in the second, and the order 402:
    the shop may never check the address step that was left out. Failed before: not_reproduced."""
    for card in (400, 402, 410, 409, 500, None):
        rows = pair(skip=3, skipped={"marker": False, "changes": [(4, "POST", "/shop/pay", card), (6, "POST", "/shop/confirm", 402)]})
        assert workflow.judge(rows, 3) == ("inconclusive", workflow.EARLIER) and workflow.went_otherwise(rows, 3) == [5], card
    # The order alone refused keeps its own reason, and one taken with the marker still asks a person.
    assert workflow.judge(pair(skip=3, skipped={"marker": False, "changes": [(4, "POST", "/shop/pay"), (6, "POST", "/shop/confirm", 402)]}), 3) == \
        ("inconclusive", workflow.REFUSED)


def test_an_order_taken_with_no_page_known_to_differ_is_never_dropped():
    """Its table. Failed before: rows two and three were dropped, since a page with no name read as another page."""
    def judged(full=(), second=(), there="/shop/thanks", here="/shop/thanks"):
        return workflow.judge(pair(full={"lands": there, "changes": [*CHANGES, *full]}, skipped={"marker": False, "lands": here, "changes": [*SECOND, *second]}), SKIP)

    same = ("inconclusive", workflow.SAME_PAGE)
    assert judged() == judged(there=None, here=None) == judged(here=None) == judged(there=None) == same
    beside = [(7, "POST", None, 200)], [(6, "POST", None, 200)]
    assert judged(*beside) == judged(*beside, here="/shop/cart") == same
    # A page with a name of its own that differs is another end than the full run's: back to the cart, or another order's page (docs/engineering/known-gaps.md).
    assert judged(here="/shop/cart") == judged(there="/thanks/XK42", here="/thanks/ZP17") == ("inconclusive", workflow.NO_MARKER)
    # So is a page that answers the order itself, whatever a request beside it did.
    own = {"changes": [*CHANGES[:2], (*CHANGES[2], 200)]}
    assert workflow.judge(pair(full=own, skipped={"marker": False, "changes": [SECOND[0], (*SECOND[1], 200)]}), SKIP) == ("inconclusive", workflow.NO_MARKER)
    # Two requests, each sent on: one that led to the same page as before leaves it unknown which carried the order.
    two = [(7, "POST", SIDE, 303)], [(6, "POST", SIDE, 303)]
    assert judged(*two) == same and judged(*two, here="/shop/cart") == ("inconclusive", workflow.NO_MARKER)


@pytest.mark.parametrize("status", [400, 404, 410, 500, 503])
def test_an_order_sent_on_to_the_full_runs_page_that_then_failed_asks_a_person(status):
    """Failed before: UNCLEAR."""
    for marker, check, want in ((True, None, workflow.BROKE), (False, 200, workflow.BROKE), (False, 302, workflow.UNCLEAR), (False, None, workflow.UNCLEAR)):
        assert workflow.judge(pair(skipped={"status": status, "marker": marker, "check": check}), SKIP) == ("inconclusive", want), (marker, check)
    # Another page that failed, one with no name, and a fault on a page no redirect led to say nothing.
    for lands in ("/orders", None):
        assert workflow.judge(pair(skipped={"status": status, "lands": lands}), SKIP) == ("inconclusive", workflow.UNCLEAR), lands
    own = pair(full={"changes": [*CHANGES[:2], (*CHANGES[2], 200)]}, skipped={"status": status, "changes": [SECOND[0], (*SECOND[1], 200)]})
    assert workflow.judge(own, SKIP) == ("inconclusive", workflow.UNCLEAR)


def test_case_b_holds_for_a_step_after_the_one_left_out_and_for_a_request_with_no_name():
    rows = pair(skip=3, skipped={"marker": False, "changes": [(4, "POST", "/shop/pay", 409), (6, "POST", "/shop/confirm", 402)]})
    assert workflow.judge(rows, 3) == ("inconclusive", workflow.EARLIER) and workflow.went_otherwise(rows, 3) == [5]
    # The same step taken there too, one place earlier for the step left out before it, is no difference.
    assert workflow.judge(pair(skip=3, skipped={"changes": [(4, "POST", "/shop/pay"), (6, "POST", "/shop/confirm")]}), 3) == ("inconclusive", workflow.REACHED)
    # Nor is the step right before the last one passed over.
    kinds, terms = (*FLOW[:5], "click", "click"), [*CHANGES[:2], (6, "POST", "/shop/terms"), CHANGES[2]]
    for answer, want in ((500, ("inconclusive", workflow.EARLIER)), (303, ("inconclusive", workflow.NO_MARKER))):
        rows = [{"kind": "variant", "skip": SKIP}, *one_run("full", types=kinds, changes=terms),
                *one_run("skipped", types=[*kinds[:4], *kinds[5:]], marker=False, check=200, lands="/orders", changes=[SECOND[0], (5, "POST", "/shop/terms", answer), SECOND[1]])]
        assert workflow.judge(rows, SKIP) == want, answer
    whole = [(3, "POST", None, 200), *CHANGES]
    for changes, want in ((SECOND, workflow.EARLIER), ([(3, "POST", None, 500), *SECOND], workflow.EARLIER), ([(3, "POST", None, 200), *SECOND], workflow.NO_MARKER)):
        assert workflow.judge(pair(full={"changes": whole}, skipped={"marker": False, "lands": "/orders", "changes": changes}), SKIP)[1] == want
    # Refused in the full run too, it is no difference between the two.
    both = pair(full={"changes": [*CHANGES, (4, "POST", "/x", 500)]}, skipped={"marker": False, "lands": "/orders", "changes": [*SECOND, (4, "POST", "/x", 500)]})
    assert workflow.judge(both, SKIP) == ("inconclusive", workflow.NO_MARKER)


# The judge's whole table. First what each run can show that settles it alone, in the order the judge asks.
FULL_SAYS = {
    "no-marker": ({"marker": False}, "NO_BASELINE"), "bad-page": ({"status": 409}, "NO_BASELINE"), "stopped": ({"ran": 6}, "NO_BASELINE"),
    "marker-before": ({"before": True}, "MARKER_BEFORE"), "last-changes-nothing": ({"changes": CHANGES[:2]}, "FINAL_READS"),
    "last-refused": ({"changes": [*CHANGES[:2], (*CHANGES[2], 402)]}, "FINAL_READS"),
    "left-out-changes-nothing": ({"changes": [CHANGES[0], CHANGES[2]]}, "SKIP_READS"),
    "a-page-sends-the-same": ({"changes": [*CHANGES, (4, "POST", "/shop/confirm")]}, "SHARED"),
}
SECOND_SAYS = {
    "stopped": ({"ran": 5}, "STOPPED"), "marker-before": ({"before": True}, "MARKER_BEFORE"), "not-sent": ({"changes": SECOND[:1]}, "NOT_SENT"),
}
# Then every pair that is left: what the target answered the second run's order, and the page that run ended on. The columns
# are the marker at its end, no marker while the session held, and no marker once it had ended. `other` is a 2xx page at
# another place than the full run's, and `none` an order a script sent, which loads no page.
ANSWERS = {"taken": 303, "refused": 402, "blocked": 409, "faulted": 500, "unanswered": None}
PAGES = {"same": (200, "/shop/thanks"), "other": (200, "/orders"), "refusal": (404, "/shop/thanks"), "block": (401, "/shop/thanks"),
         "fault": (500, "/shop/thanks"), "none": None}
TABLE = """
taken      same     REACHED    SAME_PAGE  SIGNED_OUT
taken      other    ELSEWHERE  NO_MARKER  SIGNED_OUT
taken      refusal  BROKE      BROKE      UNCLEAR
taken      block    BLOCKED    BLOCKED    BLOCKED
taken      fault    BROKE      BROKE      UNCLEAR
taken      none     REACHED    NO_PAGE    NO_PAGE
refused    same     OTHER      REFUSED    SIGNED_OUT
refused    other    OTHER      REFUSED    SIGNED_OUT
refused    refusal  OTHER      REFUSED    SIGNED_OUT
refused    block    OTHER      REFUSED    SIGNED_OUT
refused    fault    OTHER      REFUSED    SIGNED_OUT
refused    none     OTHER      REFUSED    SIGNED_OUT
blocked    same     BLOCKED    BLOCKED    BLOCKED
blocked    other    BLOCKED    BLOCKED    BLOCKED
blocked    refusal  BLOCKED    BLOCKED    BLOCKED
blocked    block    BLOCKED    BLOCKED    BLOCKED
blocked    fault    BLOCKED    BLOCKED    BLOCKED
blocked    none     BLOCKED    BLOCKED    BLOCKED
faulted    same     UNCLEAR    UNCLEAR    UNCLEAR
faulted    other    UNCLEAR    UNCLEAR    UNCLEAR
faulted    refusal  UNCLEAR    UNCLEAR    UNCLEAR
faulted    block    UNCLEAR    UNCLEAR    UNCLEAR
faulted    fault    UNCLEAR    UNCLEAR    UNCLEAR
faulted    none     UNCLEAR    UNCLEAR    UNCLEAR
unanswered same     UNCLEAR    UNCLEAR    UNCLEAR
unanswered other    UNCLEAR    UNCLEAR    UNCLEAR
unanswered refusal  UNCLEAR    UNCLEAR    UNCLEAR
unanswered block    UNCLEAR    UNCLEAR    UNCLEAR
unanswered fault    UNCLEAR    UNCLEAR    UNCLEAR
unanswered none     UNCLEAR    UNCLEAR    UNCLEAR
"""


def ended(answer, page, marker, held):
    """The full run's and the second run's sides of one cell of TABLE."""
    script, status = PAGES[page] is None, ANSWERS[answer]
    second = {"page": not script, "marker": marker, "check": None if marker else 200 if held else 302,
              "changes": [SECOND[0], (*SECOND[1], 200 if script and answer == "taken" else status)]}
    if script:
        return {"page": False, "changes": [*CHANGES[:2], (*CHANGES[2], 200)]}, second
    return {}, {**second, "status": PAGES[page][0], "lands": PAGES[page][1]}


def test_the_judges_whole_table():
    rows = [line.split() for line in TABLE.strip().splitlines()]
    assert [tuple(row[:2]) for row in rows] == list(itertools.product(ANSWERS, PAGES))  # every pair, once
    cells = [(row[0], row[1], n, row[2 + n]) for row in rows for n in range(3)]
    result_of = {why: result for result, reasons in workflow.REASONS.items() for why in reasons}
    for answer, page, n, want in cells:
        full, second = ended(answer, page, n == 0, n == 1)
        why = getattr(workflow, want)
        assert workflow.judge(pair(full=full, skipped=second), SKIP) == (result_of[why], why), (answer, page, n)
        # A run that settles it alone does so beside every cell of the other.
        for name, (change, said) in FULL_SAYS.items():
            assert workflow.judge(pair(full=change, skipped=second), SKIP) == ("inconclusive", getattr(workflow, said)), (name, answer, page, n)
        # Another step that went otherwise there is the reason in place of the two that speak of a no, and of no other cell's.
        otherwise = {**second, "changes": [(*SECOND[0], 500), second["changes"][1]]}
        assert workflow.judge(pair(full=full, skipped=otherwise), SKIP) == \
            (("inconclusive", workflow.EARLIER) if want in ("NO_MARKER", "REFUSED") else (result_of[why], why)), (answer, page, n)
    for name, (change, said) in SECOND_SAYS.items():
        for marker in MARKER_LINES:
            assert workflow.judge(pair(skipped={**change, "marker": marker}), SKIP) == ("inconclusive", getattr(workflow, said)), (name, marker)
    # Nothing is called reproduced, and eight cells of the ninety ask a person, each an order that was taken: with the marker
    # on the full run's page, on another, or in the page a script sent it from; or sent on to the full run's page, which failed
    # or, while the session held, came without it.
    asks = [c for c in cells if getattr(workflow, c[3]) in workflow.WAITS]
    assert [(*c[:3], c[3]) for c in asks] == [
        ("taken", "same", 0, "REACHED"), ("taken", "same", 1, "SAME_PAGE"), ("taken", "other", 0, "ELSEWHERE"), ("taken", "refusal", 0, "BROKE"), ("taken", "refusal", 1, "BROKE"),
        ("taken", "fault", 0, "BROKE"), ("taken", "fault", 1, "BROKE"), ("taken", "none", 0, "REACHED")]
    assert all(result_of[why] == "inconclusive" and "a person must" in why for why in workflow.WAITS)
    assert set(result_of.values()) == {"inconclusive"}


@pytest.mark.parametrize("status", [None, 103])
@pytest.mark.parametrize("step", [5, 7])
def test_a_request_with_no_final_answer_in_the_full_run_never_stands_for_one_the_target_took(step, status):
    # "not known" never helps a finding. TABLE's row "unanswered" holds the second run to it, this one the full run:
    # the step left out, or the order itself, with no final answer there leaves nothing to compare, whatever the second run shows.
    full = {"changes": [(*c[:3], status) if c[0] == step else c for c in CHANGES]}
    for marker in MARKER_LINES:
        result, why = workflow.judge(pair(full=full, skipped={"marker": marker}), SKIP)
        assert result == "inconclusive" and why in (workflow.FINAL_READS, workflow.SKIP_READS) and why not in workflow.WAITS


def test_every_reason_is_in_the_closed_table_once_and_no_verdict_is_outside_it():
    reasons = [r for each in workflow.REASONS.values() for r in each]
    # Twenty of the judge's own, and the one findings gives in its place when Knight's own cap cut the call.
    assert tuple(workflow.REASONS) == workflow.RESULTS and len(set(reasons)) == len(reasons) == 21
    assert "CUT" not in {n.id for f in ast.walk(ast.parse(Path(workflow.__file__).read_text(encoding="utf-8"))) if isinstance(f, ast.FunctionDef) for n in ast.walk(f) if isinstance(n, ast.Name)}
    assert workflow.RUNS == parse.WORKFLOW_RUNS and workflow.FIRST_SKIP == parse.FIRST_SKIP


@pytest.mark.parametrize("name", ["weak", "held", "script", "kept"])
def test_the_lab_checkouts_answer_key_is_what_the_judge_says(name):
    key = yaml.safe_load((ROOT / "lab" / "answers" / "workflow.yaml").read_text(encoding="utf-8"))
    (flow,) = [f for f in key["flows"] if f["name"] == name]
    types = [s["type"] for s in flow["steps"]]
    changes = [(n, "POST", f"/shop/{name}/{flow['steps'][n - 1]['name'].lower().replace(' ', '-')}") for n in flow["state_changing"]]
    for each in flow["skips"]:
        k = each["skip"]
        second = [(n - (n > k), method, path) for n, method, path in changes if n != k]
        page = name != "script"
        # Each confirm answers its order itself: with the page the run ends on, or by script, whose page stays 200.
        answer = each["final_status"] if page else 409 if k == 3 else 402
        if k == 3:  # the pay step is refused too, for the empty cart
            second = [(*second[0], 409), *second[1:]]
        whole, second = [*changes[:-1], (*changes[-1], 200)], [*second[:-1], (*second[-1], answer)]
        rows = [{"kind": "variant", "skip": k}, *one_run("full", types=types, changes=whole, page=page),
                *one_run("skipped", types=[*types[:k - 1], *types[k:]], changes=second, status=each["final_status"],
                         marker=each["reason"] == "reached", page=page, check=None if each["reason"] == "reached" else 200)]
        assert workflow.judge(rows, k) == (each["verdict"], getattr(workflow, each["reason"].upper())), (name, k)


def test_the_browsers_recorded_variant_goes_through_the_parser_to_the_judge():
    # The recorded flow leaves out its fill, which sent nothing, so the judge takes it for no check passed by.
    rows = parse.workflow_variant_v1((ROOT / "tests" / "fixtures" / "workflow_variant" / "skip_confirmed.json").read_bytes())
    assert workflow.judge(rows, 3) == ("inconclusive", workflow.SKIP_READS)
    alone = parse.workflow_variant_v1((ROOT / "tests" / "fixtures" / "workflow_variant" / "full_not_seen.json").read_bytes())
    with pytest.raises(workflow.JudgeError):
        workflow.judge(alone, 3)
