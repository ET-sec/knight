"""The workflow judge: whether a flow still reaches its end with one of its steps left out.

judge reads the records of one variant call (parse.workflow_variant_v1, as the run loop files them in
`workflow_variants`): the step left out, then two runs of one signed step list, the first in full and the second without
that step, each with its steps, whether each ran, whether the last page held the call's marker, the status of the last
page the main frame loaded, whether the last step loaded it, whether the page held the marker before that step, on the
second run what the target answered the scope's check path after it, and each request as a method, a path template, a
status and whether it may have changed state at the origin. It
reads nothing else and sends nothing, and its reasons are fixed sentences that quote no value. The skip it is given is
the call's own signed inputs.skip, never a number the tool printed.

A step changed something when it is no open or capture, which only read, and it sent a request, named by method and path
template, that may change state, that the target answered 2xx or 3xx, and that no open or capture of the same run had taken:
a page's own POST, such as a count of page views, is sent by a page a person only opens too and is no step's change.
A form that posts where another click posts is a change of each. An app that sends everything to
one path, as a GraphQL one does, opens its pages through it and is never judged (SHARED). The first rule that holds decides:
- the full run did not end on a 2xx page that held the marker: inconclusive, since nothing shows the flow works whole;
- the page held the marker before the last step, in either run: inconclusive. A success text that stands in a template or
  a script says nothing of the request sent after it;
- its final step changed nothing at the origin: inconclusive. A flow that ends by opening a page, such as the last
  order, shows that page again after any earlier order, the full run's own included;
- the step left out changed nothing at the origin in the full run: inconclusive. Leaving out a page a person only looks at
  is no check passed by;
- the run without the step stopped before its final step was done: inconclusive. A button that is not on the page stops a
  browser and says nothing of what the server would have answered;
- its final step did not send every request the full run's final step changed something with, as often as the target took
  it there, those with no name here counted together: inconclusive, whatever its page says.

Then the outcomes that say something, each held to all of its conditions, each inconclusive as everything else is. A
request is refused by a 4xx, but for BLOCKS: 401, 407, 408 and 429, by which a target ends a session or limits a caller,
and 403, 406, 409 and 422, by which a filter stops a repeat or a target refuses what the first run already did.
The full run came before it, so it is no control for those. A later request of
the same kind that the target took would be one, and this call sends none.

- WAITS, four inconclusives a person may confirm. In each the target took every final request at least as often as in the
  full run, the last time it was sent among them, and every one with no name. REACHED: the marker came after the last step;
  the page the last step loaded was 2xx, or, where a script sent them and no page was loaded, none was answered with a
  redirect; and each final request led to the same path template in both runs (_landings). ELSEWHERE: the same, but the
  requests led to two templates or to one with no name. A taken order whose page is named by a short reference ends so, and so
  does a refused one sent back to /orders, which lists the first run's order: the person sees both. BROKE: a redirect led
  each to the template it led to in the full run, and that page answered 4xx, no block, or 5xx, as a thanks page that finds no
  payment does; the marker came all the same, or the session still held. SAME_PAGE: a redirect led one
  to the page it led to in the full run, or to one with no name, that page was 2xx and held no marker, and the session still
  held: a thanks page that says the payment is pending ends so.
- REFUSED: the marker did not come, the session still opened the check path after the run, and every
  changing request of the last step was refused each time it was sent, one the full run never sent or was refused itself
  among them, and neither run's last step sent one with no name. And every other step had taken what it changed
  something with in the full run (EARLIER): the two runs else differ in more than the step left out, a cart that a fault left
  empty for one, and a no at the end says nothing of that step. So does a later step the target refused as
  plainly as the last: its ground may be what the full run used up, a gift card for one. This holds back a no alone,
  here and in NO_MARKER: a target that takes the order though more than one step is missing shows more, not less.
- NO_MARKER: the target took every changing request of the last step each time, the page that step loaded was 2xx without
  the marker, the session held, and each request itself was answered 2xx or a redirect led it to another page than in the
  full run, both with a name (_apart). A sound shop answers an order with a step missing so. A filter does too, 200 with a
  page of its own, for the second run is by its making the same account's same order again within minutes. Nor may a person
  confirm it, for neither run shows that the target took the order: the finding stays a candidate, which a person rejects.

No rule here drops a finding: the second run repeats an
order, so whatever says no at its end may be a filter's word, a plain 400 as much as a 403. What it met is told by its reason,
and a person may reject the finding, for good: no later call brings it back, so the reason says to run the variant again
first (FOR_GOOD). REFUSED still means the order's own answer: a block or a fault is none, nor is a refusal
that may be a side request's, such as a page's metrics; the page's own 4xx is no refusal, since it answers a request of its
own; and a session the target ended on the way has a reason of its own, since the page is then its sign-in page, and a
refusal its answer to a caller it no longer knows: a 4xx for a form token that went with the session.

No rule here gives "reproduced": the judge sees how two runs ended, and not why. The step was left
out of the second run alone. The first had done it as the same account minutes before, and so had the map the call was
planned from, so a target that checks the step and keeps it on the account reads as one that does not check it; so does
one that refuses the order by the page a taken one leads to, when that page shows the last order that went through. No
order of the runs tells those apart. So WAITS leaves the finding a candidate, and only a person who was shown the two runs
moves it (docs/engineering/known-gaps.md).
"""

from __future__ import annotations

from typing import Any, NamedTuple

RESULTS = ("inconclusive",)  # never reproduced, which a person says (WAITS), nor not_reproduced: a no may be a filter's
RUNS = ("full", "skipped")  # parse.WORKFLOW_RUNS
# What a person is told of a finding only a person can close: a rejection is for good, and a filter may be gone at the next run.
FOR_GOOD = "it may stay open; run the variant again later before you reject it, since no later call brings back a finding a person rejected"
FIRST_SKIP = 3  # parse.FIRST_SKIP
READS = ("open", "capture")  # the step types that only read: a request one of them sent is its page's own
# The statuses by which a target ends a session, limits a caller or gives up waiting (which adds any 5xx: that
# one is a fault here), or by which a filter stops a repeat or the target refuses what the first run did.
# None says anything of the step left out. 406 is a filter's answer; 400 is none of these, since an honest shop
# answers an order with a step missing so.
BLOCKS = frozenset({401, 403, 406, 407, 408, 409, 422, 429})

MARKER_BEFORE = ("the page held the call's marker before the flow's final step ran, so holding it afterwards says nothing of what the "
                 "target answered")
NO_BASELINE = "the flow run in full did not end on a page answered 2xx that held the call's marker, so nothing can be compared"
FINAL_READS = ("the flow's final step changed nothing at the target, so its last page may show what an earlier run left, and says "
               "nothing of the step left out")
SKIP_READS = "the step left out changed nothing at the target when the flow ran in full, so leaving it out passes no check by"
SHARED = ("all that the flow's final step, or the step left out, changed something with when the flow ran in full is what opening a page "
          "had taken too, so Knight cannot tell the step's own request from a page's; an app that sends everything to one path reads so")
STOPPED = ("the flow without the step stopped before its final step was done, which shows what the page offered and not what "
           "the target would have answered")
NOT_SENT = ("the final step of the flow without the step did not send every request that changed the target when the flow ran "
            "in full, so its last page says nothing")
UNCLEAR = ("the flow without the step ended on a redirect, an error page, a server fault, an answer that never came, a request taken "
           "and then refused, or no page of the target's, so nothing is shown")
NO_PAGE = ("the target took the final request of the flow without the step, but that step loaded no page and the marker did not come "
           "into the one it was on, which may only be late")
REACHED = ("the second run left the step out, sent the same final request, the target took it and the page held the marker, as in the "
           "first; the first run had done the step as the same account, and a target that keeps it, or still shows the first run's "
           "order, reads the same, so a person must confirm it")
ELSEWHERE = ("the target took the final request of the flow without the step and the page held the marker, but the request led to another "
             "page than when the flow ran in full, to one Knight could not name, or to one that failed; a refused order sent back to a list that shows "
             "the first run's order reads the same, so a person must confirm it")
BROKE = ("the target took the final request of the flow without the step and sent it on to the page it led to when the flow ran in "
         "full, and that page then failed, as one that finds no payment does; the target may have kept no order, so a person must "
         "confirm it")
SAME_PAGE = ("the target took the final request of the flow without the step and sent it on to the page it led to when the flow ran in full, "
             "or to one Knight could not name, and that page holds no marker now; it may say the order waits for the step left out, or "
             "that there is none, so a person must confirm it")
BLOCKED = ("the target answered the flow without the step with a status that ends a session, limits or filters a caller, or refuses what "
           "the first run already did (401, 403, 406, 407, 408, 409, 422 or 429), so it may never have weighed the step left out")
EARLIER = ("another step of the flow without the step did not have taken what it had taken when the flow ran in full, so the two runs "
           "differ in more than the step left out")
OTHER = ("what the target answered the flow without the step may not be its answer to the order: the marker came beside a refusal, "
         "or the final step sent a request whose method or path Knight could not name, or a further one, not refused, that the flow "
         "in full did not send or got no yes for")
PARTLY = ("the target refused one of the final requests of the flow without the step and took another, so which of them carried the "
          "flow is not known")
REFUSED = ("the target refused the final request of the flow without the step, with a status from 400 to 499 that is no block; "
           "a filter may stop a repeated order so too, so the finding is not dropped: " + FOR_GOOD)
SIGNED_OUT = ("the flow without the step did not show the marker, and the session did not open the scope's check path after it, so the "
              "target may have ended the session on the way and never weighed the step left out")
NO_MARKER = ("the target took the final request of the flow without the step, and the page it led to was answered 2xx and does not hold "
             "the marker; a filter that stops a repeated order with a page of its own reads the same, so the finding is not dropped: " + FOR_GOOD)
# The reasons that leave a finding for a person, who may confirm it once shown the two runs (findings.confirm).
WAITS = (REACHED, ELSEWHERE, BROKE, SAME_PAGE)
# The one reason that is not the judge's own reading of the two runs (findings._judge_workflow): Knight's relay cut or held back
# a reply of either at Knight's own cap on bytes, so what a run shows may be Knight's doing. No person confirms on it.
CUT = ("Knight's own cap on how many bytes a reply or a call may bring back cut this call, so its two runs cannot be compared and nothing is "
       "said of the target; " + FOR_GOOD)
# Every reason the judge gives, by result, as verify/upgrade.REASONS holds its own.
REASONS = {
    "inconclusive": (NO_BASELINE, MARKER_BEFORE, FINAL_READS, SKIP_READS, SHARED, STOPPED, NOT_SENT, EARLIER, BLOCKED, UNCLEAR, PARTLY, OTHER,
                     REFUSED,
                     NO_PAGE, NO_MARKER, SIGNED_OUT, SAME_PAGE, ELSEWHERE, BROKE, REACHED, CUT),
}


class JudgeError(ValueError):
    """The records are no finished variant call's; the caller files nothing from them."""


def _run(rows: list[dict[str, Any]], name: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Run `name`'s own record, its steps in order and its requests, held to the types the parser writes."""
    mine = [r for r in rows if r.get("run") == name]
    heads, steps, requests = ([r for r in mine if r.get("kind") == kind] for kind in ("run", "step", "request"))
    if len(heads) != 1 or len(steps) < FIRST_SKIP - 1 or len(heads) + len(steps) + len(requests) != len(mine):
        raise JudgeError(f"the records do not hold one whole {name} run")
    for key in ("final_status", "check_status"):
        if heads[0].get(key) is not None and type(heads[0][key]) is not int:
            raise JudgeError(f"the {name} run's {key} is no whole number")
    if type(heads[0].get("final_page")) is not bool or type(heads[0].get("marker_before")) is not bool:
        raise JudgeError(f"the {name} run does not say whether its last step loaded a page and what the page held before it")
    if [s.get("step") for s in steps] != list(range(1, len(steps) + 1)) or not all(type(s.get("ran")) is bool for s in steps):
        raise JudgeError(f"the {name} run's steps are not numbered in order, each run or not")
    if type(steps[-1].get("marker_seen")) is not bool:
        raise JudgeError(f"the {name} run does not say whether its last page held the marker")
    if not all(type(r.get("state_changing")) is bool for r in requests):
        raise JudgeError(f"the {name} run's requests do not say whether they changed state")
    if not all(r.get("status") is None or type(r["status"]) is int for r in requests):
        raise JudgeError(f"a request of the {name} run has a status that is no whole number")
    return heads[0], steps, requests


def _sent(requests: list[dict[str, Any]], step: int) -> dict[tuple[str, str], list[int | None]]:
    """The state changing requests `step` sent, each by its method and path template, with the status of each time it was
    sent. One whose method or path the parser could not name is left out: two such requests cannot be told apart, so
    neither is called the other."""
    found: dict[tuple[str, str], list[int | None]] = {}
    for r in requests:
        if r.get("step") == step and r["state_changing"] and isinstance(r.get("method"), str) and isinstance(r.get("path_template"), str):
            found.setdefault((r["method"], r["path_template"]), []).append(r.get("status"))
    return found


def _ok(status: int | None) -> bool:
    return status is not None and 200 <= status <= 299


def _taken(status: int | None) -> bool:
    return status is not None and 200 <= status <= 399


def _refused(status: int | None) -> bool:
    """Whether `status` is the target's own refusal: a 4xx that is no block."""
    return status is not None and 400 <= status <= 499 and status not in BLOCKS


def _answer(statuses: list[int | None], takes: int) -> str:
    """What the target answered one request, sent once or more, that the full run had taken `takes` times: taken when it was
    taken as often here, its last answer among them, a page that renews its session and sends again included; refused or
    blocked when nothing took it and no fault stands beside; else unclear."""
    if _taken(statuses[-1]) and sum(_taken(s) for s in statuses) >= takes:
        return "taken"
    if all(_refused(s) for s in statuses):
        return "refused"
    return "blocked" if all(_refused(s) or s in BLOCKS for s in statuses) else "unclear"


def _had_taken(requests: list[dict[str, Any]], step: int) -> set[tuple[str, str]]:
    """The named requests `step` sent that may change state and were answered 2xx or 3xx once at least."""
    return {name for name, statuses in _sent(requests, step).items() if any(_taken(s) for s in statuses)}


def _changes(steps: list[dict[str, Any]], requests: list[dict[str, Any]], step: int) -> set[tuple[str, str]]:
    """The requests `step` changed something at the target with: those it had taken, less each that an open or a capture of the
    run had taken too, which is a page's own; none for a step that only reads."""
    if steps[step - 1]["type"] in READS:
        return set()
    return _had_taken(requests, step) - {name for s in steps if s["type"] in READS for name in _had_taken(requests, s["step"])}


def _otherwise(full: tuple[list[dict[str, Any]], list[dict[str, Any]]], requests: list[dict[str, Any]], skip: int) -> list[int]:
    """The steps, by the full run's numbers, that went otherwise in the second run: each but the last and the one left out
    that had not every request taken there that it changed something with in the full run (_changes), as often, or, those
    with no name counted together, fewer."""
    steps, before = full
    found = []
    for step in (n for n in range(1, len(steps)) if n != skip and steps[n - 1]["type"] not in READS):
        here = step - (step > skip)
        sent, was = _sent(requests, here), _sent(before, step)
        short = [name for name in _changes(steps, before, step) if sum(_taken(s) for s in sent.get(name, [])) < sum(_taken(s) for s in was[name])]
        if short or sum(_taken(s) for s in _unnamed(requests, here)) < sum(_taken(s) for s in _unnamed(before, step)):
            found.append(step)
    return found


def _unnamed(requests: list[dict[str, Any]], step: int) -> list[int | None]:
    """The status of each state changing request `step` sent whose method or path the parser could not name (_sent)."""
    return [r.get("status") for r in requests if r.get("step") == step and r["state_changing"]
            and not (isinstance(r.get("method"), str) and isinstance(r.get("path_template"), str))]


def _baseline(head: dict[str, Any], steps: list[dict[str, Any]], requests: list[dict[str, Any]], skip: int) -> str | None:
    """Why the full run shows nothing to compare with, or None."""
    if not (_ok(head["final_status"]) and steps[-1]["ran"] and steps[-1]["marker_seen"]):
        return NO_BASELINE
    if head["marker_before"]:
        return MARKER_BEFORE
    for step, why in ((len(steps), FINAL_READS), (skip, SKIP_READS)):
        if not _changes(steps, requests, step):
            return SHARED if steps[step - 1]["type"] not in READS and _had_taken(requests, step) else why
    return None


def led_to(requests: list[dict[str, Any]], at: int) -> dict[str, Any]:
    """The request of one run whose answer the request at place `at` ended on: itself, or through each redirect the next one
    its step sent with the method a browser follows it with, the same one after a 307 or 308 and GET after any other. One a
    browser or a relay stopped is followed by none."""
    now, method = requests[at], requests[at].get("method")
    for r in requests[at + 1:]:
        if not _taken(now.get("status")) or _ok(now["status"]):
            break
        if r.get("step") == now.get("step") and not r.get("blocked") and r.get("method") == (method if now["status"] in (307, 308) else "GET"):
            now, method = r, r.get("method")
    return now


def _landings(requests: list[dict[str, Any]], step: int, names: set[tuple[str, str]]) -> dict[tuple[str, str], set[tuple[str | None, bool]]]:
    """Every place each request of `names` led to (led_to), once for each time `step` sent it and had it taken: the path
    template, None when it has no name or the target answered nothing there but one more redirect, and whether it was 2xx."""
    found: dict[tuple[str, str], set[tuple[str | None, bool]]] = {name: set() for name in names}
    for at, r in enumerate(requests):
        name = (r.get("method"), r.get("path_template"))
        if r.get("step") == step and r["state_changing"] and name in names and _taken(r.get("status")):
            end = led_to(requests, at)
            status, path = end.get("status"), end.get("path_template")
            answered = _ok(status) or (status is not None and status >= 400)
            found[name].add((path if answered and isinstance(path, str) else None, _ok(status)))
    return found


class _Final(NamedTuple):
    """What the target answered the final requests of the run without the step."""

    answers: set[str]  # _answer's word for each named request the full run changed something with
    unnamed: bool  # the last step of either run sent a changing request with no name
    refused: bool  # every named changing request of the last step was refused each time, those the full run never sent too
    untaken: bool  # one of this run's with no name was not taken
    every: bool  # every changing request of the last step was taken each time it was sent
    plain: bool  # each that was taken was answered 2xx, and none with a redirect
    same_page: bool  # each final request has a name, and those taken led to the same path templates in both runs, each with a name
    landed: bool  # each page they led to in this run was answered 2xx
    apart: bool  # each a redirect led on led to other pages than in the full run, all with names, and none was sent with no name (_apart)


def _final(full: tuple[list[dict[str, Any]], list[dict[str, Any]]], last: int, requests: list[dict[str, Any]]) -> _Final | None:
    """_Final of the second run, whose last step is `last`, against the full run's steps and requests; None when it did not
    send each request the full run changed something with, as often as the target took it there."""
    full_steps, full_requests = full
    full_last = len(full_steps)
    before, sent = _sent(full_requests, full_last), _sent(requests, last)
    takes = {name: sum(_taken(s) for s in before[name]) for name in _changes(full_steps, full_requests, full_last)}
    without, without_before = _unnamed(requests, last), _unnamed(full_requests, full_last)
    if any(len(sent.get(name, [])) < n for name, n in takes.items()) or len(without) < sum(_taken(s) for s in without_before):
        return None
    led, led_before = _landings(requests, last, set(takes)), _landings(full_requests, full_last, set(takes))
    return _Final({_answer(sent[name], n) for name, n in takes.items()}, bool(without or without_before),
                  all(_refused(s) for each in sent.values() for s in each), not all(_taken(s) for s in without), all(_taken(s) for s in [*without, *(s for each in sent.values() for s in each)]),
                  all(_ok(s) for s in [*without, *(s for name in takes for s in sent[name])] if _taken(s)),
                  _names(led) == _names(led_before) and not any(None in places for places in _names(led).values()) and not (without or without_before),
                  all(ok for places in led.values() for _, ok in places),
                  not (without or without_before) and _apart({name: sent[name] for name in takes}, _names(led), _names(led_before)))


def _apart(sent: dict[tuple[str, str], list[int | None]], led: dict[tuple[str, str], set[str | None]], led_before: dict[tuple[str, str], set[str | None]]) -> bool:
    """Whether every final request a redirect answered in the second run (`sent`, by name) led there to pages it did not lead
    to in the full run, each of them with a name: only then is a page with no marker another end than the
    full run's, and one Knight could not name is not known to differ."""
    on = [name for name, statuses in sent.items() if any(_taken(s) and not _ok(s) for s in statuses)]
    return bool(on) and all(None not in led[name] | led_before[name] and led[name].isdisjoint(led_before[name]) for name in on)


def _names(led: dict[tuple[str, str], set[tuple[str | None, bool]]]) -> dict[tuple[str, str], set[str | None]]:
    return {name: {path for path, _ in places} for name, places in led.items()}


def _second(head: dict[str, Any], seen: bool, final: _Final) -> tuple[str, str]:
    """The verdict on a second run that sent every final request again, `seen` saying whether the page held the marker
    after them. What the target answered the requests comes before what the page shows, and neither is
    called its no to the order unless the session held to the end."""
    signed_in = _ok(head.get("check_status"))
    if final.answers == {"refused"}:
        if seen or final.unnamed or not final.refused:
            return "inconclusive", OTHER
        return "inconclusive", REFUSED if signed_in else SIGNED_OUT
    status = head["final_status"]
    for held, why in (("blocked" in final.answers, BLOCKED), ("unclear" in final.answers or status is None, UNCLEAR),
                      ("refused" in final.answers, PARTLY), (final.untaken, OTHER)):
        if held:
            return "inconclusive", why
    if (head["final_page"] and status >= 400 and status not in BLOCKS and final.same_page and not final.landed and not final.plain
            and (seen or signed_in)):
        return "inconclusive", BROKE
    if not _ok(status) or not (head["final_page"] or final.plain):
        return "inconclusive", BLOCKED if status in BLOCKS and head["final_page"] else UNCLEAR
    if seen:
        return "inconclusive", REACHED if final.same_page and final.landed else ELSEWHERE
    if not head["final_page"]:
        return "inconclusive", NO_PAGE
    if not final.every:
        return "inconclusive", UNCLEAR
    if not signed_in:
        return "inconclusive", SIGNED_OUT
    return "inconclusive", NO_MARKER if final.plain or final.apart else SAME_PAGE


def judge(records: Any, skip: Any) -> tuple[str, str]:
    """The verdict on one variant call's records, a word of RESULTS, and its fixed reason, for a call that left out step
    `skip`, its own signed inputs.skip. Raises JudgeError for records that are no finished variant call's, that name
    another step, or whose second run is missing or is not one step shorter."""
    if not isinstance(records, list) or not records or not all(isinstance(r, dict) for r in records):
        raise JudgeError("the records are not a list of a variant call's")
    head, rows = records[0], records[1:]
    if head.get("kind") != "variant" or type(skip) is not int or type(head.get("skip")) is not int or head["skip"] != skip:
        raise JudgeError("the records do not name the step the call left out")
    if {r.get("run") for r in rows} != set(RUNS):
        raise JudgeError("the records do not hold the two runs")
    full, full_steps, full_requests = _run(rows, "full")
    head, steps, requests = _run(rows, "skipped")
    if not FIRST_SKIP <= skip < len(full_steps) or len(steps) != len(full_steps) - 1:
        raise JudgeError("the second run is not the first less the step left out")
    why = _baseline(full, full_steps, full_requests, skip)
    if why is not None:
        return "inconclusive", why
    if not steps[-1]["ran"]:
        return "inconclusive", STOPPED
    if head["marker_before"]:
        return "inconclusive", MARKER_BEFORE
    final = _final((full_steps, full_requests), len(steps), requests)
    if final is None:
        return "inconclusive", NOT_SENT
    result, why = _second(head, steps[-1]["marker_seen"], final)
    if why in (REFUSED, NO_MARKER) and _otherwise((full_steps, full_requests), requests, skip):
        return "inconclusive", EARLIER
    return result, why


def went_otherwise(records: list[dict[str, Any]], skip: int) -> list[int]:
    """The steps of a judged variant call's `records` that went otherwise in the run without step `skip` (_otherwise), which
    the person who confirms is told."""
    _, full_steps, full_requests = _run(records[1:], "full")
    _, _, requests = _run(records[1:], "skipped")
    return _otherwise((full_steps, full_requests), requests, skip)
