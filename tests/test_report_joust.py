"""Section 5 of the findings report under `knight.report/4`: the Joust's verdicts, each line a claim on its verdict entry (milestone M4).

When the chain holds a verdict entry at the head, section 5 lists the newest verdict of each step, a count of the steps
under each status for each fidelity, and the count of the steps the Joust judges that no verdict entry names. Each of
those lines carries a claim of the verdict kind that names the verdict entries it read, the call entries they judged and
the SHA-256 of the file each pull read. A chain with no verdict keeps the one fixed sentence, and `knight.report/1`, `/2`
and `/3` keep it whatever the chain holds, so a report one of them wrote renders as it did. A verdict entry that
`joust.write` would not write stops the build: a step line prints only what the verdict entry and its call entry both hold.

Every step here is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held
(tests/test_joust_match.py), and every verdict by `joust.write`. The scope is the example scope with a `joust` block,
signed with a throwaway key (tests/test_joust_cli.py). Lint of a `knight.report/4` report that holds verdicts is in
tests/test_report_lint.py.
"""

from __future__ import annotations

import importlib
import importlib.util
import itertools
import json
import re
from pathlib import Path

import demo_build
import pytest
from opabin import needs_opa

from knight import audit, cli, joust, loot, parse, profile, run, scope
from test_joust_cli import NAABU, one_step, scoped, two_steps  # noqa: F401 - scoped is a fixture
from test_joust_match import DEST, SOURCE, alerts, clock, edges, inside, line, pulled  # noqa: F401 - clock is a fixture
from test_report import (EXAMPLE, GOLDEN, MAIN_RENDERS, NOTES, fact_lines, golden, held_clock, index_rows, keys, lab_engagement,  # noqa: F401 - keys is a fixture
                         render_sign_lint, rows_with, section, seqs_of, signed, steady, text_of)  # noqa: F401 - signed is a fixture
from test_run import SCAN, docker, home  # noqa: F401 - fixtures

REPO = Path(__file__).resolve().parents[1]

ENGAGEMENT = "lab-001"
TARGET = "juice-shop.lab.test"
# The renderers written before the Joust wrote verdicts.
OLDER = ("knight.report/1", "knight.report/2", "knight.report/3")
# Section 5 as those renderers write it, and as knight.report/4 writes it for a chain with no verdict.
FIXED = "Detection scoring comes in milestone M4; this report holds no detection results."
# The same from knight.report/14 on.
NO_PULL = "No alert was pulled in this engagement, so no detection was scored."
# The file a second pull read, by its SHA-256.
# The files two pulls read, by their SHA-256: the first pull's, and a later one's.
PULL_SHA, LATER_SHA = "a" * 64, "b" * 64
REFUSAL = ("the Joust verdict at audit chain entry {seq} is not one the Joust writes: its status, fidelity, priority, call entry, ATT&CK ids "
           "or pull file is outside what a verdict holds")
# Section 5's last line: the steps the Joust judges that no verdict entry names (joust.not_judged under joust.NO_PULL or
# joust.NO_KNOWN_SOURCE, report.UNNAMED).
LAST = "Steps the Joust judges that no verdict entry names: {count}. A call the Joust does not judge is not counted here."
# A string that is no MITRE ATT&CK technique id: the name of a Falco rule, as an alert carries one.
RULE_NAME = "Port scan from a container"


def wrote(verdicts: list[dict], digest: str = "a", threshold: str = "Warning") -> list[dict]:
    """The verdict entries joust.write appends for `verdicts`, under a pull entry written here for a file whose hash is
    `digest` 64 times with `threshold`, which each verdict's threshold must equal (test_joust_match.pulled)."""
    written, _listed = joust.write(ENGAGEMENT, verdicts, pulled(digest, threshold))
    return written


def report():
    return importlib.import_module("knight.report")


def named_pull(pull: dict) -> dict:
    """What a verdict names of the pull entry `pull`, as joust.write fills it."""
    return {"entry": pull["seq"], "time": pull["time"], "file_sha256": pull["data"]["file_sha256"], "alerts_read": pull["data"]["alerts_read"]}


def tiers(scoped, at=None, renderer="knight.report/4") -> tuple[bytes, bytes]:  # noqa: F811 - the fixture's value
    """The full and the sanitized tier at `at` (the head when None), built and rendered without writing anything. The
    Joust renderer knight.report/4 by default, since this file tests it and it is no longer the newest renderer."""
    r = report()
    more = {} if renderer is None else {"renderer": renderer}
    model = r.build(ENGAGEMENT, scoped[0], at, r.load_notes(NOTES), **more)
    return r.render(model, "full"), r.render(r.sanitize(model, ENGAGEMENT), "sanitized")


def judged(step, *lines, threshold="Warning") -> dict:
    """One step's verdict from the alerts `lines` parse to; with no line, from a pull that matched nothing."""
    return joust.judge(step, alerts(*lines) if lines else [], threshold)


def head() -> int:
    return audit.entries(ENGAGEMENT)[-1]["seq"]


def steps_shown(raw: bytes) -> list[tuple[str, str]]:
    """Section 5's step lines: what a reader sees on each, and its claim id."""
    return rows_with(raw, 5, "Run ")


def handle(kind: str, value: str) -> str:
    """The handle the sanitized tier gives `value`: `H-` for a host, `A-` for an address."""
    return {"host": "H-", "address": "A-"}[kind] + loot.handle(ENGAGEMENT, kind, value)[2:]


def last_line(raw: bytes) -> tuple[str, str]:
    """Section 5's last line: what a reader sees on it, and its claim id."""
    (bare,) = rows_with(raw, 5, "Steps the Joust judges")
    assert bare == fact_lines(raw, 5)[-1]
    return bare


def head_moved(was: bytes, now: bytes, old: dict, new: dict) -> tuple[list[str], list[tuple[str, str]]]:
    """Two renders of one chain, `was` pinned at its entry `old` and `now` at its later entry `new`, compared line by
    line. Returns the lines of `now` that differ from `was` only by naming `new` where `was` names `old` as the head (its
    number, its hash and the time it was written, the three things a render takes from the head it is pinned at), and
    each other pair of lines that differ. A line one render holds and the other does not is a pair with an empty side."""
    # One pass, so no value put in is read again, and the number only where no hexadecimal digit touches it, so a digit
    # inside a hash or a claim id such as c5 is never taken for the head's number.
    named = re.compile(rf"{re.escape(old['hash'])}|{re.escape(old['time'])}|(?<![0-9a-f]){old['seq']}(?![0-9a-f])")
    put = {old["hash"]: new["hash"], old["time"]: new["time"], str(old["seq"]): str(new["seq"])}

    def moved(text: str) -> str:
        return named.sub(lambda found: put[found.group(0)], text)

    a, b = was.decode("utf-8").splitlines(), now.decode("utf-8").splitlines()
    differ = [(x, y) for x, y in itertools.zip_longest(a, b, fillvalue="") if x != y]
    return [y for x, y in differ if moved(x) == y], [(x, y) for x, y in differ if moved(x) != y]


def stops(scoped, bad: dict, *values: str) -> None:  # noqa: F811 - the fixture's value
    """The build at the head stops on the verdict entry `bad`, in the fixed words, with none of `values` in them; a report
    pinned before the entry and one an older renderer wrote still build."""
    r = report()
    notes = r.load_notes(NOTES)
    with pytest.raises(r.ReportError) as refused:
        r.build(ENGAGEMENT, scoped[0], None, notes)
    assert str(refused.value) == REFUSAL.format(seq=bad["seq"])
    assert not any(value in str(refused.value) for value in values)
    assert steps_shown(r.render(r.build(ENGAGEMENT, scoped[0], bad["seq"] - 1, notes), "full")) == []
    for renderer in OLDER:
        assert fact_lines(r.render(r.build(ENGAGEMENT, scoped[0], None, notes, renderer=renderer), "full"), 5) == []


@needs_opa
def test_report_4_section_5_lists_each_step_newest_verdict_as_a_claim_on_its_entry(scoped, home, docker, clock):  # noqa: F811
    one, two = two_steps(scoped)
    first, second = wrote([judged(one, line(inside(one), "Critical")), judged(two, line(inside(two), "Debug"))])
    assert (first["data"]["status"], second["data"]["status"]) == ("alerted", "logged_silent")
    full, clean = tiers(scoped)
    assert b"Renderer\\: `knight.report/4`" in full and b"Renderer\\: `knight.report/4`" in clean
    assert FIXED not in text_of(section(full, 5).encode()) and "Falco alerts Knight read from a file" in text_of(section(full, 5).encode())
    # One line per step, in the order of the steps' call entries, with what the verdict entry and its call entry hold.
    nmap, naabu = steps_shown(full)
    assert nmap[0] == (f"Run r1, tool nmap, profile (empty), target {TARGET}, source address {SOURCE}: alerted, highest priority Critical, "
                       "threshold Warning, fidelity tool_signature, ATT&CK techniques T1046, T1595.001.")
    assert naabu[0] == (f"Run r1, tool naabu, profile (empty), target {TARGET}, source address {SOURCE}: logged_silent, highest priority Debug, "
                        "threshold Warning, fidelity tool_signature, ATT&CK techniques T1046.")
    # Each line is a claim of the verdict kind on its verdict entry and the call entry it judged, naming the pull's file.
    rows = index_rows(full)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    for (_shown, cid), verdict, step in ((nmap, first, one), (naabu, second, two)):
        assert seqs_of(full, cid) == {verdict["seq"], step["call_entry"]}
        assert rows[cid][1] == f"`{joust.VERDICT}`" and rows[cid][4] == f"`{PULL_SHA}`"
        assert all(by_seq[seq]["hash"] in rows[cid][3] for seq in (verdict["seq"], step["call_entry"]))
    # The count of each fidelity rests on every verdict entry it counted, and every step here has a verdict.
    (count,) = rows_with(full, 5, "Fidelity ")
    assert count[0] == "Fidelity tool_signature, 2 steps: alerted 1, logged_silent 1, invisible 0."
    assert seqs_of(full, count[1]) == {first["seq"], second["seq"], one["call_entry"], two["call_entry"]}
    assert last_line(full)[0] == LAST.format(count=0)
    assert len(fact_lines(full, 5)) == 4
    # No text an alert carried reaches the report: a verdict entry holds none.
    assert b"Port scan from a container" not in full and b"port scan seen" not in full
    # The sanitized tier holds the same lines under the same claims, the target and the source address as handles.
    assert [cid for _shown, cid in fact_lines(clean, 5)] == [cid for _shown, cid in fact_lines(full, 5)]
    assert all(index_rows(clean)[cid] == rows[cid] for _shown, cid in fact_lines(clean, 5))
    hidden = steps_shown(clean)
    assert hidden[0][0] == (f"Run r1, tool nmap, profile (empty), target {handle('host', TARGET)}, source address {handle('address', SOURCE)}: "
                            "alerted, highest priority Critical, threshold Warning, fidelity tool_signature, ATT&CK techniques T1046, T1595.001.")
    for value in (TARGET, SOURCE):
        assert value.encode() in full and value.encode() not in clean, value
    assert DEST.encode() not in clean


@needs_opa
def test_report_4_section_5_keeps_the_old_sentence_when_the_chain_holds_no_verdict(scoped, home, docker, clock):  # noqa: F811
    two_steps(scoped)
    assert not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == joust.VERDICT]
    full, clean = tiers(scoped)
    assert b"Renderer\\: `knight.report/4`" in full and b"Renderer\\: `knight.report/4`" in clean
    for raw in (full, clean):
        assert text_of(section(raw, 5).encode()).split("\n", 1)[1].strip() == FIXED
        assert fact_lines(raw, 5) == [] and not any(joust.VERDICT in row[1] for row in index_rows(raw).values())
    # Apart from the renderer its header names, the report is the one knight.report/3 renders for this chain.
    assert [steady(full), steady(clean)] == [steady(raw) for raw in tiers(scoped, renderer="knight.report/3")]


@needs_opa
def test_report_4_section_5_names_pulls_that_wrote_no_verdict_and_counts_their_steps(scoped, home, docker, clock):  # noqa: F811
    # A pull that named no source address the engagement's calls used judged nothing, so the
    # chain holds a pull entry and no verdict entry. Section 5 says a pull was read and wrote no verdict, and counts the
    # step under the claim of the pull kind, which names the pull entry, the step's call entry and the pull's file.
    r = report()
    one = one_step(scoped)
    blind = pulled("c", seen=alerts(*edges(one)))
    assert blind["data"]["known_source_alerts"] == 0
    assert [(row["call_entry"], row["reason"]) for row in joust.not_judged(audit.entries(ENGAGEMENT))] == [(one["call_entry"], joust.NO_KNOWN_SOURCE)]
    full, clean = tiers(scoped)
    for raw in (full, clean):
        body = text_of(section(raw, 5).encode())
        assert FIXED not in body and r.PULLS_ONLY in body
        (only,) = fact_lines(raw, 5)
        assert only[0] == LAST.format(count=1)
        assert seqs_of(raw, only[1]) == {blind["seq"], one["call_entry"]}
        assert index_rows(raw)[only[1]][1] == f"`{joust.PULL}`" and index_rows(raw)[only[1]][4] == f"`{'c' * 64}`"
    # A renderer written before the Joust keeps its fixed sentence, and a report pinned before the pull keeps it too.
    for renderer in OLDER:
        assert fact_lines(r.render(r.build(ENGAGEMENT, scoped[0], None, r.load_notes(NOTES), renderer=renderer), "full"), 5) == []
    for renderer, said in ((r.RENDERER, NO_PULL), (r.NO_COUNTS[-1], FIXED)):
        before = r.render(r.build(ENGAGEMENT, scoped[0], blind["seq"] - 1, r.load_notes(NOTES), renderer=renderer), "full")
        assert text_of(section(before, 5).encode()).split("\n", 1)[1].strip() == said, renderer


@needs_opa
def test_a_step_line_says_the_counts_a_status_alone_would_hide(scoped, home, docker, clock):  # noqa: F811
    # A step no alert matched, during which a Critical alert with no usable address and an
    # Error alert to its address from another source fired, is not shown as plainly invisible; and an alerted step whose
    # one match another step of the pull matched too says so, as `knight joust show` does.
    one, two = two_steps(scoped)
    quiet = judged(one, line(inside(one), "Critical", cip=None, sip=None), line(inside(one), "Error", cip="192.0.2.99", sip=DEST))
    assert (quiet["status"], quiet["matched"]) == ("invisible", 0)
    assert quiet["unattributed"] == {"count": 1, "highest_priority": "Critical"} and quiet["one_address"] == {"count": 1, "highest_priority": "Error"}
    loud = {**judged(two, line(inside(two), "Critical")), "shared": 1}
    wrote([quiet, loud])
    for raw in tiers(scoped):
        (nmap, _c1), (naabu, _c2) = steps_shown(raw)
        assert (": invisible, no alert matched, alerts in its window that name no usable address: 1, highest Critical, alerts in its window "
                "that name its address with another source, or its source with another destination: 1, highest Error, threshold Warning") in nmap
        assert ": alerted, highest priority Critical, matched alerts another step also matched: 1, threshold Warning" in naabu


@needs_opa
@pytest.mark.parametrize("change", ["none", "pull names a call entry", "pull alert count differs", "pull without its time",
                                    "pull names the verdict itself", "pull is no mapping", "window start", "window end"])
def test_a_verdict_whose_pull_or_window_the_chain_does_not_hold_refuses_the_build(scoped, home, docker, clock, change):  # noqa: F811
    # joust.write writes a verdict only when its pull names a pull entry of the chain that
    # agrees with it (joust.PULL_DISAGREES) and its window is its step's; one the chain holds otherwise stops the build.
    one = one_step(scoped)
    pull = pulled()
    data = {**joust._data(judged(one, line(inside(one), "Critical"))), "pull": named_pull(pull)}
    if change == "pull names a call entry":
        data["pull"] = {**data["pull"], "entry": one["call_entry"]}
    elif change == "pull alert count differs":
        data["pull"] = {**data["pull"], "alerts_read": data["pull"]["alerts_read"] + 1}
    elif change == "pull without its time":
        data["pull"] = {k: v for k, v in data["pull"].items() if k != "time"}
    elif change == "window start":
        data["window"] = {**data["window"], "start": one["end"]}
    elif change == "window end":
        data["window"] = {**data["window"], "end": one["start"]}
    elif change == "pull names the verdict itself":
        data["pull"] = {**data["pull"], "entry": pull["seq"] + 1}
    elif change == "pull is no mapping":
        # mypy 2.4.1 under main's strict config: the pull was passed on as it was held, so one that is no mapping
        # reached `_pulled_by` typed Any | None. It is read as an empty pull now, which names no pull entry.
        data["pull"] = None
    bad = audit.append(ENGAGEMENT, joust.VERDICT, data)
    if change == "none":
        ((shown, _cid),) = steps_shown(tiers(scoped)[0])
        assert ": alerted, highest priority Critical" in shown
        return
    stops(scoped, bad)


@needs_opa
@pytest.mark.parametrize("renderer", OLDER)
def test_report_1_2_and_3_section_5_ignore_verdict_entries(scoped, home, docker, clock, renderer):  # noqa: F811
    assert renderer in report().NO_JOUST
    one, two = two_steps(scoped)
    at = head()
    before = tiers(scoped, renderer=renderer)
    wrote([judged(one, line(inside(one), "Critical")), judged(two)])
    after = tiers(scoped, renderer=renderer)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    old_head, new_head = by_seq[at], by_seq[head()]
    for old, new in zip(before, after, strict=True):
        assert section(new, 5) == section(old, 5)
        assert text_of(section(new, 5).encode()).split("\n", 1)[1].strip() == FIXED
        assert fact_lines(new, 5) == [] and not any(joust.VERDICT in row[1] for row in index_rows(new).values())
        # Every other section is the same too: a line differs only where it names the head, which the verdicts moved,
        # and then only by that entry's number, hash and time.
        moved, other = head_moved(old, new, old_head, new_head)
        assert other == [] and moved, other
    # Rendered again at the head it had, a report one of them wrote is the same bytes, verdicts or none after it.
    assert tiers(scoped, at=at, renderer=renderer) == before
    # The renderer new reports take lists the verdicts over the same chain.
    assert len(steps_shown(tiers(scoped)[0])) == 2


@needs_opa
@pytest.mark.parametrize("renderer", OLDER)
def test_a_chain_with_verdicts_still_builds_renders_writes_and_lints_under_knight_report_1(scoped, home, docker, clock, renderer):  # noqa: F811
    # A report written before the Joust section existed names one of the older renderers. Over a chain that has since
    # gained verdicts it still builds, renders both tiers, writes, lints clean, signs, and lints as signed.
    r = report()
    assert r.NO_JOUST == OLDER and r.RENDERER not in OLDER
    one, two = two_steps(scoped)
    wrote([judged(one, line(inside(one), "Critical")), judged(two, line(inside(two), "Debug"))])
    _verified, private, pub, path = scoped
    model = r.build(ENGAGEMENT, scoped[0], None, r.load_notes(NOTES), renderer=renderer)
    kept = {}
    for m, tier in ((model, "full"), (r.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = r.render(m, tier)
        assert f"Renderer\\: `{renderer}`".encode() in raw, tier
        assert fact_lines(raw, 5) == [], tier
        kept[tier], entry = r.write(m, tier, raw)
        assert entry["data"]["renderer"] == renderer, tier
        assert r.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
    r.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=private, pub=pub)
    for tier in r.TIERS:
        assert r.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier


@needs_opa
def test_a_superseded_verdict_is_not_listed_and_the_newer_one_is(scoped, home, docker, clock):  # noqa: F811
    one = one_step(scoped)
    (older,) = wrote([judged(one, line(inside(one), "Debug"))])
    (newer,) = wrote([judged(one, line(inside(one), "Emergency"))], "b")
    assert newer["data"]["supersedes"] == older["seq"]
    full, clean = tiers(scoped)
    for raw in (full, clean):
        (shown,) = steps_shown(raw)
        assert ": alerted, highest priority Emergency, threshold Warning, " in shown[0]
        assert seqs_of(raw, shown[1]) == {newer["seq"], one["call_entry"]}
        assert index_rows(raw)[shown[1]][4] == f"`{LATER_SHA}`"
        (count,) = rows_with(raw, 5, "Fidelity ")
        assert count[0] == "Fidelity tool_signature, 1 step: alerted 1, logged_silent 0, invisible 0."
        # No claim of section 5 names the superseded entry or the file its pull read.
        for _shown, cid in fact_lines(raw, 5):
            assert older["seq"] not in seqs_of(raw, cid) and PULL_SHA not in index_rows(raw)[cid][4]
    # At the older verdict's own entry the report is pinned there, and lists that verdict.
    (shown,) = steps_shown(tiers(scoped, at=older["seq"])[0])
    assert ": logged_silent, highest priority Debug, threshold Warning, " in shown[0]


@needs_opa
def test_each_fidelity_is_counted_on_its_own_line(scoped, home, docker, clock):  # noqa: F811
    one, two = two_steps(scoped)
    (first,) = wrote([judged(one, line(inside(one), "Critical"))])
    full = tiers(scoped)[0]
    (count,) = rows_with(full, 5, "Fidelity ")
    assert count[0] == "Fidelity tool_signature, 1 step: alerted 1, logged_silent 0, invisible 0."
    # The Joust judges the second step and no verdict names it yet: it is counted, and its call entry is one the count rests on.
    bare = last_line(full)
    assert bare[0] == LAST.format(count=1)
    assert seqs_of(full, bare[1]) == {first["seq"], one["call_entry"], two["call_entry"]}
    # A verdict of another fidelity for the second step, as a later Knight would write one for a step it emulated.
    (second,) = wrote([{**judged(two, line(inside(two), "Debug")), "fidelity": "behavior"}], "b")
    assert second["data"]["fidelity"] == "behavior"
    for raw in tiers(scoped):
        counts = rows_with(raw, 5, "Fidelity ")
        assert [shown for shown, _cid in counts] == ["Fidelity tool_signature, 1 step: alerted 1, logged_silent 0, invisible 0.",
                                                     "Fidelity behavior, 1 step: alerted 0, logged_silent 1, invisible 0."]
        # Each count rests on the verdict entries of its own fidelity only, and names the file each of their pulls read.
        assert seqs_of(raw, counts[0][1]) == {first["seq"], one["call_entry"]}
        assert seqs_of(raw, counts[1][1]) == {second["seq"], two["call_entry"]}
        assert index_rows(raw)[counts[0][1]][4] == f"`{PULL_SHA}`"
        assert index_rows(raw)[counts[1][1]][4] == f"`{LATER_SHA}`"
        assert "Fidelity emulated" not in text_of(section(raw, 5).encode())
        bare = last_line(raw)
        assert bare[0] == LAST.format(count=0)
        assert seqs_of(raw, bare[1]) == {first["seq"], second["seq"], one["call_entry"], two["call_entry"]}
        assert all(sha in index_rows(raw)[bare[1]][4] for sha in (PULL_SHA, LATER_SHA))


@needs_opa
@pytest.mark.parametrize(("field", "value"), [("status", "seen"), ("fidelity", "replayed"), ("threshold", "Loud"), ("highest_priority", "Loud")])
def test_a_verdict_outside_the_closed_sets_refuses_the_build_with_a_fixed_reason(scoped, home, docker, clock, field, value):  # noqa: F811
    # joust.write refuses a status, a fidelity or a priority outside its closed sets, so no such entry is written today.
    # The sets are widened for this one write, as a later Knight that knew another name would write it; the report this
    # version builds reads the entry against the sets it holds and stops, naming the entry and never the value.
    r = report()
    one = one_step(scoped)
    verdict = judged(one, line(inside(one), "Debug"))
    assert (verdict["status"], verdict["highest_priority"]) == ("logged_silent", "Debug")
    with pytest.MonkeyPatch.context() as widened:
        widened.setattr(joust, "STATUSES", (*joust.STATUSES, "seen"))
        widened.setattr(joust, "FIDELITIES", (*joust.FIDELITIES, "replayed"))
        widened.setitem(parse.FALCO_RANK, "Loud", parse.FALCO_RANK["Notice"])
        (bad,) = wrote([{**verdict, field: value}], threshold=value if field == "threshold" else "Warning")
    assert bad["data"][field] == value
    assert value not in (*joust.STATUSES, *joust.FIDELITIES, *parse.FALCO_RANK)
    notes = r.load_notes(NOTES)
    with pytest.raises(r.ReportError) as refused:
        r.build(ENGAGEMENT, scoped[0], None, notes)
    assert str(refused.value) == REFUSAL.format(seq=bad["seq"]) and value not in str(refused.value)
    # A good verdict that supersedes it does not hide it: every verdict entry at the head is read. joust.write supersedes
    # a fidelity or a threshold it does not know; it will not supersede an older verdict whose status or priority it
    # cannot read (joust.UNREADABLE_OLDER), so for those the good verdict is appended after a pull of its own, in the
    # shape joust.write gives, as a later Knight that read them would write it.
    good_one = judged(one, line(inside(one), "Critical"))
    if field in ("status", "highest_priority"):
        later = pulled("b")
        good = audit.append(ENGAGEMENT, joust.VERDICT, {**joust._data(good_one), "pull": named_pull(later), "supersedes": bad["seq"]})
    else:
        (good,) = wrote([good_one], "b")
    assert good["data"]["supersedes"] == bad["seq"] and good["data"]["status"] == "alerted"
    assert [e["seq"] for e in joust.newest(audit.entries(ENGAGEMENT))] == [good["seq"]]
    with pytest.raises(r.ReportError) as refused:
        r.build(ENGAGEMENT, scoped[0], None, notes)
    assert str(refused.value) == REFUSAL.format(seq=bad["seq"])
    # A report pinned before the entry, and one an older renderer wrote, still build.
    assert steps_shown(r.render(r.build(ENGAGEMENT, scoped[0], bad["seq"] - 1, notes), "full")) == []
    for renderer in OLDER:
        assert fact_lines(r.render(r.build(ENGAGEMENT, scoped[0], None, notes, renderer=renderer), "full"), 5) == []


@needs_opa
def test_the_last_line_counts_the_steps_the_joust_judges_that_no_verdict_entry_names(scoped, home, docker, clock):  # noqa: F811
    one = one_step(scoped)
    # A call whose tool ran and exited with 1. It failed, the Joust judges it all the same (joust.AFTER_TOOL), and no
    # verdict names it yet.
    docker.returncode = 1
    assert run.execute(dict(SCAN, run_id="r2"), scoped[0], scoped[2]).status == "failed"
    # A call that finished with its guard's source address unread. It is done, and the Joust does not judge it.
    docker.returncode, docker.source_code = 0, 1
    assert run.execute(dict(NAABU), scoped[0], scoped[2]).status == "done"
    entries = audit.entries(ENGAGEMENT)
    _done, failed, blind = [e for e in entries if e["kind"] == "call"]
    judged_steps, unjudged = joust.steps(entries)
    assert [step["call_entry"] for step in judged_steps] == [one["call_entry"], failed["seq"]]
    assert [(row["call_entry"], row["reason"]) for row in unjudged] == [(blind["seq"], joust.NO_SOURCE)]
    assert (failed["data"]["status"], blind["data"]["status"]) == ("failed", "done")
    (first,) = wrote([judged(one, line(inside(one), "Critical"))])
    # The failed step is counted and its call entry is one the count rests on; the finished call the Joust does not
    # judge is not counted, and the line says so.
    for raw in tiers(scoped):
        bare = last_line(raw)
        assert bare[0] == LAST.format(count=1)
        assert seqs_of(raw, bare[1]) == {first["seq"], one["call_entry"], failed["seq"]}
        assert len(steps_shown(raw)) == 1
    # Once a verdict names the failed step no step is left, and the call the Joust does not judge is still not one.
    (second,) = wrote([judged(judged_steps[1])], "b")
    for raw in tiers(scoped):
        bare = last_line(raw)
        assert bare[0] == LAST.format(count=0)
        assert seqs_of(raw, bare[1]) == {first["seq"], second["seq"], one["call_entry"], failed["seq"]}
        assert len(steps_shown(raw)) == 2
    # A later step whose newest covering pull named no source address the calls used was
    # judged by none (joust.NO_KNOWN_SOURCE), and it is counted as a step no verdict entry names, as one no pull judged is.
    docker.source_code = 0
    assert run.execute(dict(SCAN, run_id="r3"), scoped[0], scoped[2]).status == "done"
    third = joust.steps(audit.entries(ENGAGEMENT))[0][-1]
    blind = pulled("c", seen=alerts(*edges(third)))
    assert blind["data"]["known_source_alerts"] == 0
    rows = [(row["call_entry"], row["reason"]) for row in joust.not_judged(audit.entries(ENGAGEMENT)) if row["reason"] != joust.NO_SOURCE]
    assert rows == [(third["call_entry"], joust.NO_KNOWN_SOURCE)]
    for raw in tiers(scoped):
        bare = last_line(raw)
        assert bare[0] == LAST.format(count=1)
        assert seqs_of(raw, bare[1]) == {first["seq"], second["seq"], one["call_entry"], failed["seq"], third["call_entry"]}


@needs_opa
@pytest.mark.parametrize(("field", "value"), [("attack_ids", [RULE_NAME]), ("run_id", "the run a tester named"), ("target", "other.lab.test"),
                                              ("source_address", "192.0.2.77")])
def test_a_verdict_whose_copy_of_a_step_field_differs_from_its_call_entry_refuses_the_build(scoped, home, docker, clock, field, value):  # noqa: F811
    # joust.write holds each step field of a verdict to the step the chain gives, under the chain's lock, so no such
    # entry is written today. For this one write the writer is shown the forged step, as a writer that did not make that
    # check would leave the entry; the report reads the entry against the chain's own call entry and stops, so no step
    # line prints a run id, a target, an address or an ATT&CK id the call entry does not hold.
    one = one_step(scoped)
    assert one[field] != value
    real = joust.steps

    def forged(entries):
        steps, unjudged = real(entries)
        return [{**step, field: value} for step in steps], unjudged

    with pytest.MonkeyPatch.context() as widened:
        widened.setattr(joust, "steps", forged)
        (bad,) = wrote([{**judged(one, line(inside(one), "Critical")), field: value}])
    assert bad["data"][field] == value
    call = next(e for e in audit.entries(ENGAGEMENT) if e["seq"] == one["call_entry"])
    assert joust.steps(audit.entries(ENGAGEMENT))[0][0][field] == one[field] and call["data"][field] != value
    stops(scoped, bad, *(value if isinstance(value, list) else [value]))


@needs_opa
@pytest.mark.parametrize(("priority", "status"), [(None, "alerted"), ("Debug", "alerted"), ("Critical", "logged_silent"), ("Critical", "invisible")])
def test_a_verdict_whose_status_and_highest_priority_disagree_refuses_the_build(scoped, home, docker, clock, priority, status):  # noqa: F811
    # joust.write refuses a status that its highest priority and threshold do not give (joust._data), so no such entry is
    # written today. For this one write that check is stood down, as a writer without it would leave the entry; the
    # report asks the same check of the entry it reads and stops, so no line says a step alerted with no alert matched.
    one = one_step(scoped)
    verdict = judged(one, line(inside(one), priority)) if priority is not None else judged(one)
    assert verdict["highest_priority"] == priority and verdict["status"] != status and verdict["threshold"] == "Warning"
    real = joust._data
    with pytest.MonkeyPatch.context() as widened:
        widened.setattr(joust, "_data", lambda given: {**real({**given, "status": verdict["status"]}), "status": given["status"]})
        (bad,) = wrote([{**verdict, "status": status}])
    assert (bad["data"]["status"], bad["data"]["highest_priority"], bad["data"]["threshold"]) == (status, priority, "Warning")
    with pytest.raises(joust.JoustError):
        joust._data(bad["data"])
    stops(scoped, bad)


@needs_opa
def test_a_step_whose_attack_id_is_not_a_technique_id_refuses_the_build(scoped, home, docker, clock):  # noqa: F811
    # Every shipped profile names ATT&CK technique ids of the one pattern (scripts/check_repo.py), and a call entry holds
    # what its profile named. A profile outside the repository check could name anything, and joust.write copies the call
    # entry's ids as they are. The report prints an id only when it has the shape of a technique id.
    with pytest.MonkeyPatch.context() as named:
        named.setattr(profile.Profile, "attack", property(lambda self: (RULE_NAME,)))
        one = one_step(scoped)
    assert one["attack_ids"] == [RULE_NAME]
    (bad,) = wrote([judged(one, line(inside(one), "Critical"))])
    assert bad["data"]["attack_ids"] == [RULE_NAME]
    stops(scoped, bad, RULE_NAME)


def test_the_attack_id_pattern_is_the_one_the_repository_check_holds_profiles_to():
    # scripts/check_repo.py is a script the report cannot import, so report.py spells the pattern a second time.
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    r = report()
    assert r.ATTACK_ID.pattern == check_repo.ATTACK_ID.pattern and r.ATTACK_ID.flags == check_repo.ATTACK_ID.flags
    assert all(r.ATTACK_ID.fullmatch(i) for i in ("T1046", "T1595.001"))
    assert not any(r.ATTACK_ID.fullmatch(i) for i in (RULE_NAME, "T104", "T1046.1", "t1046", "T1046 ", "T1046\n", ""))


@needs_opa
def test_the_same_head_renders_the_same_bytes_with_and_without_later_verdicts(scoped, home, docker, clock):  # noqa: F811
    one, _two = two_steps(scoped)
    at = head()
    before = tiers(scoped)
    assert steps_shown(before[0]) == []
    (first,) = wrote([judged(one)])
    # The report pinned at the head it had holds no verdict, whatever was judged after it.
    assert tiers(scoped, at=at) == before
    pinned = tiers(scoped)
    (shown,) = steps_shown(pinned[0])
    assert ": invisible, no alert matched, threshold Warning, " in shown[0] and seqs_of(pinned[0], shown[1]) == {first["seq"], one["call_entry"]}
    (second,) = wrote([judged(one, line(inside(one), "Critical"))], "b")
    # The report pinned at the first verdict still lists it, and a report at the new head lists the one that supersedes it.
    assert tiers(scoped, at=first["seq"]) == pinned and tiers(scoped, at=at) == before
    (shown,) = steps_shown(tiers(scoped)[0])
    assert ": alerted, highest priority Critical, threshold Warning, " in shown[0] and seqs_of(tiers(scoped)[0], shown[1]) == {second["seq"], one["call_entry"]}


# --- the golden lab Joust pair ---------------------------------------------------------------------------
# The golden lab engagement of tests/test_report.py, with the hand-written alerts the demo bundle carries ingested after
# it, rendered in both tiers. The pair is recordable, as the golden lab pair is: KNIGHT_PARITY_WRITE=1, off CI, writes it.

JOUST_GOLDEN = {"full": "golden-lab-joust-full.md", "sanitized": "golden-lab-joust-sanitized.md"}
LAB_GOLDEN = {"full": "golden-lab-full.md", "sanitized": "golden-lab-sanitized.md"}


def joust_lab(tmp_path, keys, signed, docker, monkeypatch) -> tuple[Path, Path, int, list[dict]]:  # noqa: ANN001, F811 - pytest fixtures
    """The golden lab engagement on the fake Docker under its held clock, as test_the_golden_lab_reports_match runs it,
    then `knight joust ingest` of the hand-written alerts in tests/fixtures/falco/demo-alerts.jsonl with the example scope
    plus the demo's `joust` block, signed by the same key. Returns that scope's path, the public key, the head before the
    verdicts and the verdict entries written."""
    path = tmp_path / "joust-scope.yaml"
    path.write_bytes(EXAMPLE.read_bytes() + demo_build.JOUST_BLOCK.encode("ascii"))
    scope.sign(path, keys[0])
    pub = signed[1]
    held_clock(monkeypatch)
    # Held as the golden lab test holds it, so an edit to a tool's build folder, profile or catalog entry never moves
    # the pair; tests/test_binding.py checks the real value.
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    lab_engagement(signed, docker, monkeypatch)
    before = head()
    assert not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == joust.VERDICT]
    # Pulled after the file's last alert, as the demo bundle's builder pulls it (demo_build.PULLED).
    demo_build.clock_from(monkeypatch, audit, demo_build.PULLED)
    falco = ["joust", "ingest", ENGAGEMENT, "--falco", str(demo_build.ALERTS_FIXTURE), "--scope", str(path), "--pub", str(pub)]
    assert cli.main(falco) == 0
    entries = audit.entries(ENGAGEMENT)
    written = [e for e in entries if e["kind"] == joust.VERDICT]
    # Every step the Joust judges has its verdict, and the file gives the three outcomes: the port scan alerted, the
    # passive baseline logged below the threshold, and nothing else drew an alert.
    steps, _unjudged = joust.steps(entries)
    assert [e["data"]["call_entry"] for e in written] == [step["call_entry"] for step in steps]
    statuses = [e["data"]["status"] for e in written]
    assert (statuses.count("alerted"), statuses.count("logged_silent"), statuses.count("invisible")) == (1, 1, len(written) - 2)
    by_seq = {e["seq"]: e for e in entries}
    shown = {e["data"]["status"]: by_seq[e["data"]["call_entry"]]["data"]["tool"] for e in written if e["data"]["status"] != "invisible"}
    assert shown == {"alerted": "nmap", "logged_silent": "zap"}
    return path, pub, before, written


def joust_section(raw: bytes, written: list[dict]) -> None:
    """Section 5 of a tier is the Joust section over `written`: one step line per verdict in chain order, each a claim
    on its verdict entry and its call entry, one count line per fidelity and the line of steps no verdict names."""
    assert FIXED not in text_of(section(raw, 5).encode()) and NO_PULL not in text_of(section(raw, 5).encode())
    assert [seqs_of(raw, cid) for _shown, cid in steps_shown(raw)] == [{e["seq"], e["data"]["call_entry"]} for e in written]
    fidelities = list(dict.fromkeys(e["data"]["fidelity"] for e in written))
    counts = rows_with(raw, 5, "Fidelity ")
    assert [shown.split(",", 1)[0] for shown, _cid in counts] == [f"Fidelity {fidelity}" for fidelity in fidelities]
    assert last_line(raw)[0] == LAST.format(count=0)
    assert len(fact_lines(raw, 5)) == len(written) + len(fidelities) + 1


def alert_words(alert: str) -> list[str]:
    """The words of one alert line that only an alert carries: its rule, its output text and the sensor's host name."""
    doc = json.loads(alert)
    return [doc["rule"], doc["output"], doc["hostname"]]


@needs_opa
def test_the_golden_lab_joust_reports_match(home, tmp_path, keys, signed, docker, monkeypatch):  # noqa: F811
    assert not set(JOUST_GOLDEN.values()) & MAIN_RENDERS
    path, pub, _before, written = joust_lab(tmp_path, keys, signed, docker, monkeypatch)
    # The committed pair is the default renderer's, since knight report render (test below) names no renderer: that is
    # knight.report/18 since what came out of a package is said (/7 from the started call line), which lists the Joust's verdicts in
    # section 5 as knight.report/4 does and adds no isolation basis line over a chain with no knight-net call.
    full, clean = render_sign_lint(ENGAGEMENT, path, keys[0], pub, tmp_path / "out")
    golden(JOUST_GOLDEN["full"], full.read_bytes())
    golden(JOUST_GOLDEN["sanitized"], clean.read_bytes())
    full, clean = full.read_bytes(), clean.read_bytes()
    for raw in (full, clean):
        assert b"Renderer\\: `knight.report/18`" in raw
        joust_section(raw, written)
    assert [cid for _shown, cid in fact_lines(clean, 5)] == [cid for _shown, cid in fact_lines(full, 5)]
    # The sanitized tier names no target or address a verdict holds, and no tier holds text an alert carried.
    for e in written:
        for key in ("target", "address", "source_address"):
            assert e["data"][key].encode() not in clean, (e["seq"], key)
    for alert in demo_build.ALERTS_FIXTURE.read_text(encoding="utf-8").splitlines():
        for value in alert_words(alert):
            assert value.encode() not in full and value.encode() not in clean, value


@needs_opa
def test_the_golden_lab_joust_reports_lint_unsigned_and_signed(home, tmp_path, keys, signed, docker, monkeypatch):  # noqa: F811
    path, pub, _before, _written = joust_lab(tmp_path, keys, signed, docker, monkeypatch)
    common = ["--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, *common, "-o", str(out)]) == 0
    (full,) = sorted(out.glob("*-full-*.md"))
    (clean,) = sorted(out.glob("*-sanitized-*.md"))
    # The files linted here are the committed pair's bytes.
    for tier, made in (("full", full), ("sanitized", clean)):
        assert made.read_bytes() == (GOLDEN / JOUST_GOLDEN[tier]).read_bytes(), tier
        assert cli.main(["report", "lint", str(made), "--engagement", ENGAGEMENT, *common]) == 0, tier
    assert cli.main(["report", "sign", ENGAGEMENT, "--full", str(full), "--sanitized", str(clean), *common, "--key", str(keys[0])]) == 0
    for made in (full, clean):
        assert cli.main(["report", "lint", str(made), "--engagement", ENGAGEMENT, *common, "--signed"]) == 0, made.name


@needs_opa
def test_the_golden_lab_pair_without_verdicts_is_unchanged(home, tmp_path, keys, signed, docker, monkeypatch):  # noqa: F811
    # The golden lab pair holds no verdict, so its section 5 is the fixed sentence and no claim of the verdict kind.
    for name in LAB_GOLDEN.values():
        raw = (GOLDEN / name).read_bytes()
        assert text_of(section(raw, 5).encode()).split("\n", 1)[1].strip() == FIXED, name
        assert fact_lines(raw, 5) == [] and not any(joust.VERDICT in row[1] for row in index_rows(raw).values()), name
    # The Joust pair's engagement, rendered at the head it had before the verdicts with the scope the golden lab pair
    # was rendered with, is that pair byte for byte: the verdicts written after the head change nothing.
    _path, _pub, before, written = joust_lab(tmp_path, keys, signed, docker, monkeypatch)
    assert written and all(e["seq"] > before for e in written)
    r = report()
    # LAB_GOLDEN is the knight.report/3 pair, so the pre-verdict chain is rendered at that renderer to match it.
    model = r.build(ENGAGEMENT, scope.verify(*signed), before, r.load_notes(NOTES), renderer="knight.report/3")
    assert r.render(model, "full") == (GOLDEN / LAB_GOLDEN["full"]).read_bytes()
    assert r.render(r.sanitize(model, ENGAGEMENT), "sanitized") == (GOLDEN / LAB_GOLDEN["sanitized"]).read_bytes()
