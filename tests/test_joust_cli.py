"""`knight joust ingest` and `knight joust show`: verdicts from a Falco output file, and the newest of each step (milestone M4).

`ingest` verifies the scope, takes the alert threshold from its signed `joust.alert_priority` (it never guesses one),
reads the named file without following a symbolic link and never past the parser's cap, parses it in the parser
sandbox, seals its bytes as evidence, judges each committed step the file matched an alert to or whose address an alert
of the file names as destination at or before its start and another at or after its outcome, none dated after the pull,
and writes one verdict entry per step; a file with no alert is refused
before anything is sealed. `show` lists
the newest verdict of each step and the calls not judged, every field cleaned.

Every step here is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held, and
every verdict by `knight joust ingest`. The scope is the example scope with a `joust` block, signed with a throwaway key.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import shutil
import time
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from opabin import needs_opa

import sealed
from test_joust_match import CANARY, DEST, SOURCE, clock, committed, edges, inside, line, overlapping, shifted  # noqa: F401 - fixtures
from test_run import EXAMPLE, ROOT, SCAN, docker, home  # noqa: F401 - fixtures
from knight import audit, cli, decision, joust, parse, parsers, records, run, sandbox, scope

FIXTURE = ROOT / "tests" / "fixtures" / "falco" / "lab-scan.jsonl"
NAABU = dict(SCAN, tool="naabu")


def signed(tmp_path, block="  joust:\n    alert_priority: Warning\n", name="joust"):
    """The example scope with `block` appended under its `scope` key, signed with a key made here."""
    folder = tmp_path / name
    folder.mkdir()
    path = folder / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(block)
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


@pytest.fixture
def scoped(tmp_path):
    return signed(tmp_path)


def falco(tmp_path, *lines: dict, name="alerts.jsonl", tail: bytes = b""):
    path = tmp_path / name
    path.write_bytes(b"".join(json.dumps(one).encode() + b"\n" for one in lines) + tail)
    return path


def ingest(scoped, path, engagement="lab-001"):
    return cli.main(["joust", "ingest", engagement, "--falco", str(path), "--scope", str(scoped[3]), "--pub", str(scoped[2])])


def verdicts():
    return [e for e in audit.entries("lab-001") if e["kind"] == joust.VERDICT]


def show(capsys, *more):
    capsys.readouterr()
    code = cli.main(["joust", "show", "lab-001", *more])
    return code, capsys.readouterr().out


def evidence_count():
    folder = records.engagement_dir("lab-001") / "evidence"
    return len(list(folder.iterdir())) if folder.exists() else 0


def one_step(scoped):
    committed(scoped)
    (one,) = joust.steps(audit.entries("lab-001"))[0]
    return one


def known(after) -> dict:
    """One alert just after the step `after` ends, from the first step's source address to a host no step names: it
    matches nothing, and it makes the pull name a source address the chain knows."""
    return line(shifted(after["end"], 1), "Debug", cip=SOURCE, sip="192.0.2.20")


def two_steps(scoped):
    committed(scoped)
    committed(scoped, NAABU)
    judged, not_judged = joust.steps(audit.entries("lab-001"))
    assert not_judged == [] and len(judged) == 2
    return judged


# --- ingest and show --------------------------------------------------------------------------------------------


@needs_opa
def test_ingest_writes_one_verdict_per_committed_step_from_a_fixture_file(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(scoped)
    # The recorded-style fixture's alerts name documentation addresses, or none, so no step matches them: both steps
    # are invisible. Its times fall on the held clock's own day, so the pull's span is set here, by
    # one alert just before the first step's start and one just after the last step's outcome, whatever those times.
    # A third, from the first step's source address, names a source the chain knows.
    around = [*edges(one, two), known(two)]
    assert ingest(scoped, falco(tmp_path, *around, name="recorded.jsonl", tail=FIXTURE.read_bytes())) == 0
    out = capsys.readouterr().out
    first = verdicts()
    assert [v["data"]["call_entry"] for v in first] == [one["call_entry"], two["call_entry"]]
    assert [v["data"]["status"] for v in first] == ["invisible", "invisible"]
    assert {v["data"]["pull"]["alerts_read"] for v in first} == {len(parse.falco_json_v1(FIXTURE.read_bytes())) + 3} == {7}
    assert {v["data"]["threshold"] for v in first} == {"Warning"}
    assert "2 verdicts written" in out and "invisible 2" in out
    # A file with an alert at the threshold for the first step and one below it for the second, beside the fixture's lines.
    mixed = falco(tmp_path, line(inside(one), "Warning"), line(inside(two), "Debug"), *around, tail=FIXTURE.read_bytes())
    assert ingest(scoped, mixed) == 0
    out = capsys.readouterr().out
    second = verdicts()[2:]
    assert [(v["data"]["status"], v["data"]["highest_priority"], v["data"]["matched"]) for v in second] == [("alerted", "Warning", 1), ("logged_silent", "Debug", 1)]
    assert [v["data"]["supersedes"] for v in second] == [v["seq"] for v in first]
    assert {v["data"]["pull"]["alerts_read"] for v in second} == {9}
    assert "alerted 1" in out and "logged_silent 1" in out and "invisible 0" in out


@needs_opa
def test_show_lists_the_newest_verdict_of_each_step_and_the_steps_not_judged(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(scoped)
    refused = run.execute(dict(SCAN, tool="testssl"), scoped[0], scoped[2])
    assert refused.status == "refused"
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one, two))) == 0
    code, out = show(capsys)
    assert code == 0
    assert "verdicts: 2" in out and "not judged: 1" in out
    assert "alerted" in out and "invisible" in out and "juice-shop.lab.test" in out and DEST in out and SOURCE in out
    assert "highest Critical" in out and joust.NOT_COMMITTED in out
    code, out = show(capsys, "--json")
    shown = json.loads(out)
    assert code == 0 and [v["data"]["call_entry"] for v in shown["verdicts"]] == [one["call_entry"], two["call_entry"]]
    assert [row["reason"] for row in shown["not_judged"]] == [joust.NOT_COMMITTED]
    assert shown["verdicts"] == verdicts()
    # An engagement with steps and no verdict yet says so; one with no chain is refused.
    audit.append("lab-002", "note", {"reason": "an empty engagement"})
    capsys.readouterr()
    assert cli.main(["joust", "show", "lab-002"]) == 0
    assert "verdicts: 0" in capsys.readouterr().out
    assert cli.main(["joust", "show", "lab-404"]) == 2
    assert "no audit chain" in capsys.readouterr().err


@needs_opa
def test_show_says_on_its_status_line_when_alerts_in_a_steps_window_name_no_usable_address(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A step a Critical alert fired on inside its window, from a rule whose
    # output names neither address (the fixture's fourth line), is never shown as plainly `invisible`.
    one, two = two_steps(scoped)
    fourth = json.loads(FIXTURE.read_bytes().splitlines()[3])
    assert ingest(scoped, falco(tmp_path, dict(fourth, time=inside(one), priority="Critical"), *edges(one, two), known(two))) == 0
    assert [(v["data"]["status"], v["data"]["unattributed"]) for v in verdicts()] == [
        ("invisible", {"count": 1, "highest_priority": "Critical"}), ("invisible", {"count": 0, "highest_priority": None})]
    code, out = show(capsys)
    assert code == 0
    rows = out.splitlines()
    first = rows.index(next(row for row in rows if row.startswith(f"{one['call_entry']!s:>4}  ")))
    second = rows.index(next(row for row in rows if row.startswith(f"{two['call_entry']!s:>4}  ")))
    assert "invisible" in rows[first] and rows[first].endswith("; alerts in its window that name no usable address: 1, highest Critical")
    assert "invisible" in rows[second] and "no usable address" not in rows[second]
    # Every verdict prints its count and the most severe priority among those alerts.
    assert "unattributed 1 (highest Critical)" in rows[first + 1] and "unattributed 0 (highest none)" in rows[second + 1]


ONE_ADDRESS_NOTE = "; alerts in its window that name its address with another source, or its source with another destination: "


@needs_opa
def test_show_says_on_its_status_line_when_alerts_in_a_steps_window_name_one_of_its_addresses_with_another(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A Critical alert inside step one's window from another source to its address, as a
    # sensor behind address translation logs it, was counted nowhere and the step read as plainly `invisible`.
    one, two = two_steps(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical", cip="198.51.100.9"), *edges(one, two), known(two))) == 0
    assert [(v["data"]["status"], v["data"]["one_address"]) for v in verdicts()] == [
        ("invisible", {"count": 1, "highest_priority": "Critical"}), ("invisible", {"count": 0, "highest_priority": None})]
    code, out = show(capsys)
    assert code == 0
    rows = out.splitlines()
    first = rows.index(next(row for row in rows if row.startswith(f"{one['call_entry']!s:>4}  ")))
    second = rows.index(next(row for row in rows if row.startswith(f"{two['call_entry']!s:>4}  ")))
    assert "invisible" in rows[first] and rows[first].endswith(f"{ONE_ADDRESS_NOTE}1, highest Critical")
    assert "invisible" in rows[second] and ONE_ADDRESS_NOTE not in rows[second]
    # Every verdict prints its count and the most severe priority among those alerts.
    assert "unattributed 0 (highest none), one address 1 (highest Critical)," in rows[first + 1]
    assert "unattributed 0 (highest none), one address 0 (highest none)," in rows[second + 1]
    # A verdict written before the field existed holds no such key, and show says nothing of it.
    old = {name: value for name, value in verdicts()[1]["data"].items() if name != "one_address"}
    audit.append("lab-001", joust.VERDICT, old)
    code, out = show(capsys)
    rows = out.splitlines()
    second = rows.index(next(row for row in rows if row.startswith(f"{two['call_entry']!s:>4}  ")))
    assert code == 0 and "one address" not in rows[second + 1] and "unattributed 0 (highest none), threshold Warning" in rows[second + 1]


@needs_opa
def test_show_prints_each_verdicts_shared_count_and_says_on_its_status_line_when_it_is_above_0(scoped, home, docker, monkeypatch, clock, tmp_path, capsys):  # noqa: F811
    # Two steps on one target from one source address, the second's window inside
    # the first's, as when two calls ran at once against the target. An alert in both windows matched both; each
    # verdict counts it in `shared`, and show says so on both status lines, so neither reads as a detection of its own.
    a, b = overlapping(scoped, docker, monkeypatch)
    assert ingest(scoped, falco(tmp_path, line(shifted(a["start"], 1), "Notice"), line(shifted(b["start"]), "Warning"), *edges(a))) == 0
    assert [(v["data"]["matched"], v["data"]["shared"]) for v in verdicts()] == [(2, 1), (1, 1)]
    code, out = show(capsys)
    assert code == 0
    rows = out.splitlines()
    for step, matched in ((a, 2), (b, 1)):
        at = rows.index(next(row for row in rows if row.startswith(f"{step['call_entry']!s:>4}  ")))
        assert "alerted" in rows[at] and rows[at].endswith("; matched alerts another step also matched: 1")
        assert f"{matched} matched, shared 1, unattributed 0" in rows[at + 1]
    # A pull whose matches no other step made prints 0, and its status line says nothing of it.
    assert ingest(scoped, falco(tmp_path, line(shifted(a["start"], 1), "Critical"), *edges(a), name="second.jsonl")) == 0
    code, out = show(capsys)
    rows = out.splitlines()
    at = rows.index(next(row for row in rows if row.startswith(f"{a['call_entry']!s:>4}  ")))
    assert "another step" not in rows[at] and "1 matched, shared 0, unattributed 0" in rows[at + 1]


@needs_opa
def test_a_second_ingest_supersedes_and_show_lists_only_the_newer(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one = one_step(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Debug"), *edges(one), name="first.jsonl")) == 0
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Emergency"), *edges(one), name="second.jsonl")) == 0
    first, second = verdicts()
    assert second["data"]["supersedes"] == first["seq"] and (first["data"]["status"], second["data"]["status"]) == ("logged_silent", "alerted")
    code, out = show(capsys, "--json")
    assert code == 0 and [v["seq"] for v in json.loads(out)["verdicts"]] == [second["seq"]]
    code, out = show(capsys)
    assert "verdicts: 1" in out and "alerted" in out and "logged_silent" not in out
    assert f"entry {second['seq']}" in out and f"supersedes {first['seq']}" in out


@needs_opa
def test_a_second_pull_that_cannot_cover_a_step_leaves_its_verdict_standing(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one, two), name="first.jsonl")) == 0
    first = verdicts()
    assert [v["data"]["status"] for v in first] == ["alerted", "invisible"]
    # The sensor's file rotated after the first step: the second pull holds only what came after it.
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(two), "Warning"), *edges(two), name="rotated.jsonl")) == 0
    out = capsys.readouterr().out
    second = verdicts()[2:]
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["supersedes"]) for v in second] == [(two["call_entry"], "alerted", first[1]["seq"])]
    assert "1 verdicts written" in out and "outside this file's span, so their older verdicts stand: 1" in out and "not judged" not in out
    code, shown = show(capsys, "--json")
    assert code == 0 and [v["seq"] for v in json.loads(shown)["verdicts"]] == [first[0]["seq"], second[0]["seq"]]


@needs_opa
def test_a_step_no_pull_has_judged_is_listed_by_show_and_counted_apart_by_ingest(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A finished step no pull had judged yet was in neither list `show` prints, so an engagement of two
    # steps read `verdicts: 1` and `not judged: 0`, and ingest counted it among the steps whose verdicts stand.
    one, two = two_steps(scoped)
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(two), "Warning"), *edges(two))) == 0
    out = capsys.readouterr().out
    assert "1 verdicts written" in out and "outside this file's span, with no verdict yet: 1" in out and "verdicts stand" not in out
    code, out = show(capsys)
    assert code == 0 and "verdicts: 1" in out and "not judged: 1" in out and joust.NO_PULL in out
    code, out = show(capsys, "--json")
    shown = json.loads(out)
    assert [v["data"]["call_entry"] for v in shown["verdicts"]] == [two["call_entry"]]
    assert shown["not_judged"] == [{**{name: one[name] for name in joust.UNJUDGED_FIELDS}, "reason": joust.NO_PULL}]
    # Once a pull judges it, it leaves the list; a later pull that does not cover it says its verdict stands.
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Debug"), *edges(one), name="first.jsonl")) == 0
    code, out = show(capsys, "--json")
    assert json.loads(out)["not_judged"] == []
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(two), "Warning"), *edges(two), name="later.jsonl")) == 0
    out = capsys.readouterr().out
    assert "outside this file's span, so their older verdicts stand: 1" in out and "no verdict yet" not in out


@needs_opa
def test_ingest_counts_the_steps_this_file_cannot_show_watched_and_both_commands_print_its_future_alerts(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # The file's only alert on step two's address after its outcome is dated after the pull, so
    # it extends no span and step two gets no verdict. Ingest counts that step and the late alert, and show prints the
    # late alert count with the pull a verdict names.
    one, two = two_steps(scoped)
    late = line("2999-01-01T00:00:00.000000000Z", "Debug", cip="192.0.2.10")
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), known(two), late)) == 0
    out = capsys.readouterr().out
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in verdicts()] == [(one["call_entry"], "alerted")]
    assert "1 verdicts written" in out and f"  not judged, since {joust.NOT_WATCHED}: 1\n" in out
    assert "  alerts dated after this pull's own time, which extend no span: 1\n" in out and "  not judged: " not in out
    (entry,) = pulls()
    assert entry["data"]["future_alerts"] == 1
    code, out = show(capsys)
    assert code == 0 and f"pull entry {entry['seq']} " in out and ", 3 alerts, 1 dated after the pull;" in out


@needs_opa
def test_ingest_counts_the_steps_that_kept_an_older_verdict_this_pull_would_have_lowered(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A pull never lowers a step's verdict, and ingest says how many steps kept
    # theirs. The second file covers both steps, matched nothing for step one and a Critical alert for step two.
    one, two = two_steps(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), line(inside(two), "Debug"), *edges(one, two), name="first.jsonl")) == 0
    first = verdicts()
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(two), "Critical"), *edges(one, two), name="second.jsonl")) == 0
    out = capsys.readouterr().out
    second = verdicts()[len(first):]
    assert [(v["data"]["call_entry"], v["data"]["status"], v["data"]["supersedes"]) for v in second] == [(two["call_entry"], "alerted", first[1]["seq"])]
    assert "1 verdicts written" in out and "kept an older verdict this pull would have lowered: 1" in out and "not judged" not in out
    code, shown = show(capsys, "--json")
    assert code == 0 and [(v["data"]["status"], v["seq"]) for v in json.loads(shown)["verdicts"]] == [("alerted", first[0]["seq"]), ("alerted", second[0]["seq"])]


@needs_opa
def test_ingest_counts_the_steps_it_left_since_an_older_verdict_this_knight_cannot_read(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A step refused under UNREADABLE_OLDER fell into the closing `not judged` line,
    # which points to show, and show lists no step that holds a verdict. Ingest now names the reason and the count.
    one = one_step(scoped)
    assert ingest(scoped, falco(tmp_path, *edges(one), known(one), name="first.jsonl")) == 0
    (first,) = verdicts()
    audit.append("lab-001", joust.VERDICT, {**first["data"], "unattributed": {"count": 1, "highest_priority": "Bogus"}, "supersedes": first["seq"]})
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one), known(one), name="second.jsonl")) == 0
    out = capsys.readouterr().out
    assert len(verdicts()) == 2 and "0 verdicts written" in out
    assert f"  not judged, since {joust.UNREADABLE_OLDER}: 1\n" in out and "  not judged: " not in out


def pulls():
    return [e for e in audit.entries("lab-001") if e["kind"] == joust.PULL]


@needs_opa
def test_ingest_prints_its_pull_entry_and_a_repeat_of_the_file_writes_no_second_verdict(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # Each pull has an entry of its own naming the signed scope's hash, and
    # the same file ingested again judges no step a second time.
    one, two = two_steps(scoped)
    path = falco(tmp_path, line(inside(one), "Critical"), *edges(one, two))
    capsys.readouterr()
    assert ingest(scoped, path) == 0
    out = capsys.readouterr().out
    (first,) = pulls()
    assert first["data"]["scope_sha256"] == decision.scope_sha256(scoped[0]) and first["data"]["threshold"] == "Warning"
    assert first["data"]["file_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert f"pull entry {first['seq']}" in out and "2 verdicts written" in out and "already judged" not in out
    assert {v["data"]["pull"]["entry"] for v in verdicts()} == {first["seq"]}
    held = verdicts()
    assert ingest(scoped, path) == 0
    out = capsys.readouterr().out
    again = pulls()[1]
    assert verdicts() == held and again["seq"] == audit.entries("lab-001")[-1]["seq"]
    assert f"pull entry {again['seq']}" in out and "0 verdicts written" in out
    assert "already judged from this file, so their verdicts from it stand: 2" in out and "not judged" not in out
    code, out = show(capsys)
    assert code == 0 and out.count(f"pull entry {first['seq']} ") == 2


@needs_opa
def test_ingest_counts_the_steps_whose_verdict_from_this_file_equals_their_newest_and_writes_none(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # The same alerts in a file one trailing space longer wrote a second verdict per step,
    # each equal to the one it superseded. Ingest writes none and says how many steps it left as they were.
    one, two = two_steps(scoped)
    seen = (line(inside(one), "Critical"), *edges(one, two))
    assert ingest(scoped, falco(tmp_path, *seen, name="first.jsonl")) == 0
    held = verdicts()
    capsys.readouterr()
    spaced = tmp_path / "spaced.jsonl"
    spaced.write_bytes(b"".join(json.dumps(one).encode() + b" \n" for one in seen))
    assert ingest(scoped, spaced) == 0
    out = capsys.readouterr().out
    assert verdicts() == held and len(pulls()) == 2 and "0 verdicts written" in out
    assert f"  unchanged, since {joust.NO_CHANGE}: 2\n" in out and "not judged" not in out


@needs_opa
def test_a_file_that_judges_no_step_still_leaves_a_pull_entry_naming_the_sealed_file(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one = one_step(scoped)
    far = {"cip": "192.0.2.10", "sip": "192.0.2.20"}
    path = falco(tmp_path, line(shifted(one["end"], 10**6), "Debug", **far))
    capsys.readouterr()
    assert ingest(scoped, path) == 0
    out = capsys.readouterr().out
    (entry,) = pulls()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert verdicts() == [] and entry["data"]["file_sha256"] == digest and sealed.evidence_bytes("lab-001", digest) == path.read_bytes()
    assert (entry["data"]["alerts_read"], entry["data"]["known_source_alerts"]) == (1, 0)
    assert f"pull entry {entry['seq']}" in out and "0 verdicts written" in out


@needs_opa
def test_ingest_of_a_file_with_no_alert_from_a_known_source_judges_nothing_says_so_and_exits_0(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # A sensor behind address translation saw both steps only from
    # the translated address, and its file wrote `invisible` for both. The pull judges nothing and says so; nothing was
    # refused, the file is sealed and its pull entry names it, so the command exits 0.
    one, two = two_steps(scoped)
    translated = "192.0.2.10"
    path = falco(tmp_path, line(inside(one), "Critical", cip=translated), line(inside(two), "Critical", cip=translated), *edges(one, two))
    capsys.readouterr()
    assert ingest(scoped, path) == 0
    captured = capsys.readouterr()
    (entry,) = pulls()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert verdicts() == [] and entry["data"]["known_source_alerts"] == 0 and sealed.evidence_bytes("lab-001", digest) == path.read_bytes()
    assert captured.err == "" and f"0 verdicts written from 4 alerts, threshold Warning, file sha256 {digest}, pull entry {entry['seq']}" in captured.out
    assert f"  not judged, since {joust.NO_KNOWN_SOURCE}: 2\n" in captured.out
    assert "outside this file's span" not in captured.out and "  not judged: " not in captured.out


@needs_opa
def test_show_lists_a_step_a_pull_with_no_known_source_covered_under_that_reason_and_the_rest_under_no_pull(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # After a pull whose alerts all came from a translated address covered step one, show listed it
    # under NO_PULL, which said no pull had covered its window yet. A pull had, and judged nothing because of condition 5.
    one, two = two_steps(scoped)
    translated = "192.0.2.10"
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical", cip=translated), *edges(one))) == 0
    assert pulls()[0]["data"]["known_source_alerts"] == 0
    rows = {name: one[name] for name in joust.UNJUDGED_FIELDS}, {name: two[name] for name in joust.UNJUDGED_FIELDS}
    code, out = show(capsys, "--json")
    assert code == 0 and json.loads(out)["not_judged"] == [{**rows[0], "reason": joust.NO_KNOWN_SOURCE}, {**rows[1], "reason": joust.NO_PULL}]
    code, out = show(capsys)
    assert code == 0 and "not judged: 2" in out and out.count(joust.NO_KNOWN_SOURCE) == 1 and out.count(joust.NO_PULL) == 1
    # Step two lies outside that pull's span, so its reason is the one that stays true whatever the chain holds.
    assert joust.NO_PULL == "no pull has written a verdict for it yet"
    # A pull from a known source address that judges step one takes it off the list.
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one), name="known.jsonl")) == 0
    code, out = show(capsys, "--json")
    assert json.loads(out)["not_judged"] == [{**rows[1], "reason": joust.NO_PULL}]


@needs_opa
def test_ingest_on_a_closed_engagement_exits_2_and_leaves_the_chain_as_it_was(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # No command line case held that a closed engagement takes no pull entry.
    # The refusal comes before the seal, so no file is sealed either.
    one = one_step(scoped)
    shut = audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
    held, kept = audit.read_text("lab-001"), evidence_count()
    # A real ingest is a fresh process, holding no writer card from the calls above. Its seal then refuses a closed
    # engagement too, in other words ("nothing can be sealed"), so the prefix asserted below is what holds the early check
    # in every process; the evidence count holds it only where a card is held.
    records.forget()
    far = {"cip": "192.0.2.10", "sip": "192.0.2.20"}
    for name, lines in (("unknown.jsonl", (line(inside(one), "Critical", **far), *edges(one))), ("known.jsonl", (line(inside(one), "Critical"), *edges(one)))):
        capsys.readouterr()
        assert ingest(scoped, falco(tmp_path, *lines, name=name)) == 2
        assert capsys.readouterr().err.startswith(f"refuse: engagement lab-001 was closed at audit chain entry {shut['seq']}")
        assert audit.read_text("lab-001") == held and pulls() == [] and verdicts() == []
        assert evidence_count() == kept


@needs_opa
def test_ingest_refuses_a_file_with_no_alert_and_seals_nothing(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one_step(scoped)
    before, kept = audit.read_text("lab-001"), evidence_count()
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, name="empty.jsonl")) == 2
    assert capsys.readouterr().err == f"refuse: {joust.NO_ALERTS}\n"
    assert audit.read_text("lab-001") == before and evidence_count() == kept and verdicts() == []


# --- the signed threshold ---------------------------------------------------------------------------------------


@needs_opa
def test_ingest_refuses_a_scope_that_names_no_alert_priority(tmp_path, home, docker, clock, capsys):  # noqa: F811
    bare = signed(tmp_path, block="", name="bare")
    committed(bare)
    kept = evidence_count()
    capsys.readouterr()
    assert ingest(bare, FIXTURE) == 2
    assert capsys.readouterr().err.strip() == f"refuse: {joust.NO_THRESHOLD}"
    assert verdicts() == [] and evidence_count() == kept
    with pytest.raises(joust.JoustError, match=f"^{joust.NO_THRESHOLD}$"):
        joust.alert_priority(bare[0])
    with pytest.raises(joust.JoustError, match="^the scope's signature was not verified$"):
        joust.alert_priority(scope.unverified({**bare[0], "joust": {"alert_priority": "Warning"}}))
    # The schema names Falco's eight priorities, the parser's own table, and nothing else.
    schema = json.loads((ROOT / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))["$defs"]["scope"]["properties"]["joust"]
    assert tuple(schema["properties"]["alert_priority"]["enum"]) == parse.FALCO_PRIORITIES
    assert schema["additionalProperties"] is False and schema["required"] == ["alert_priority"]
    for n, block in enumerate(("  joust:\n    alert_priority: warning\n", "  joust:\n    alert_priority: Warn\n", "  joust: {}\n",
                               "  joust:\n    alert_priority: Warning\n    skew_seconds: 5\n")):
        with pytest.raises(scope.ScopeError, match="does not match the scope schema"):
            signed(tmp_path, block=block, name=f"bad-{n}")
    # A scope for another engagement is refused before the file is read.
    other = signed(tmp_path, block="  joust:\n    alert_priority: Warning\n", name="other")
    assert ingest(other, FIXTURE, engagement="lab-002") == 2
    assert "is for another engagement" in capsys.readouterr().err


@needs_opa
def test_the_scope_signature_covers_the_alert_priority(scoped, home, docker, clock, capsys):  # noqa: F811
    committed(scoped)
    assert scoped[0]["joust"] == {"alert_priority": "Warning"}
    path = scoped[3]
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    doc["scope"]["joust"]["alert_priority"] = "Debug"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(scope.ScopeError, match="does not match its contents"):
        scope.verify(path, scoped[2])
    capsys.readouterr()
    assert ingest(scoped, FIXTURE) == 2
    assert "does not match its contents" in capsys.readouterr().err
    assert verdicts() == []


# --- the file ---------------------------------------------------------------------------------------------------


@needs_opa
def test_ingest_refuses_a_symbolic_link_a_directory_and_a_file_past_the_cap(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(scoped)
    link = tmp_path / "link.jsonl"
    link.symlink_to(FIXTURE)
    folder = tmp_path / "folder.jsonl"
    folder.mkdir()
    pipe = tmp_path / "pipe.jsonl"
    os.mkfifo(pipe)
    big = tmp_path / "big.jsonl"
    big.write_bytes(b"x" * (parse.FALCO_MAX_INPUT + 1))
    before, kept = audit.read_text("lab-001"), evidence_count()
    for path, reason in ((link, cli.JOUST_NOT_REGULAR), (folder, cli.JOUST_NOT_REGULAR), (pipe, cli.JOUST_NOT_REGULAR),
                         (big, f"the Falco file is larger than {parse.FALCO_MAX_INPUT} bytes"), (tmp_path / "absent.jsonl", cli.JOUST_MISSING)):
        capsys.readouterr()
        assert ingest(scoped, path) == 2, path
        assert capsys.readouterr().err.strip() == f"refuse: {reason}"
    assert audit.read_text("lab-001") == before and evidence_count() == kept
    # The read stops one byte past the cap whatever the file's size said when it was opened.
    asked = []
    real = os.fdopen

    def counted(fd, *a, **k):
        handle = real(fd, *a, **k)
        reader = handle.read
        handle.read = lambda n=-1: asked.append(n) or reader(n)
        return handle

    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(cli.os, "fdopen", counted)
        assert cli._joust_read(FIXTURE) == FIXTURE.read_bytes()
    assert asked == [FIXTURE.stat().st_size + 1]


@needs_opa
@pytest.mark.parametrize("change", ["grown", "cut"])
def test_ingest_refuses_a_file_that_changes_while_it_is_read_in_fixed_words(scoped, home, docker, clock, tmp_path, capsys, monkeypatch, change):  # noqa: F811
    # A live Falco file appended to between the size read and the read gave its first new byte to the
    # parser, which refused the file as malformed JSON: the wrong reason, and one that depended on timing.
    one = one_step(scoped)
    path = falco(tmp_path, line(inside(one), "Warning"), *edges(one))
    real = os.fdopen

    def changing(fd, *a, **k):
        # The sensor writes, or the file is cut, after the open descriptor's size was read and before its bytes are.
        if os.fstat(fd).st_ino != path.stat().st_ino:
            return real(fd, *a, **k)
        if change == "grown":
            with path.open("ab") as fh:
                fh.write(json.dumps(line(inside(one), "Debug")).encode() + b"\n")
        else:
            os.truncate(path, path.stat().st_size - 10)
        return real(fd, *a, **k)

    monkeypatch.setattr(cli.os, "fdopen", changing)
    before, kept = audit.read_text("lab-001"), evidence_count()
    capsys.readouterr()
    assert ingest(scoped, path) == 2
    assert capsys.readouterr().err == f"refuse: {cli.JOUST_CHANGED}\n"
    assert audit.read_text("lab-001") == before and evidence_count() == kept


@needs_opa
@pytest.mark.parametrize("change", ["rewritten", "refilled"])
def test_ingest_refuses_a_file_changed_to_the_same_length_while_it_is_read(scoped, home, docker, clock, tmp_path, capsys, monkeypatch, change):  # noqa: F811
    # The read was compared with the first size alone, so a file rewritten in
    # place to the same length, or cut and refilled to it, between that size read and the end of the read gave the
    # parser bytes that were never one file's. Here the one alert at the threshold becomes one below it.
    one = one_step(scoped)
    path = falco(tmp_path, line(inside(one), "Warning"), *edges(one))
    data = path.read_bytes()
    torn = data.replace(b'"priority": "Warning"', b'"priority":   "Debug"', 1)
    assert torn != data and len(torn) == len(data) and parse.falco_json_v1(torn)[0]["priority"] == "Debug"
    # A modification time in the past, so the rewrite below stamps a different one whatever the clock's grain.
    os.utime(path, ns=(10**18, 10**18))
    # An untouched file still reads, and its bytes are the file's.
    assert cli._joust_read(path) == data
    real = os.fdopen

    def changing(fd, *a, **k):
        # The rewrite lands after the open descriptor's size and time were read and before its bytes are.
        if os.fstat(fd).st_ino != path.stat().st_ino:
            return real(fd, *a, **k)
        out = os.open(path, os.O_WRONLY)
        try:
            if change == "refilled":
                os.ftruncate(out, 0)
            os.pwrite(out, torn, 0)
        finally:
            os.close(out)
        assert path.stat().st_size == len(data)
        return real(fd, *a, **k)

    monkeypatch.setattr(cli.os, "fdopen", changing)
    before, kept = audit.read_text("lab-001"), evidence_count()
    capsys.readouterr()
    assert ingest(scoped, path) == 2
    assert capsys.readouterr().err == f"refuse: {cli.JOUST_CHANGED}\n"
    assert audit.read_text("lab-001") == before and evidence_count() == kept and verdicts() == []


@needs_opa
def test_ingest_refuses_a_file_rewritten_to_the_same_length_whose_modification_time_is_put_back(scoped, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    # The second fstat compared the size and the modification time alone, and a writer can set the
    # latter: utime, touch -r or a copy that keeps timestamps put the old one back after a same-length rewrite. The
    # change time, which no caller can set and which every write and every utime moves, is compared too.
    one = one_step(scoped)
    path = falco(tmp_path, line(inside(one), "Warning"), *edges(one))
    data = path.read_bytes()
    torn = data.replace(b'"priority": "Warning"', b'"priority":   "Debug"', 1)
    assert torn != data and len(torn) == len(data)
    real = os.fdopen
    coarse = getattr(time, "CLOCK_REALTIME_COARSE", None)

    def changing(fd, *a, **k):
        if os.fstat(fd).st_ino != path.stat().st_ino:
            return real(fd, *a, **k)
        first = os.fstat(fd)
        # Where the kernel stamps a change time from a coarse clock, wait for it to pass the first one, so the rewrite
        # below cannot land in the same tick; a change inside one tick is one no stat can see.
        while coarse is not None and time.clock_gettime_ns(coarse) <= first.st_ctime_ns:
            time.sleep(0.001)
        out = os.open(path, os.O_WRONLY)
        try:
            os.pwrite(out, torn, 0)
        finally:
            os.close(out)
        os.utime(path, ns=(first.st_atime_ns, first.st_mtime_ns))
        now = path.stat()
        assert (now.st_size, now.st_mtime_ns) == (first.st_size, first.st_mtime_ns) and now.st_ctime_ns != first.st_ctime_ns
        return real(fd, *a, **k)

    monkeypatch.setattr(cli.os, "fdopen", changing)
    before, kept = audit.read_text("lab-001"), evidence_count()
    capsys.readouterr()
    assert ingest(scoped, path) == 2
    assert capsys.readouterr().err == f"refuse: {cli.JOUST_CHANGED}\n"
    assert audit.read_text("lab-001") == before and evidence_count() == kept and verdicts() == []


@needs_opa
def test_ingest_refuses_a_file_the_parser_refuses_with_a_fixed_reason_and_writes_nothing(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one = one_step(scoped)
    marker = "MARKER-falco-refusal-41"
    before, kept = audit.read_text("lab-001"), evidence_count()
    for n, bad in enumerate((line(inside(one), marker), line(f"{marker}T10:00:00Z"), dict(line(inside(one)), rule=[marker]))):
        path = falco(tmp_path, line(inside(one)), bad, name=f"bad-{n}.jsonl")
        capsys.readouterr()
        assert ingest(scoped, path) == 2
        err = capsys.readouterr().err
        assert err.startswith("refuse: the Falco file was refused: ") and "line 2" in err and marker not in err
    blank = falco(tmp_path, line(inside(one)), name="blank.jsonl", tail=b"\n" + json.dumps(line(inside(one))).encode() + b"\n")
    assert ingest(scoped, blank) == 2
    assert audit.read_text("lab-001") == before and evidence_count() == kept


@needs_opa
def test_ingest_refuses_a_record_with_a_priority_no_falco_name_gives_before_anything_is_sealed(scoped, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    # The file was sealed after `joust.span`, which reads times only, so a record whose priority
    # is no Falco name, which only a misbehaving parser child could return, left sealed evidence no entry names.
    one = one_step(scoped)
    monkeypatch.setattr(sandbox, "parse", lambda parser, data: [dict(record, priority="Loud") for record in parse.falco_json_v1(data)])
    before, kept = audit.read_text("lab-001"), evidence_count()
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one))) == 2
    assert capsys.readouterr().err == "refuse: a sensor alert's priority is not a Falco priority name\n"
    assert audit.read_text("lab-001") == before and evidence_count() == kept and verdicts() == []


@needs_opa
def test_the_falco_file_is_sealed_and_named_by_its_sha256_in_each_verdict(scoped, home, docker, clock, tmp_path):  # noqa: F811
    one, two = two_steps(scoped)
    # The span is set by the two edge alerts, never by where the fixture's times fall. One alert
    # from the first step's source address names a source the chain knows.
    path = falco(tmp_path, *edges(one, two), known(two), name="named-by-hash.jsonl", tail=FIXTURE.read_bytes())
    data = path.read_bytes()
    assert ingest(scoped, path) == 0
    assert len(verdicts()) == 2
    digest = hashlib.sha256(data).hexdigest()
    assert {v["data"]["pull"]["file_sha256"] for v in verdicts()} == {digest}
    assert sealed.evidence_bytes("lab-001", digest) == data
    # The file's path and name never reach the chain.
    text = audit.read_text("lab-001")
    assert "named-by-hash" not in text and str(tmp_path) not in text


@needs_opa
def test_a_canary_in_every_alert_field_is_absent_from_show_text_and_show_json(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one = one_step(scoped)
    planted = line(inside(one), "Critical", rule=f"rule {CANARY}", output=f"output {CANARY}\x1b[31m", tags=[f"tag {CANARY}", CANARY],
                   hostname=f"{CANARY}.lab.test", source=CANARY)
    planted["output_fields"].update({"proc.name": CANARY, "proc.cmdline": f"nmap {CANARY}", CANARY: CANARY})
    path = falco(tmp_path, planted, *edges(one), name=f"{CANARY}.jsonl")
    assert CANARY in json.dumps(parse.falco_json_v1(path.read_bytes()))
    capsys.readouterr()
    assert ingest(scoped, path) == 0
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err
    assert verdicts()[0]["data"]["status"] == "alerted"
    for more in ((), ("--json",)):
        code, out = show(capsys, *more)
        assert code == 0 and CANARY not in out and "\x1b" not in out
    assert CANARY not in audit.read_text("lab-001")


@needs_opa
def test_a_chain_with_verdict_entries_still_verifies_and_audit_attempts_still_lists_its_calls(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one)), line(inside(two)), *edges(one, two))) == 0
    capsys.readouterr()
    assert cli.main(["audit", "verify", "lab-001"]) == 0
    assert f"chain intact: {len(audit.entries('lab-001'))} entries" in capsys.readouterr().out
    assert cli.main(["audit", "attempts", "lab-001", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [e["seq"] for e in listed] == [one["call_entry"], two["call_entry"]]
    assert cli.main(["audit", "attempts", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "scout/nmap" in out and "scout/naabu" in out and joust.VERDICT not in out
    assert cli.main(["audit", "show", "lab-001"]) == 0
    assert capsys.readouterr().out.count(joust.VERDICT) == 2


@needs_opa
def test_the_gate_still_allows_a_call_under_a_scope_with_the_joust_property(scoped, home, docker, clock):  # noqa: F811
    assert scoped[0]["joust"] == {"alert_priority": "Warning"} and scoped[0]["authorization"]["signature_verified"] is True
    result = run.execute(dict(SCAN), scoped[0], scoped[2])
    assert result.status == "done", result.reasons
    (call,) = [e for e in audit.entries("lab-001") if e["kind"] == "call"]
    assert call["data"]["status"] == "done" and not call["data"].get("reasons")


# --- what the words say ------------------


def flat(text: str) -> str:
    """`text` with every run of white space one space, as argparse wraps help and Markdown wraps nothing."""
    return " ".join(text.split())


def test_the_ingest_help_says_the_scope_is_verified_as_a_run_verifies_it(capsys):
    """Question 3: `knight joust ingest` verifies the scope as a run does, passkey half included, so its help says the
    passkey bookkeeping may be written before a refusal."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["joust", "--help"])
    assert exc.value.code == 0
    out = flat(capsys.readouterr().out)
    assert "the scope is verified as a run verifies it, so passkey bookkeeping may be written before a refusal" in out


def test_the_ingest_help_the_command_text_and_the_scope_row_say_when_a_covered_call_gets_no_verdict(capsys):
    """After condition 5 a pull with no alert from a known source address writes no verdict, and a pull
    never lowers one, yet the ingest help, the command module's text and the threshold's row in docs/scope.md still
    promised a verdict, `invisible` when nothing matched, for every call a file covered."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["joust", "--help"])
    assert exc.value.code == 0
    out = flat(capsys.readouterr().out)
    assert "a file in which no alert names a source address the engagement's calls used judges no call" in out
    assert "records a pull entry and a verdict for each call the pull can judge" in flat(cli.__doc__ or "")
    assert "one verdict per call" not in flat(cli.__doc__ or "")
    rows = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
    row = flat(next(text for text in rows if text.startswith("| `joust.alert_priority` |")))
    assert ("no matched alert makes it `invisible` when the pull can speak for the call: an alert in the file names the call's address as"
            " destination at or before the call's start and another at or after its outcome, none of them dated after the pull's own time, an"
            " alert in the file names a source address a call of the engagement used, and the call holds no higher verdict") in row
    # And the one verdict written whatever the coverage and the known sources.
    assert ("whatever a file's coverage or known sources, a call already `invisible` gets a superseding `invisible` that counts its alerts with"
            " no usable address") in row


def test_the_ingest_help_and_the_threat_model_name_the_one_verdict_a_pull_with_no_known_source_writes(capsys):
    """A pull with no alert from a known source address still writes a superseding
    `invisible` for a call already `invisible` that counts its alerts with no usable address, and a verdict equal to a
    call's newest is not written. The ingest help and the threat model's Joust evasion row said such a pull writes no
    verdict, and the row said a verdict says nothing about a sensor past address translation, which `one_address`
    now counts."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["joust", "--help"])
    assert exc.value.code == 0
    out = flat(capsys.readouterr().out)
    # The exception holds for a file with known sources that does not watch the call
    # too, so it stands on its own and not under the no known source clause.
    assert ("judges no call; whatever a file's coverage or known sources, a call already invisible gets a superseding invisible that counts"
            " its alerts with no usable address; a verdict equal to a call's newest is not written") in out
    # `_watched` reads only an alert's destination address, and the help says so.
    assert "whose address an alert of the file names as destination at or before its start" in out
    rows = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8").splitlines()
    row = flat(next(text for text in rows if text.startswith("| Use the Joust to train evasion")))
    assert "writes no verdict and" not in row and "a verdict says nothing about such a sensor" not in row
    assert "save one: a step whose newest verdict is already `invisible` gets a superseding `invisible`" in row
    assert "`one_address`" in row
    # The file's span alone no longer lets a pull speak for a call.
    assert "its window lies inside the file's span" not in row


def test_no_command_and_no_scope_key_sets_a_clock_tolerance_and_the_module_text_says_so():
    """Nothing a caller can reach widens a window, and the module text and `judge` say so
    in place of describing a widening."""
    module, judged = flat(joust.__doc__ or ""), flat(joust.judge.__doc__ or "")
    for text in (module, judged):
        assert "no command and no scope key sets a clock tolerance" in text.lower()
        assert "`skew_seconds` is recorded as 0" in text
    assert "widened by `skew_seconds` on each side" not in module
    # Nothing passes one: ingest takes no skew, and the command has no option for one.
    assert "skew_seconds" not in joust.ingest.__code__.co_varnames
    assert not any("skew" in option for action in cli.build_parser()._actions for option in action.option_strings)
    with pytest.raises(SystemExit):
        cli.main(["joust", "ingest", "lab-001", "--falco", "f", "--scope", "s", "--pub", "p", "--skew-seconds", "5"])


@needs_opa
def test_ingest_is_allowed_while_the_engagement_is_halted_and_after_its_window_and_the_docs_say_so(scoped, home, docker, idle_daemons, clock, monkeypatch, tmp_path, capsys):  # noqa: F811
    """Question 2: ingest starts no tool and sends nothing, and a sensor's alerts arrive after the work, so it runs
    while the engagement is halted and once its signed window has ended; the docs say both."""
    one = one_step(scoped)
    audit.halt("lab-001", "drill", "tester")
    assert audit.halted("lab-001")
    # The chain's clock moved past the end of the example scope's signed window.
    end = datetime.strptime(scoped[0]["window"]["end"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    later = itertools.count(1)
    monkeypatch.setattr(audit, "_now", lambda: (end + timedelta(days=1, seconds=next(later))).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Warning"), *edges(one))) == 0
    assert [(v["data"]["call_entry"], v["data"]["status"]) for v in verdicts()] == [(one["call_entry"], "alerted")]
    assert audit.halted("lab-001")
    rows = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8").splitlines()
    row = next(text for text in rows if text.startswith("| `joust.alert_priority` |"))
    for text in (flat(row), flat(joust.__doc__ or "")):
        assert "allowed while the engagement is halted and after its signed window ends" in text
        assert "starts no tool and sends nothing" in text


@needs_opa
def test_ingest_refusing_a_directory_a_pipe_and_a_file_past_the_cap_leaves_no_descriptor_open(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """Every refusal in `_joust_read` before the file object owns the descriptor closes it."""
    committed(scoped)
    folder = tmp_path / "folder.jsonl"
    folder.mkdir()
    pipe = tmp_path / "pipe.jsonl"
    os.mkfifo(pipe)
    big = tmp_path / "big.jsonl"
    big.write_bytes(b"x" * (parse.FALCO_MAX_INPUT + 1))
    assert ingest(scoped, folder) == 2
    before = len(os.listdir("/dev/fd"))
    for path in (folder, pipe, big):
        assert ingest(scoped, path) == 2
    assert len(os.listdir("/dev/fd")) == before


@needs_opa
def test_ingest_refuses_a_file_at_the_cap_that_grows_while_it_is_read_naming_the_cap(scoped, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    """A file at the cap that grows during the read is refused naming the cap, not as a changed file."""
    one = one_step(scoped)
    path = falco(tmp_path, line(inside(one), "Warning"), *edges(one))
    cap = path.stat().st_size
    monkeypatch.setattr(parse, "FALCO_MAX_INPUT", cap)
    real = os.fdopen

    def growing(fd, *a, **k):
        if os.fstat(fd).st_ino == path.stat().st_ino:
            with path.open("ab") as fh:
                fh.write(b"\n")
        return real(fd, *a, **k)

    monkeypatch.setattr(cli.os, "fdopen", growing)
    capsys.readouterr()
    assert ingest(scoped, path) == 2
    assert capsys.readouterr().err == f"refuse: the Falco file grew past {cap} bytes while it was read\n"


@needs_opa
def test_ingest_on_a_chain_that_does_not_verify_is_refused_before_the_file_is_sealed(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """The early chain check comes before the seal, so a chain that
    does not verify leaves no sealed file that no entry names."""
    one = one_step(scoped)
    path = audit.chain_path("lab-001")
    lines = path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["data"]["tampered"] = True
    path.write_text("\n".join([json.dumps(first), *lines[1:]]) + "\n", encoding="utf-8")
    kept = evidence_count()
    # A real ingest is a fresh process, holding no writer card from the calls above, so its seal reads the chain again
    # and refuses too: only the words tell the early check from the seal's own refusal.
    records.forget()
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Warning"), *edges(one), known(one))) == 2
    assert capsys.readouterr().err == "refuse: entry 0 was changed after it was written\n"
    assert evidence_count() == kept


@needs_opa
@pytest.mark.parametrize("failure, reason", [
    (sandbox.SandboxViolation("x"), "the Falco parser tried something its sandbox denies; nothing it returned is used"),
    (parsers.FieldError("x"), "the Falco parser returned a record its declared fields do not allow"),
    (sandbox.SandboxError("x"), "the Falco file could not be parsed in the parser sandbox"),
])
def test_ingest_refuses_in_fixed_words_when_the_parser_sandbox_fails_and_seals_nothing(scoped, home, docker, clock, tmp_path, capsys, monkeypatch, failure, reason):  # noqa: F811
    """Each way the parser sandbox fails is a refusal in fixed words, never a traceback,
    and nothing is sealed."""
    one = one_step(scoped)

    def failing(parser, data):
        raise failure

    monkeypatch.setattr(sandbox, "parse", failing)
    kept = evidence_count()
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Warning"), *edges(one))) == 2
    assert capsys.readouterr().err == f"refuse: {reason}\n"
    assert evidence_count() == kept


@needs_opa
def test_ingest_counts_a_step_with_a_reason_of_its_own_on_its_closing_not_judged_line(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """A step not judged for a reason of its own is counted on ingest's closing line."""
    one, two = two_steps(scoped)
    assert run.execute(dict(SCAN, tool="testssl"), scoped[0], scoped[2]).status == "refused"
    capsys.readouterr()
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one, two))) == 0
    assert "  not judged: 1 (knight joust show lab-001)\n" in capsys.readouterr().out


@needs_opa
def test_show_reads_future_alerts_only_from_the_pull_entry_a_verdict_names(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """The audit chain is input: `show` takes a verdict's pull only
    from an entry of the pull kind, so another entry's counts are never printed as the pull's."""
    one = one_step(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one), known(one))) == 0
    (first,) = verdicts()
    stray = audit.append("lab-001", "note", {"future_alerts": 5})
    audit.append("lab-001", joust.VERDICT, {**first["data"], "pull": {**first["data"]["pull"], "entry": stray["seq"]}, "supersedes": first["seq"]})
    code, out = show(capsys)
    assert code == 0 and "dated after the pull" not in out


@needs_opa
def test_show_json_prints_its_keys_sorted(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """Not equivalent: `show --json` prints its keys sorted, so its bytes are stable for
    a program that reads them and a person who diffs them."""
    one = one_step(scoped)
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one), known(one))) == 0
    code, out = show(capsys, "--json")
    assert code == 0 and out == json.dumps(json.loads(out), indent=2, sort_keys=True) + "\n"


@needs_opa
def test_show_prints_the_attack_ids_of_each_verdicts_step(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """`show` prints the ATT&CK ids of each verdict's step."""
    one = one_step(scoped)
    assert one["attack_ids"]
    assert ingest(scoped, falco(tmp_path, line(inside(one), "Critical"), *edges(one), known(one))) == 0
    code, out = show(capsys)
    assert code == 0 and f"ATT&CK {', '.join(one['attack_ids'])}\n" in out


def test_joust_with_no_action_is_a_usage_error(home, capsys):  # noqa: F811
    """`knight joust` with no action is a usage error, not a traceback."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["joust"])
    assert exc.value.code == 2


@pytest.mark.parametrize("flag", ["--falco", "--scope", "--pub"])
def test_ingest_without_each_required_option_is_a_usage_error_that_names_it(home, tmp_path, capsys, flag):  # noqa: F811
    """Each of ingest's three options is required, and its absence is a usage error that
    names it."""
    given = {"--falco": "f.jsonl", "--scope": "s.yaml", "--pub": "p.pub"}
    argv = ["joust", "ingest", "lab-001", *[part for name, value in given.items() if name != flag for part in (name, value)]]
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2 and f"the following arguments are required: {flag}" in capsys.readouterr().err


def test_alert_priority_refuses_a_signed_value_that_is_not_a_falco_priority_name():
    """A signed `joust.alert_priority` that is present but not a Falco priority name is
    refused by `alert_priority` itself, not only by the scope schema before it or `record_pull` after it."""
    for bad in ("critical", "Loud", 3, ["Warning"]):
        with pytest.raises(joust.JoustError, match="^the scope's joust.alert_priority is not a Falco priority name$"):
            joust.alert_priority({"authorization": {"signature_verified": True}, "joust": {"alert_priority": bad}})


def _reorder_target(seq):
    """Rewrite chain line `seq` with its target's keys in reverse order: the same content, so the chain still verifies."""
    path = audit.chain_path("lab-001")
    lines = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[seq])
    entry["data"]["target"] = dict(reversed(list(entry["data"]["target"].items())))
    lines[seq] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    audit.verify(path)


@needs_opa
def test_a_step_whose_target_is_a_record_is_judged_whatever_order_the_chain_line_holds_its_keys_in(scoped, home, docker, clock, tmp_path, capsys):  # noqa: F811
    """`_same`: the chain's hash is taken over the
    sorted form, so a line with its keys in another order still verifies, and the order never changes what a pull judges."""
    one = one_step(scoped)
    es = audit.entries("lab-001")
    start, call = es[one["start_entry"]], es[one["call_entry"]]
    s2 = audit.append("lab-001", audit.CALL_STARTED, {**start["data"], "call_id": "c-record", "run_id": "r-record"})
    c2 = audit.append("lab-001", "call", {**call["data"], "call_id": "c-record", "run_id": "r-record", "start_entry": s2["seq"], "target": {"a": 1, "b": 2}})
    _reorder_target(c2["seq"])
    judged, _ = joust.steps(audit.entries("lab-001"))
    assert [list(s["target"]) for s in judged if isinstance(s["target"], dict)] == [["b", "a"]]
    two = judged[-1]
    assert ingest(scoped, falco(tmp_path, line(inside(two), "Warning"), *edges(one, two), known(two))) == 0, capsys.readouterr()
    assert [v["data"]["call_entry"] for v in verdicts()] == [one["call_entry"], two["call_entry"]]
