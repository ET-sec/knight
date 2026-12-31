"""`knight joust navigator`: the newest verdict of each step as a MITRE Adversarial Tactics, Techniques, and Common
Knowledge (ATT&CK) Navigator layer, each technique colored by its worst verdict (milestone M4).

The layer reads the verified audit chain alone, up to one head: the status word of each step's newest `joust_verdict`
entry and the technique ids of the `call` entry that verdict names. It holds fixed words, whole numbers, pattern
checked ids and the head's entry number and hash, so no host, address, path or id from the engagement reaches it.
`ci.write_bytes` keeps it owner-only outside the Knight home, as it keeps a Static Analysis Results Interchange Format
(SARIF) file, and nothing is appended to the chain.

Every step here is written by the real run path on the fake Docker (tests/test_run.py), with the chain's clock held,
and every verdict by `joust.write`, but for the forged verdict entries: each verifies by hash and is one `joust.write`
refuses, so it is appended through `audit.append`. One carries a status Knight never writes; the others carry a status
Knight writes and name a call the Joust does not judge, technique ids of their own, an entry that is no call entry, or
a call entry newer than themselves. The module under test is imported inside each test, so a missing module fails
each test on its own rather than the collection.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import stat

import pytest
from opabin import needs_opa

from test_joust_match import CANARY, DEST, SOURCE, alerts, clock, committed, inside, line, no_address, pulled, pulls  # noqa: F401 - fixtures
from test_run import ROOT, SCAN, docker, home, verified  # noqa: F401 - fixtures
from knight import audit, ci, cli, joust, profile, run

ENGAGEMENT = "lab-001"
NAABU = dict(SCAN, tool="naabu")
# nmap's profile names T1046 and T1595.001, naabu's names T1046: the two steps share one technique.
NMAP_IDS, NAABU_IDS = ["T1046", "T1595.001"], ["T1046"]
# More entries than one committed call writes up to its `call` entry (its tool set, its start, its outcome), so of
# this many entry numbers in a row past the head, the next call's `call` entry takes one.
AHEAD = 6



def a_pull() -> dict:
    """The pull entry a write is handed: a new `joust_pull` entry for a file of its own, the chain's next hex digit 64
    times, so a second write judges a step again rather than finding it judged by that file already (ALREADY_PULLED)."""
    return pulled("0123456789abcdef"[len(pulls())])

def defender():
    return importlib.import_module("knight.defender")


def steps():
    judged, _ = joust.steps(audit.entries(ENGAGEMENT))
    return judged


def two_steps(verified):  # noqa: F811 - the fixture's value
    committed(verified)
    committed(verified, NAABU)
    one, two = steps()
    assert (one["attack_ids"], two["attack_ids"]) == (NMAP_IDS, NAABU_IDS)
    return one, two


def judged(step, priority=None):
    """The step's verdict against the threshold Warning: alerted at Warning, logged_silent at Debug, invisible with no alert."""
    return joust.judge(step, alerts(line(inside(step), priority)) if priority else [], "Warning")


def pull(*verdicts):
    """Write `verdicts` from a pull of their own; a verdict the core skips (a lower one, WOULD_LOWER, among them) fails
    the test, so no step here is left as it was by a write that wrote nothing."""
    written, skipped = joust.write(ENGAGEMENT, list(verdicts), a_pull())
    assert skipped == [], skipped
    return written


def navigator(tmp_path, capsys, *more, name="layer.json"):
    out = tmp_path / "exports" / name
    capsys.readouterr()
    code = cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(out), *more])
    captured = capsys.readouterr()
    return code, captured, out


def layer_of(out):
    return json.loads(out.read_text(encoding="utf-8"))


def by_id(doc):
    return {tech["techniqueID"]: tech for tech in doc["techniques"]}


def colored(status, comment):
    d = defender()
    return {"enabled": True, "score": d.SCORES[status], "color": d.COLORS[status], "comment": comment}


# --- what the layer holds ---------------------------------------------------------------------------------------


@needs_opa
def test_a_chain_with_verdicts_gives_one_technique_per_id_colored_by_its_worst_status(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    pull(judged(one, "Warning"))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    doc = layer_of(out)
    assert doc["techniques"] == [{"techniqueID": "T1046", **colored("alerted", "1 step: 1 alerted")},
                                 {"techniqueID": "T1595.001", **colored("alerted", "1 step: 1 alerted")}]
    d = defender()
    assert d.SCORES == {"alerted": 100, "logged_silent": 50, "invisible": 0}
    assert set(d.COLORS) == set(joust.STATUSES) and len(set(d.COLORS.values())) == 3
    assert all(re.fullmatch(r"#[0-9a-f]{6}", color) for color in d.COLORS.values())
    assert doc["legendItems"] == [{"label": status, "color": d.COLORS[status]} for status in joust.STATUSES]
    assert "2 techniques from 1 steps with a verdict" in captured.out


@needs_opa
def test_the_worst_status_among_steps_that_share_a_technique_decides_its_color_and_score(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    # invisible is worse than alerted: the shared T1046 takes it, and T1595.001, nmap's alone, stays alerted.
    pull(judged(one, "Warning"), judged(two))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    assert by_id(layer_of(out)) == {
        "T1046": {"techniqueID": "T1046", **colored("invisible", "2 steps: 1 alerted, 1 invisible")},
        "T1595.001": {"techniqueID": "T1595.001", **colored("alerted", "1 step: 1 alerted")},
    }
    # logged_silent is worse than alerted: a newer pull that logged naabu's step below the threshold raises it from
    # invisible, and T1046 takes logged_silent. A newer verdict never lowers a step (joust.WOULD_LOWER), so the
    # comparisons go upward, one pull at a time.
    pull(judged(two, "Debug"))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    techniques = by_id(layer_of(out))
    assert techniques["T1046"] == {"techniqueID": "T1046", **colored("logged_silent", "2 steps: 1 alerted, 1 logged_silent")}
    assert techniques["T1595.001"] == {"techniqueID": "T1595.001", **colored("alerted", "1 step: 1 alerted")}


@needs_opa
@pytest.mark.parametrize("nmap", ["invisible", "logged_silent"])
def test_invisible_is_worse_than_logged_silent_whichever_step_holds_which(verified, home, docker, clock, tmp_path, capsys, nmap):  # noqa: F811
    # Both arrangements, each written by one pull on a fresh chain; T1595.001, nmap's alone, takes
    # nmap's status, and the shared T1046 takes invisible either way.
    one, two = two_steps(verified)
    if nmap == "invisible":
        pull(judged(one), judged(two, "Debug"))
    else:
        pull(judged(one, "Debug"), judged(two))
    techniques = by_id(layer_of(navigator(tmp_path, capsys)[2]))
    assert techniques["T1046"] == {"techniqueID": "T1046", **colored("invisible", "2 steps: 1 logged_silent, 1 invisible")}
    assert techniques["T1595.001"] == {"techniqueID": "T1595.001", **colored(nmap, f"1 step: 1 {nmap}")}


@needs_opa
def test_a_technique_comment_and_the_log_say_the_counts_a_status_alone_would_hide(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # Failed before its fix: both exports read only the status, so a step during which a Critical
    # alert with no usable address fired read as plainly invisible, and a shared match as a detection of its own.
    one, two = two_steps(verified)
    # nmap's step: no alert matches it, so it is invisible; one alert in its window names no address (Critical) and one
    # names its address with another source (Error), so the core counts each apart.
    seen = alerts(no_address(inside(one), "Critical"), line(inside(one), "Error", cip="10.9.9.9"))
    hidden = joust.judge(one, seen, "Warning")
    assert (hidden["status"], hidden["unattributed"], hidden["one_address"]) == (
        "invisible", {"count": 1, "highest_priority": "Critical"}, {"count": 1, "highest_priority": "Error"})
    # naabu's step: alerted, its one matched alert matched by another step of the same pull too.
    shared = dict(judged(two, "Warning"), shared=1)
    first, second = pull(hidden, shared)
    assert (first["data"]["unattributed"]["count"], second["data"]["shared"]) == (1, 1)
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    d = defender()
    words = ("; alerts in its steps' windows that name no usable address: 1, highest Critical; alerts in its steps' windows "
             "that name a step's address with another source, or its source with another destination: 1, highest Error")
    assert by_id(layer_of(out)) == {
        "T1046": {"techniqueID": "T1046", **colored("invisible", "2 steps: 1 alerted, 1 invisible; matched alerts another step also matched: 1" + words)},
        "T1595.001": {"techniqueID": "T1595.001", **colored("invisible", "1 step: 1 invisible" + words)},
    }
    entries = audit.entries(ENGAGEMENT)
    rows = {row[0]: dict(zip(d.LOG_COLUMNS, row, strict=True)) for row in d.log_rows(entries, d.head(entries)).rows}
    counts = ("verdict", *d.HIDDEN_COLUMNS)
    assert [rows[str(one["call_entry"])][c] for c in counts] == ["invisible", "0", "1", "Critical", "1", "Error"]
    assert [rows[str(two["call_entry"])][c] for c in counts] == ["alerted", "1", "0", "", "0", ""]


@needs_opa
def test_a_call_entry_whose_ids_are_not_a_list_counts_its_step_and_one_id_dropped(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # Such a step was dropped whole and counted as a verdict with a status Knight does not write or no
    # judged step, which it is not. The run loop writes a list or nothing, so a judged step's call entry is bent in a
    # copy of the verified entries, as one from another writer would read; both exports read the entries as given.
    import copy

    committed(verified)
    (one,) = steps()
    pull(judged(one, "Warning"))
    d = defender()
    entries = copy.deepcopy(audit.entries(ENGAGEMENT))
    entries[one["call_entry"]]["data"]["attack_ids"] = "T1046"
    assert one["call_entry"] in {step["call_entry"] for step in joust.steps(entries)[0]}
    built = d.layer(entries, d.head(entries))
    assert (built.steps, built.dropped_verdicts, built.dropped_ids, built.techniques) == (1, 0, 1, 0)
    assert "no judged step, and 1 ids that are not technique ids" in d.summary(built)
    log = d.log_rows(entries, d.head(entries))
    assert log.dropped_ids == 1
    row = dict(zip(d.LOG_COLUMNS, log.rows[0], strict=True))
    assert (row["technique_ids"], row["verdict"]) == ("", "alerted")


@needs_opa
def test_a_superseded_verdict_is_ignored_and_the_newer_one_counts(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    (older,) = pull(judged(one))
    (newer,) = pull(judged(one, "Warning"))
    assert newer["data"]["supersedes"] == older["seq"]
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    assert {tech["comment"] for tech in layer_of(out)["techniques"]} == {"1 step: 1 alerted"}
    assert {tech["score"] for tech in layer_of(out)["techniques"]} == {100}
    assert "from 1 steps with a verdict" in captured.out


@needs_opa
def test_a_step_with_no_verdict_adds_no_technique(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    # Only naabu's step is judged, so nmap's T1595.001 is absent and T1046 counts one step.
    pull(judged(two, "Debug"))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    assert layer_of(out)["techniques"] == [{"techniqueID": "T1046", **colored("logged_silent", "1 step: 1 logged_silent")}]
    assert "1 techniques from 1 steps with a verdict" in captured.out


@needs_opa
def test_a_chain_with_no_verdict_gives_a_layer_with_no_techniques_and_says_so_in_the_printed_line(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    two_steps(verified)
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    doc = layer_of(out)
    assert doc["techniques"] == []
    assert doc["legendItems"] and doc["name"] == "Knight detection verdicts"
    assert "no step has a verdict at this head, so the layer holds no technique" in captured.out


@needs_opa
def test_the_layer_names_layer_4_5_and_navigator_4_9_0_and_no_attack_version(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    pull(judged(one))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    doc = layer_of(out)
    assert defender().LAYER_VERSION == "4.5"
    assert doc["versions"] == {"layer": "4.5", "navigator": "4.9.0"}
    assert "attack" not in doc["versions"]
    assert doc["domain"] == "enterprise-attack"
    assert set(doc) == {"name", "domain", "versions", "description", "techniques", "legendItems", "metadata"}
    # No tactic is named, so Navigator shows each technique under every tactic it belongs to.
    assert all("tactic" not in tech for tech in doc["techniques"])
    head = audit.entries(ENGAGEMENT)[-1]
    assert doc["metadata"] == [{"name": "audit chain entry", "value": str(head["seq"])}, {"name": "audit chain entry hash", "value": head["hash"]}]


@needs_opa
def test_the_layer_holds_no_host_address_path_engagement_id_or_run_id(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified, dict(SCAN, run_id=CANARY))
    committed(verified, dict(NAABU, run_id=CANARY))
    one, two = steps()
    pull(judged(one, "Warning"), judged(two))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    raw = out.read_text(encoding="utf-8")
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    planted = [ENGAGEMENT, CANARY, "juice-shop", "lab.test", DEST, SOURCE, str(tmp_path), str(home), "nmap", "naabu", "scout", *(e["data"]["file_sha256"] for e in pulls()),
               *(c["call_id"] for c in calls), *(c["record"] for c in calls), *(c["record_sha256"] for c in calls), *(c["evidence_sha256"] for c in calls)]
    for value in planted:
        assert value not in raw, value
    # The one hash it holds is the head's, which the signed report's header names too.
    assert re.findall(r"[0-9a-f]{64}", raw) == [audit.entries(ENGAGEMENT)[-1]["hash"]]


@needs_opa
def test_an_entry_with_a_status_outside_the_three_words_or_a_malformed_id_is_dropped_and_counted(verified, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    committed(verified)
    # naabu's step runs with a stand-in profile list: one id Knight's checker would refuse, one in lower case, one twice.
    with monkeypatch.context() as patched:
        patched.setattr(profile.Profile, "attack", property(lambda self: ("T12", "t1046", "T1046", "T1046", "T1046.1")))
        committed(verified, NAABU)
    one, two = steps()
    assert two["attack_ids"] == ["T12", "t1046", "T1046", "T1046", "T1046.1"]
    (good, _) = pull(judged(one, "Warning"), judged(two, "Debug"))
    # A verdict entry that verifies by hash but names a status Knight never writes, for nmap's step: the newest of it.
    audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "status": "seen", "supersedes": good["seq"]})
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    # nmap's step is dropped whole, so T1595.001 is absent and its forged status colors nothing; naabu's step keeps T1046 alone.
    assert layer_of(out)["techniques"] == [{"techniqueID": "T1046", **colored("logged_silent", "1 step: 1 logged_silent")}]
    assert "seen" not in out.read_text(encoding="utf-8") and "T12" not in out.read_text(encoding="utf-8")
    assert "1 techniques from 1 steps with a verdict; dropped 1 verdicts with a status Knight does not write or no judged step, and 3 ids that are not technique ids" in captured.out
    # A call the gate refused sent no traffic and is no step, yet its call entry names nmap's ids. A verdict entry that
    # verifies by hash and names it, with a status Knight writes, colors nothing and gives its row no verdict word.
    refused = run.execute(dict(SCAN, target="keycloak.lab.test"), verified[0], verified[2])
    assert refused.status == "refused"
    refused_call = audit.entries(ENGAGEMENT)[-1]
    assert refused_call["kind"] == "call" and refused_call["data"]["attack_ids"] == NMAP_IDS
    assert refused_call["seq"] not in {step["call_entry"] for step in steps()}
    audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "call_entry": refused_call["seq"], "status": "alerted", "supersedes": None})
    code, captured, out = navigator(tmp_path, capsys, name="refused.json")
    assert code == 0, captured.err
    assert layer_of(out)["techniques"] == [{"techniqueID": "T1046", **colored("logged_silent", "1 step: 1 logged_silent")}]
    d, entries = defender(), audit.entries(ENGAGEMENT)
    rows = {row[0]: row for row in d.log_rows(entries, d.head(entries)).rows}
    assert rows[str(refused_call["seq"])][d.LOG_COLUMNS.index("verdict")] == ""
    assert rows[str(two["call_entry"])][d.LOG_COLUMNS.index("verdict")] == "logged_silent"
    assert "1 techniques from 1 steps with a verdict; dropped 2 verdicts with a status Knight does not write or no judged step, and 3 ids that are not technique ids" in captured.out


@needs_opa
def test_a_technique_id_comes_from_the_call_entry_and_never_from_the_verdict_entry_that_names_it(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    first, second = pull(judged(one, "Warning"), judged(two, "Debug"))
    # joust.write copies a step's ids into its verdict entry, so the two lists agree in every verdict Knight writes.
    assert (first["data"]["attack_ids"], second["data"]["attack_ids"]) == (NMAP_IDS, NAABU_IDS)
    # A verdict entry that verifies by hash, the newest of naabu's step, with a status Knight writes and ids of its own:
    # T9999, which no call names, and T1595.001, which nmap's call names and naabu's does not. Both are well formed,
    # so only where the ids are read from keeps them out.
    forged = audit.append(ENGAGEMENT, joust.VERDICT, {**second["data"], "status": "invisible", "attack_ids": ["T9999", "T1595.001"],
                                                      "supersedes": second["seq"]})
    assert [entry["seq"] for entry in joust.newest(audit.entries(ENGAGEMENT))] == [first["seq"], forged["seq"]]
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    # The forged verdict's status colors the one id naabu's call entry names. T1595.001 keeps nmap's step alone.
    assert by_id(layer_of(out)) == {
        "T1046": {"techniqueID": "T1046", **colored("invisible", "2 steps: 1 alerted, 1 invisible")},
        "T1595.001": {"techniqueID": "T1595.001", **colored("alerted", "1 step: 1 alerted")},
    }
    assert "T9999" not in out.read_text(encoding="utf-8")
    assert "2 techniques from 2 steps with a verdict; dropped 0 verdicts with a status Knight does not write or no judged step, and 0 ids that are not technique ids" in captured.out
    # The log's row for naabu's call holds the call entry's ids too, beside the forged verdict's word.
    d, entries = defender(), audit.entries(ENGAGEMENT)
    rows = {row[0]: row for row in d.log_rows(entries, d.head(entries)).rows}
    naabu = rows[str(two["call_entry"])]
    assert (naabu[d.LOG_COLUMNS.index("technique_ids")], naabu[d.LOG_COLUMNS.index("verdict")]) == ("T1046", "invisible")


@needs_opa
def test_a_verdict_entry_that_names_no_call_entry_or_a_call_entry_newer_than_itself_is_dropped_and_counted(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    (good,) = pull(judged(one, "Warning"))
    # Two verdict entries that verify by hash, each with a status Knight writes, that name an earlier entry which is no
    # call entry: the step's `call_started` entry, and the verdict entry above, whose data holds technique ids too.
    assert audit.entries(ENGAGEMENT)[one["start_entry"]]["kind"] == audit.CALL_STARTED
    assert good["kind"] == joust.VERDICT and good["data"]["attack_ids"] == NMAP_IDS
    for named in (one["start_entry"], good["seq"]):
        audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "call_entry": named, "status": "invisible", "supersedes": None})
    # And one that names a call entry newer than itself. AHEAD verdict entries in a row name, one each, the AHEAD entry
    # numbers that follow them, and naabu's call then takes one of those numbers for its `call` entry. The others name
    # an entry that is no call entry, or one the chain does not hold.
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    early = [audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "call_entry": head + AHEAD + n, "status": "invisible", "supersedes": None})
             for n in range(1, AHEAD + 1)]
    assert [entry["seq"] for entry in early] == list(range(head + 1, head + AHEAD + 1))
    committed(verified, NAABU)
    _, two = steps()
    assert two["attack_ids"] == NAABU_IDS
    (ahead,) = [entry for entry in early if entry["data"]["call_entry"] == two["call_entry"]]
    assert ahead["seq"] < two["call_entry"]
    # It is the one verdict entry that names naabu's step, so nothing newer stands in for it.
    assert [entry["seq"] for entry in joust.newest(audit.entries(ENGAGEMENT)) if entry["data"]["call_entry"] == two["call_entry"]] == [ahead["seq"]]
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    # Every forged entry is dropped: nmap's step alone colors the layer, and naabu's step, which no verdict written
    # after it names, adds nothing, so T1046 counts one step and stays alerted.
    assert layer_of(out)["techniques"] == [{"techniqueID": "T1046", **colored("alerted", "1 step: 1 alerted")},
                                           {"techniqueID": "T1595.001", **colored("alerted", "1 step: 1 alerted")}]
    assert (f"2 techniques from 1 steps with a verdict; dropped {2 + AHEAD} verdicts with a status Knight does not write or no judged step, "
            "and 0 ids that are not technique ids") in captured.out
    # The log gives naabu's row no verdict word either, and nmap's row keeps its own.
    d, entries = defender(), audit.entries(ENGAGEMENT)
    rows = {row[0]: row for row in d.log_rows(entries, d.head(entries)).rows}
    verdict = d.LOG_COLUMNS.index("verdict")
    assert (rows[str(one["call_entry"])][verdict], rows[str(two["call_entry"])][verdict]) == ("alerted", "")


@needs_opa
def test_the_bytes_are_the_same_for_one_chain_and_one_head_and_the_head_option_pins_an_older_head(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    pull(judged(one, "Warning"), judged(two, "Debug"))
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    first, second = navigator(tmp_path, capsys, name="a.json")[2], navigator(tmp_path, capsys, name="b.json")[2]
    assert first.read_bytes() == second.read_bytes()
    raw = first.read_bytes()
    assert raw == (json.dumps(json.loads(raw), indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
    code, captured, out = navigator(tmp_path, capsys, name="c.json")
    assert f"SHA-256 {hashlib.sha256(raw).hexdigest()}" in captured.out and f"at audit chain entry {at} " in captured.out
    # A newer pull raises naabu's step to alerted and moves the head; --at the older head gives the older bytes and
    # techniques, and the current head others (a lowering verdict was refused, so only the head moved).
    pull(judged(two, "Warning"))
    code, captured, pinned = navigator(tmp_path, capsys, "--at", str(at), name="d.json")
    assert code == 0, captured.err
    assert pinned.read_bytes() == raw and f"at audit chain entry {at} " in captured.out
    now = navigator(tmp_path, capsys, name="e.json")[2]
    assert now.read_bytes() != raw and by_id(layer_of(now)) != by_id(json.loads(raw))
    assert by_id(layer_of(now))["T1046"]["comment"] == "2 steps: 2 alerted"
    # An entry the chain does not hold is refused in fixed words, and nothing is written.
    beyond = audit.entries(ENGAGEMENT)[-1]["seq"] + 1
    for bad in (str(beyond), "-1"):
        code, captured, out = navigator(tmp_path, capsys, "--at", bad, name="f.json")
        assert code == 2 and "the audit chain has no entry at the --at given" in captured.err
        assert not out.exists()


# --- where the file goes ----------------------------------------------------------------------------------------


@needs_opa
def test_the_file_is_owner_only_outside_the_home_and_refused_inside_it(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    pull(judged(one, "Warning"))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600 and stat.S_IMODE(os.stat(out.parent).st_mode) == 0o700
    inside_home = home / "layer.json"
    capsys.readouterr()
    assert cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(inside_home)]) == 2
    err = capsys.readouterr().err
    assert f"the ATT&CK Navigator layer file {inside_home} is inside the Knight home" in err
    assert "the ATT&CK Navigator layer file leaves the home for a defender, so write it to a folder outside the home" in err
    assert not inside_home.exists()
    # A folder is refused by name.
    folder = tmp_path / "a-folder"
    folder.mkdir()
    assert cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(folder)]) == 2
    assert f"{folder} is a folder; name the ATT&CK Navigator layer file" in capsys.readouterr().err


@needs_opa
def test_a_folder_others_can_write_is_refused(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    capsys.readouterr()
    assert cli.main(["joust", "navigator", ENGAGEMENT, "--out", str(shared / "layer.json")]) == 2
    assert f"the ATT&CK Navigator layer file's folder {shared} is one other users can write (mode 777)" in capsys.readouterr().err
    assert not (shared / "layer.json").exists()


def test_the_sarif_refusal_texts_are_unchanged(home, tmp_path, monkeypatch):  # noqa: F811
    folder = tmp_path / "a-folder"
    folder.mkdir()
    with pytest.raises(ci.CiError, match=f"^{re.escape(str(folder))} is a folder; name the SARIF file$"):
        ci.write(folder, {"runs": []})
    target = home / "knight.sarif"
    home.mkdir(parents=True, exist_ok=True)
    want = (f"the SARIF file {target} is inside the Knight home {home}, which holds the sealed store and the audit chain; "
            "a job uploads the SARIF file, so write it to a folder outside the home")
    assert ci.artifact_refusal(target) == want
    with pytest.raises(ci.CiError, match=f"^{re.escape(want)}$"):
        ci.write(target, {"runs": []})
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(ci.CiError, match=f"^the SARIF file's folder {re.escape(str(shared))} is one other users can write "
                                          r"\(mode 777\); give a folder only you can write$"):
        ci.write(shared / "x.sarif", {"runs": []})
    theirs = tmp_path / "theirs"
    theirs.mkdir(mode=0o700)
    real = os.getuid()
    with monkeypatch.context() as patched:
        patched.setattr(ci.os, "getuid", lambda: real + 1)
        with pytest.raises(ci.CiError, match=f"^another user owns the SARIF file's folder {re.escape(str(theirs))}; "
                                              "give a folder you own that only you can write$"):
            ci.write(theirs / "x.sarif", {"runs": []})
    # The bytes ci.write keeps are the ones it kept before write_bytes took the checks.
    out = tmp_path / "ok" / "x.sarif"
    digest = ci.write(out, {"runs": [], "b": 1, "a": "é"})
    assert out.read_bytes() == (json.dumps({"runs": [], "b": 1, "a": "é"}, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    assert digest == hashlib.sha256(out.read_bytes()).hexdigest()


@needs_opa
def test_navigator_appends_nothing_to_the_chain(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    pull(judged(one, "Warning"), judged(two))
    before = audit.read(ENGAGEMENT)
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0 and out.exists(), captured.err
    navigator(tmp_path, capsys, "--at", str(before[-1]["seq"] - 1), name="older.json")
    assert audit.read(ENGAGEMENT) == before


def test_the_attack_id_pattern_equals_the_one_check_repo_enforces():
    source = (ROOT / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    (pattern,) = re.findall(r'^ATTACK_ID = re\.compile\(r"([^"]+)"\)$', source, flags=re.MULTILINE)
    assert defender().ATTACK_ID.pattern == pattern
    for good in ("T1046", "T1595.001"):
        assert defender().ATTACK_ID.fullmatch(good)
    for bad in ("T12", "t1046", "T1046.1", "T1046.0011", " T1046", "T1046\n"):
        assert defender().ATTACK_ID.fullmatch(bad) is None


# --- a call's MITRE ATLAS ids never reach what reads its ATT&CK ids ----------------------------
# A call to a profile that names ATLAS ids carries them as atlas_ids in its `call` entry and run record.
# Everything that reads a call's technique ids reads attack_ids alone: a Joust step (joust.steps, joust.STEP_FIELDS,
# joust._attack_ids), a Joust verdict and its `knight joust show` line (cli._joust_show), the Navigator layer
# (defender._ids) and the activity log (defender.log_rows). These pin that. They pinned behaviour that was already right and passed when written; each is
# shown to bite in the commit message, by the mutant of those readers that makes it fail. Only an ai or mcp profile may
# name ATLAS ids (garak's and mcp-scan's shipped ones do), and a Joust step is an nmap call, so the loaded nmap profile
# gets them here through Profile.atlas.
ATLAS = ("AML.T0051.000", "AML.T0051.001")


def _one_atlas_step(verified, monkeypatch) -> dict:  # noqa: F811 - the fixture's value
    """One committed nmap call whose profile names ATLAS ids, and its Joust step; the call entry is checked to carry
    them, so no pin below passes for want of an ATLAS id to keep out."""
    monkeypatch.setattr(profile.Profile, "atlas", property(lambda self: ATLAS if self.data.get("tool") == "nmap" else ()))
    committed(verified)
    calls = [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert calls[-1]["atlas_ids"] == list(ATLAS) and calls[-1]["attack_ids"] == NMAP_IDS
    (one,) = steps()
    return one


@needs_opa
def test_a_joust_step_of_a_call_with_atlas_ids_names_its_attack_ids_alone(verified, home, docker, clock, monkeypatch):  # noqa: F811
    one = _one_atlas_step(verified, monkeypatch)
    assert one["attack_ids"] == NMAP_IDS
    assert "atlas_ids" not in one and "AML." not in json.dumps(one)


@needs_opa
def test_a_verdict_of_a_call_with_atlas_ids_holds_its_attack_ids_alone(verified, home, docker, clock, monkeypatch):  # noqa: F811
    one = _one_atlas_step(verified, monkeypatch)
    (written,) = pull(judged(one, "Warning"))
    assert written["data"]["attack_ids"] == NMAP_IDS
    assert "atlas_ids" not in written["data"] and "AML." not in json.dumps(written)


@needs_opa
def test_the_joust_show_line_of_a_call_with_atlas_ids_prints_its_attack_ids_alone(verified, home, docker, clock, monkeypatch, capsys):  # noqa: F811
    one = _one_atlas_step(verified, monkeypatch)
    pull(judged(one, "Warning"))
    capsys.readouterr()
    assert cli.main(["joust", "show", ENGAGEMENT]) == 0
    out = capsys.readouterr().out
    assert "T1046, T1595.001" in out and "AML." not in out


@needs_opa
def test_the_layer_of_a_call_with_atlas_ids_holds_its_attack_ids_alone_and_drops_none(verified, home, docker, clock, monkeypatch, tmp_path, capsys):  # noqa: F811
    one = _one_atlas_step(verified, monkeypatch)
    pull(judged(one, "Warning"))
    code, captured, out = navigator(tmp_path, capsys)
    assert code == 0, captured.err
    assert [t["techniqueID"] for t in layer_of(out)["techniques"]] == NMAP_IDS
    assert "AML." not in out.read_text(encoding="utf-8")
    # An ATLAS id the reader took in would be counted as an id that is not a technique id; none is.
    assert "2 techniques from 1 steps with a verdict" in captured.out
    assert "and 0 ids that are not technique ids" in captured.out


def test_the_defender_reader_takes_a_call_entrys_attack_ids_alone():
    call = {"kind": "call", "data": {"attack_ids": ["T1046"], "atlas_ids": list(ATLAS)}}
    assert defender()._ids(call) == ({"T1046"}, 0)


@needs_opa
def test_the_activity_log_row_of_a_call_with_atlas_ids_holds_its_attack_ids_alone(verified, home, docker, clock, monkeypatch):  # noqa: F811
    # log_rows is a third reader of a call's technique ids, and none of the pins above held it.
    _one_atlas_step(verified, monkeypatch)
    d = defender()
    entries = audit.entries(ENGAGEMENT)
    built = d.log_rows(entries, d.head(entries))
    (row,) = built.rows
    assert row[d.LOG_COLUMNS.index("technique_ids")] == "T1046 T1595.001"
    # An ATLAS id the reader took in would be counted as one left out; none is.
    assert built.dropped_ids == 0
    assert "AML." not in d.log_csv(built.rows).decode("utf-8")


# --- the per-profile Joust score ----------------------------------------------------
# `knight joust score` reads what the layer reads, through the same checks, for one adversary profile's technique list:
# each listed technique in the list's order with its least detected status or no_verdict, and the count of each status
# over the steps that name a listed technique. Each test below failed before: there was no score and no command.


def score(capsys, *techniques, more=()):
    capsys.readouterr()
    code = cli.main(["joust", "score", ENGAGEMENT, *[w for t in techniques for w in ("--technique", t)], "--json", *more])
    captured = capsys.readouterr()
    return code, json.loads(captured.out) if code == 0 else captured.err


@needs_opa
def test_the_profile_score_groups_step_verdicts_by_technique_and_counts_each_verdict(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    # nmap names T1046 and T1595.001 and is alerted; naabu names T1046 and is invisible.
    pull(judged(one, "Warning"), judged(two))
    code, doc = score(capsys, "T1595.001", "T1046", "T1082")
    assert code == 0, doc
    assert doc["techniques"] == [
        {"technique": "T1595.001", "status": "alerted", "steps": 1, "counts": {"alerted": 1, "logged_silent": 0, "invisible": 0}},
        {"technique": "T1046", "status": "invisible", "steps": 2, "counts": {"alerted": 1, "logged_silent": 0, "invisible": 1}},
        {"technique": "T1082", "status": "no_verdict", "steps": 0, "counts": {"alerted": 0, "logged_silent": 0, "invisible": 0}},
    ]
    assert (doc["listed"], doc["with_verdict"], doc["alerted"]) == (3, 2, 1)
    assert doc["steps"] == 2 and doc["counts"] == {"alerted": 1, "logged_silent": 0, "invisible": 1} and doc["outside"] == 0
    # The same reading as the layer: the same steps counted and the same verdicts and ids dropped.
    d = defender()
    entries = audit.entries(ENGAGEMENT)
    pinned = d.head(entries)
    built, layer = d.score(entries, pinned, ["T1046"]), d.layer(entries, pinned)
    assert (built.dropped_verdicts, built.dropped_ids) == (layer.dropped_verdicts, layer.dropped_ids)
    assert doc["head"] == pinned
    # The printed form: one profile line, then one line per technique in the profile's order.
    capsys.readouterr()
    assert cli.main(["joust", "score", ENGAGEMENT, "--technique", "T1595.001", "--technique", "T1046", "--technique", "T1082"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == (f"profile score at audit chain entry {pinned['seq']}: 2 of 3 techniques have a verdict, 1 alerted; 2 steps "
                        "name a listed technique (1 alerted, 0 logged_silent, 1 invisible); 0 steps with a verdict name none; "
                        "dropped 0 verdicts and 0 ids, as the layer drops them")
    assert [line.split() for line in lines[1:]] == [["T1595.001", "alerted", "1", "alerted"],
                                                   ["T1046", "invisible", "1", "alerted,", "1", "invisible"],
                                                   ["T1082", "no_verdict", "no", "step"]]


@needs_opa
def test_a_step_that_names_no_listed_technique_counts_outside_and_a_technique_matches_by_its_exact_id(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    pull(judged(one, "Warning"), judged(two, "Debug"))
    # T1595 is not met by a step that names T1595.001 alone.
    code, doc = score(capsys, "T1595", "T1082")
    assert code == 0, doc
    assert [row["status"] for row in doc["techniques"]] == ["no_verdict", "no_verdict"]
    assert doc["steps"] == 0 and doc["outside"] == 2 and doc["counts"] == {"alerted": 0, "logged_silent": 0, "invisible": 0}
    # A step that names two listed techniques counts once among the steps, and once under each technique.
    code, doc = score(capsys, "T1046", "T1595.001")
    assert doc["steps"] == 2 and doc["outside"] == 0 and doc["counts"] == {"alerted": 1, "logged_silent": 1, "invisible": 0}
    assert [(row["technique"], row["status"]) for row in doc["techniques"]] == [("T1046", "logged_silent"), ("T1595.001", "alerted")]


@needs_opa
def test_the_score_takes_the_newest_verdict_reads_at_an_older_head_and_appends_nothing(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    first = pull(judged(one))
    pull(judged(one, "Warning"))
    entries = audit.entries(ENGAGEMENT)
    code, doc = score(capsys, "T1046")
    assert doc["techniques"][0]["status"] == "alerted" and doc["counts"] == {"alerted": 1, "logged_silent": 0, "invisible": 0}
    # At the head of the first verdict, the step was invisible; before any verdict, no technique has one.
    code, doc = score(capsys, "T1046", more=("--at", str(first[-1]["seq"])))
    assert code == 0 and doc["techniques"][0]["status"] == "invisible"
    code, doc = score(capsys, "T1046", more=("--at", str(one["call_entry"])))
    assert code == 0 and doc["techniques"][0]["status"] == "no_verdict" and doc["steps"] == 0
    assert audit.entries(ENGAGEMENT) == entries


@needs_opa
def test_the_score_holds_no_host_address_path_engagement_id_or_run_id(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    (one,) = steps()
    pull(judged(one, "Warning"))
    code, doc = score(capsys, "T1046", "T1595.001")
    said = json.dumps(doc)
    for value in (one["target"], one["address"], one["source_address"], one["run_id"], one["call_id"], ENGAGEMENT, str(home)):
        assert value not in said, value


@pytest.mark.parametrize("techniques, words", [
    ([], "the profile lists no technique"),
    (["T1046", "T1046"], "the profile lists one technique twice"),
    (["T1046", "t1082"], "the profile lists an id that is not a technique id"),
    (["T1046", "T1082.1"], "the profile lists an id that is not a technique id"),
    (["T1046", "AML.T0051"], "the profile lists an id that is not a technique id"),
    ([f"T{n:04d}" for n in range(513)], "the profile lists more than 512 techniques"),
])
def test_a_profile_list_that_is_empty_repeated_too_long_or_holds_a_bad_id_is_refused(techniques, words):
    d = defender()
    pinned = {"seq": 0, "hash": "0" * 64}
    with pytest.raises(d.DefenderError, match=re.escape(words)):
        d.score([{"seq": 0, "hash": "0" * 64}], pinned, techniques)


@needs_opa
def test_the_command_refuses_a_bad_technique_id_with_its_fixed_words(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    code, err = score(capsys, "T1046", "nmap -sS")
    assert code == 2 and "refuse: the profile lists an id that is not a technique id" in err and "nmap -sS" not in err


# A verdict the layer drops counts for nothing in the score, in
# neither its counts nor `outside`, and a list of exactly PROFILE_MAX ids is taken.
@needs_opa
def test_a_verdict_the_layer_drops_counts_nowhere_in_the_score_and_both_drop_the_same(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    one, two = two_steps(verified)
    (good, _) = pull(judged(one, "Warning"), judged(two, "Debug"))
    # nmap's newest verdict names a status Knight never writes: its step is dropped whole.
    audit.append(ENGAGEMENT, joust.VERDICT, {**good["data"], "status": "seen", "supersedes": good["seq"]})
    d = defender()
    entries = audit.entries(ENGAGEMENT)
    pinned = d.head(entries)
    built, layer = d.score(entries, pinned, ["T1595.001", "T1046"]), d.layer(entries, pinned)
    assert (built.dropped_verdicts, built.dropped_ids) == (layer.dropped_verdicts, layer.dropped_ids) == (1, 0)
    assert [(row["technique"], row["status"]) for row in built.techniques] == [("T1595.001", "no_verdict"), ("T1046", "logged_silent")]
    assert (built.steps, built.outside, built.counts) == (1, 0, {"alerted": 0, "logged_silent": 1, "invisible": 0})
    # A call entry whose ids are not a list keeps its step, outside every profile, and drops one id, as the layer does.
    import copy

    bent = copy.deepcopy(entries)
    bent[two["call_entry"]]["data"]["attack_ids"] = "T1046"
    built, layer = d.score(bent, pinned, ["T1046"]), d.layer(bent, pinned)
    assert (built.dropped_verdicts, built.dropped_ids) == (layer.dropped_verdicts, layer.dropped_ids) == (1, 1)
    assert (built.steps, built.outside, built.techniques[0]["status"]) == (0, 1, "no_verdict")


def test_a_profile_of_exactly_the_most_ids_is_taken():
    d = defender()
    listed = [f"T{n:04d}" for n in range(d.PROFILE_MAX)]
    built = d.score([{"seq": 0, "hash": "0" * 64}], {"seq": 0, "hash": "0" * 64}, listed)
    assert d.PROFILE_MAX == 512 and [row["technique"] for row in built.techniques] == listed
    assert all(row["status"] == "no_verdict" for row in built.techniques)


# The blocking mutation run on defender.py left one survivor: Score made a plain dataclass. A score is
# a read of one head, so no caller may change a field of it after `score` returns.
def test_a_score_is_frozen_once_built():
    import dataclasses

    d = defender()
    built = d.score([{"seq": 0, "hash": "0" * 64}], {"seq": 0, "hash": "0" * 64}, ["T1046"])
    with pytest.raises(dataclasses.FrozenInstanceError):
        built.steps = 1  # type: ignore[misc]
    assert built.steps == 0


# --- the score by the actor a plan recorded -----------------------------------------
# `knight joust score --actor <id>` takes its technique list from the engagement's own chain, where each plan entry holds
# the actor it planned (inputs.emulation.actor: id, file hash and steps), and never from the actor file, which may have
# changed since. The score also counts the steps of each lane. Each test below failed before: there was no --actor,
# no recorded_actor and no lane count.
ACTOR, ACTOR_SHA = "fixture-discovery", "a" * 64


def actor_step(technique, lane="scout", tool="nmap"):
    return {"technique": technique, "lane": lane, "tool": tool, "prediction": "alerted"}


def actor_node(*steps, actor_id=ACTOR, sha256=ACTOR_SHA):
    return {"id": actor_id, "sha256": sha256, "steps": list(steps)}


PLAN_SHA = "c" * 64


def planned(node, sha256=PLAN_SHA):
    """A plan entry that holds its hash and an actor where decision.record_plan writes them; test_plan.py's score test reads a real one."""
    return audit.append(ENGAGEMENT, "plan", {"sha256": sha256, "inputs": {"emulation": {"actor": node, "allowlist": []}}})


def of_plan(monkeypatch, *steps, ref=None):
    """Read the chain with each of `steps`' call entries naming the plan `ref`, as run.execute writes one for a planned call
    (test_decision.py and test_run.py hold those real entries to this shape)."""
    import copy

    real, ref = cli._verified_chain, {"sha256": PLAN_SHA, "rank": 1, "entry": 1} if ref is None else ref

    def chain(engagement):
        entries = copy.deepcopy(real(engagement))
        for step in steps:
            entries[step["call_entry"]]["data"]["plan"] = ref
        return entries
    monkeypatch.setattr(cli, "_verified_chain", chain)


def score_actor(capsys, *more, actor_id=ACTOR):
    capsys.readouterr()
    code = cli.main(["joust", "score", ENGAGEMENT, "--actor", actor_id, *more])
    captured = capsys.readouterr()
    return code, captured.out if code == 0 else captured.err


@needs_opa
def test_score_by_actor_equals_score_by_its_recorded_technique_list(verified, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    one, two = two_steps(verified)
    of_plan(monkeypatch, one, two)
    pull(judged(one, "Warning"), judged(two))
    # A technique two steps name is listed once, at its first step, and a lane likewise.
    planned(actor_node(actor_step("T1046"), actor_step("T1082", "emulate", "invoke-atomic"), actor_step("T1046"), actor_step("T1595.001")))
    entries = audit.entries(ENGAGEMENT)
    code, out = score_actor(capsys, "--json")
    assert code == 0, out
    by_actor = json.loads(out)
    assert by_actor.pop("actor") == {"id": ACTOR, "sha256": ACTOR_SHA, "lanes": ["scout", "emulate"], "not_run": [], "named": 3}
    code, by_list = score(capsys, "T1046", "T1082", "T1595.001")
    assert code == 0 and by_actor == by_list and by_list["counts"] == {"alerted": 1, "logged_silent": 0, "invisible": 1}
    # A read, as the score by a list is.
    assert audit.entries(ENGAGEMENT) == entries


@needs_opa
def test_the_score_counts_each_lane_the_profile_touched(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    import copy

    one, two = two_steps(verified)
    pull(judged(one, "Warning"), judged(two))
    planned(actor_node(actor_step("T1595.001"), actor_step("T1082", "emulate", "invoke-atomic"), actor_step("T1046")))
    d = defender()
    entries = audit.entries(ENGAGEMENT)
    pinned = d.head(entries)
    both = {"lane": "scout", "steps": 2, "counts": {"alerted": 1, "logged_silent": 0, "invisible": 1}}
    assert d.score(entries, pinned, ["T1046"]).lanes == [both]
    # A step that names no listed technique counts in no lane.
    assert d.score(entries, pinned, ["T1082"]).lanes == []
    # The lane is the step's own call entry's, one row a lane, by name; a lane that is no lane name keeps its step.
    bent = copy.deepcopy(entries)
    bent[two["call_entry"]]["data"]["lane"] = "infra"
    assert d.score(bent, pinned, ["T1046"]).lanes == [
        {"lane": "infra", "steps": 1, "counts": {"alerted": 0, "logged_silent": 0, "invisible": 1}},
        {"lane": "scout", "steps": 1, "counts": {"alerted": 1, "logged_silent": 0, "invisible": 0}}]
    for value in ("https://evil.test/", 7, None):
        bent[two["call_entry"]]["data"]["lane"] = value
        assert [(row["lane"], row["steps"]) for row in d.score(bent, pinned, ["T1046"]).lanes] == [("(no lane)", 1), ("scout", 1)]
    # Printed: the profile and the plan's file hash first, then the lanes in the profile's order, one with no step said so.
    actor = d.recorded_actor(entries, pinned, ACTOR)
    lines = d.score_lines(d.score(entries, pinned, list(actor.techniques)), actor)
    assert lines[0] == f"adversary profile {ACTOR}, as this engagement's plan recorded it, file SHA-256 {ACTOR_SHA}"
    assert lines[1].startswith(f"profile score at audit chain entry {pinned['seq']}: 2 of 3 techniques have a verdict")
    assert [line.split() for line in lines[5:7]] == [["lane", "scout", "1", "alerted,", "1", "invisible"], ["lane", "emulate", "no", "step"]]
    # A step in a lane the profile does not name still counts, after the profile's own, and its line says so.
    bent[two["call_entry"]]["data"]["lane"] = "infra"
    lines = d.score_lines(d.score(bent, pinned, list(actor.techniques)), actor)
    assert [line.split()[:2] for line in lines[5:8]] == [["lane", "scout"], ["lane", "emulate"], ["lane", "infra"]]
    assert lines[7].endswith("1 invisible; the profile names no step in this lane")


@needs_opa
def test_imported_steps_are_named_apart_or_said_unscored(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    planned(actor_node(actor_step("T1046")))
    code, out = score_actor(capsys)
    assert code == 0 and out.splitlines()[-1] == "  steps imported from another tool's run are not scored"
    code, out = score_actor(capsys, "--json")
    assert code == 0 and json.loads(out)["imported_steps"] == "not_scored"


# A step Caldera ran and Knight imported is scored `derived`, as Caldera reports it, in counts of its
# own that no verdict is made of. Failed before: the score said that it scored none, whatever was imported.
OPERATION = "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"


def an_import(techniques, *, target="caldera.lab.test", operation=OPERATION, status="done", **over):
    """An import's call entry in the shape run.imported_steps writes (tests/test_run_signin.py holds a real one to it)."""
    rows = [{"technique": t, "steps": n, "succeeded": ok} for t, n, ok in techniques]
    held = {"operation": operation, "basis": "derived", "steps": sum(n for _t, n, _ok in techniques), "unnamed": 0, "left_out": 0, "techniques": rows} | over
    return {"kind": "call", "data": {"lane": "emulate", "tool": "caldera-import", "target": target, "status": status, "imported": held}}


def score_of(entries, techniques):
    entries = [{**e, "seq": n, "hash": f"{n:064x}"} for n, e in enumerate(entries)]
    d = defender()
    return d.score(entries, d.head(entries), techniques)


def test_an_imported_step_is_scored_derived_and_never_becomes_a_verdict():
    d = defender()
    built = score_of([an_import([("T1033", 2, 1), ("T1082", 1, 1), ("T1003.001", 1, 0)])], ["T1033", "T1082", "T1046"])
    doc = d.score_document(built)
    assert doc["imported"] == {"basis": "derived", "operations": 1, "steps": 4, "outside": 1, "unnamed": 0, "left_out": 0, "unread": 0, "techniques": [
        {"technique": "T1033", "steps": 2, "succeeded": 1}, {"technique": "T1082", "steps": 1, "succeeded": 1}]}
    assert doc["imported_steps"] == "derived"
    assert (doc["with_verdict"], doc["alerted"], doc["steps"], doc["outside"], doc["lanes"]) == (0, 0, 0, 0, [])
    assert [row["status"] for row in doc["techniques"]] == ["no_verdict"] * 3
    lines = d.score_lines(built)
    assert lines[-3] == f"  derived: Caldera reports 4 steps in 1 operation, and 2 of the 3 techniques above are among them. {d.DERIVED_WORDS}"
    assert [line.split() for line in lines[-2:]] == [["T1033", "derived", "2", "steps", "Caldera", "reports,", "1", "of", "them", "a", "success"],
                                                    ["T1082", "derived", "1", "step", "Caldera", "reports,", "1", "of", "them", "a", "success"]]


def test_an_operation_imported_twice_counts_once_by_its_newest_import():
    first, again = an_import([("T1033", 1, 0)]), an_import([("T1033", 1, 1)])
    assert score_of([first, again], ["T1033"]).imported["techniques"] == [{"technique": "T1033", "steps": 1, "succeeded": 1}]
    # A newer import that failed takes nothing away, and another server's operation is another one.
    built = score_of([first, {**again, "data": {**again["data"], "status": "failed"}}, an_import([("T1033", 5, 5)], target="other.lab.test")], ["T1033"])
    assert (built.imported["operations"], built.imported["techniques"]) == (2, [{"technique": "T1033", "steps": 6, "succeeded": 5}])


def test_a_listed_technique_a_server_pushed_off_the_end_of_its_import_is_said_to_be_possible():
    # An entry keeps 512 techniques in the order of their ids, and the server picks the ids. Failed before: the
    # score said nothing of the rest, so a listed technique could go missing in silence.
    from knight import run

    call = {"lane": "emulate", "tool": "caldera-import", "inputs": {"operation": OPERATION}}
    held = run.imported_steps(call, [{"technique": t, "status": 0} for t in [*(f"T{1000 + n}" for n in range(run.IMPORTED_MAX)), "T9999", None]])
    entry = an_import([])
    entry["data"]["imported"] = held
    built = score_of([entry], ["T9999"])
    assert (built.imported["left_out"], built.imported["unnamed"], built.imported["techniques"]) == (1, 1, [])
    assert defender().score_lines(built)[-1] == ("  not told apart: 1 technique past the 512 an import's entry names, and 1 step with no technique id, so a listed "
                                                 "technique may be among them")


@pytest.mark.parametrize("over", [{"techniques": [{"technique": "<b>", "steps": 1, "succeeded": 1}]}, {"techniques": [{"technique": "T1033", "steps": True, "succeeded": 1}]},
                                  {"techniques": [{"technique": "T1033", "steps": 1, "succeeded": 2}]}, {"techniques": "T1033"}, {"steps": -1}, {"basis": "observed"}, {"left_out": None}, {"unnamed": -1}, {"unnamed": 1},
                                  {"techniques": [{"technique": "T1033", "steps": 1, "succeeded": 1}] * 2}])
def test_an_import_off_its_form_is_counted_unread_and_none_of_it_prints(over):
    entry = an_import([("T1033", 1, 1)])
    assert score_of([entry], ["T1033"]).imported["unread"] == 0
    entry["data"]["imported"].update(over)
    built = score_of([entry], ["T1033"])
    assert built.imported == {"basis": "derived", "operations": 0, "steps": 0, "outside": 0, "unnamed": 0, "left_out": 0, "unread": 1, "techniques": []}
    assert defender().score_lines(built)[-1] == "  1 import holds counts Knight does not write, so nothing is said of its steps"


# The profile's score is of its own plan's calls. Failed before:
# any call that named a listed technique counted, one run by hand or for another plan among them.
@needs_opa
@pytest.mark.parametrize("ref", [None, {"sha256": "d" * 64, "rank": 1, "entry": 1}, {"sha256": 7, "rank": 1}, "c" * 64])
def test_a_call_run_by_hand_or_for_another_plan_does_not_count_for_the_profile(verified, home, docker, clock, tmp_path, capsys, monkeypatch, ref):  # noqa: F811
    one, two = two_steps(verified)
    pull(judged(one, "Warning"), judged(two))
    planned(actor_node(actor_step("T1046")))
    # The first step is the plan's and was seen. The second names the same technique and was not, and is no step of the plan.
    of_plan(monkeypatch, one)
    if ref is not None:
        of_plan(monkeypatch, two, ref=ref)
    code, out = score_actor(capsys, "--json")
    assert code == 0, out
    doc = json.loads(out)
    assert (doc["steps"], doc["elsewhere"], doc["counts"]) == (1, 1, {"alerted": 1, "logged_silent": 0, "invisible": 0})
    assert [(row["technique"], row["status"], row["steps"]) for row in doc["techniques"]] == [("T1046", "alerted", 1)]
    assert [(row["lane"], row["steps"]) for row in doc["lanes"]] == [("scout", 1)]
    code, out = score_actor(capsys)
    assert out.splitlines()[-2] == "  1 steps with a verdict that name a listed technique are of no plan of this profile, so they are not counted"
    # A list of techniques is no profile's run, so it counts every step that names one, as before.
    code, by_list = score(capsys, "T1046")
    assert code == 0 and (by_list["steps"], by_list["elsewhere"]) == (2, 0)


@needs_opa
def test_a_call_by_hand_with_no_verdict_is_in_no_count_and_the_line_says_what_it_counts(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    # The line spoke of every step that names a listed technique, and one with no verdict yet was not in its number.
    one, _unjudged = two_steps(verified)
    pull(judged(one, "Warning"))
    planned(actor_node(actor_step("T1046")))
    code, out = score_actor(capsys, "--json")
    assert code == 0 and (json.loads(out)["steps"], json.loads(out)["elsewhere"]) == (0, 1), out
    assert score_actor(capsys)[1].splitlines()[-2].startswith("  1 steps with a verdict that name a listed technique ")


def test_the_help_of_actor_says_whose_calls_count(capsys):
    with pytest.raises(SystemExit):
        cli.main(["joust", "score", "--help"])
    assert "counting only the calls of the plans that recorded it" in " ".join(capsys.readouterr().out.split())


def test_a_profile_planned_twice_counts_the_calls_of_both_plans():
    d = defender()
    chain = _chain_of(actor_node(actor_step("T1046")), actor_node(actor_step("T1046")), actor_node(actor_step("T1046"), actor_id="another-actor"))
    for entry, sha in zip(chain, ("c" * 64, "d" * 64, "e" * 64), strict=True):
        entry["data"]["sha256"] = sha
    assert d.recorded_actor(chain, d.head(chain), ACTOR).plans == ("c" * 64, "d" * 64)
    # A plan entry that holds no hash of its form names no plan, so no call is counted by it.
    chain[1]["data"]["sha256"] = "D" * 64
    assert d.recorded_actor(chain, d.head(chain), ACTOR).plans == ("c" * 64,)


@needs_opa
def test_a_not_run_technique_scores_as_not_tested_never_as_missed(verified, home, docker, clock, tmp_path, capsys, monkeypatch):  # noqa: F811
    (one, two) = two_steps(verified)
    of_plan(monkeypatch, one, two)
    pull(judged(one, "Warning"), judged(two))
    planned(actor_node(actor_step("T1046")) | {"not_run": [{"technique": "T1486", "reason": "impact", "prediction": "alerted"}]})
    code, out = score_actor(capsys, "--json")
    assert code == 0, out
    doc = json.loads(out)
    # In no count: a technique Knight refuses to run is no gap in what the defender saw.
    assert [row["technique"] for row in doc["techniques"]] == ["T1046"] and (doc["listed"], doc["with_verdict"]) == (1, 1)
    assert doc["actor"]["not_run"] == [{"technique": "T1486", "reason": "impact"}]
    # The profile names both, and the score says so: without it a reader sees "1 of 1" and takes the profile for covered.
    assert doc["actor"]["named"] == 2
    code, out = score_actor(capsys)
    lines = out.splitlines()
    assert lines[3] == "  T1486      not_run       it would harm the host, its data, its service or its owner"
    assert "no_verdict" not in out and "1 of 1 techniques have a verdict" in lines[1]
    assert lines[-3] == "  with a verdict: 1 of the 2 techniques the profile names; 0 have none and 1 are never run"


def test_the_score_adds_up_every_technique_the_profile_names_each_once():
    # Failed before: the listed techniques and the never run ones were two counts that nothing added up.
    d = defender()
    chain = _chain_of(actor_node(actor_step("T1046"), actor_step("T1082"), actor_step("T1046"), actor_step("T1486"))
                      | {"not_run": [{"technique": t, "reason": "impact", "prediction": "alerted"} for t in ("T1486", "T1490", "T1490")]})
    actor = d.recorded_actor(chain, d.head(chain), ACTOR)
    built = d.score(chain, d.head(chain), list(actor.techniques), actor.plans)
    # T1486 is a step and never run too, and T1490 is listed twice: four techniques, and the three parts add up to them.
    assert d.score_document(built, actor)["actor"]["named"] == 4
    assert d.score_lines(built, actor)[-3] == "  with a verdict: 0 of the 4 techniques the profile names; 3 have none and 1 are never run"


@needs_opa
def test_score_by_actor_refuses_an_engagement_with_no_plan_of_it_or_two_with_different_hashes(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    none, two = "refuse: no plan of this engagement recorded that actor", "refuse: this engagement's plans recorded that actor in two forms"
    committed(verified)
    code, err = score_actor(capsys)
    assert code == 2 and none in err
    planned(actor_node(actor_step("T1046"), actor_id="another-actor"))
    code, err = score_actor(capsys)
    assert code == 2 and none in err and "another-actor" not in err
    planned(actor_node(actor_step("T1046")))
    # A second plan of the same file is the same profile.
    before = planned(actor_node(actor_step("T1046")))
    assert score_actor(capsys)[0] == 0
    planned(actor_node(actor_step("T1046"), sha256="b" * 64))
    code, err = score_actor(capsys)
    assert code == 2 and two in err
    # At the head before the second file's plan there is one profile, so the score is given there.
    code, out = score_actor(capsys, "--at", str(before["seq"]))
    assert code == 0 and ACTOR_SHA in out


def _chain_of(*nodes):
    return [{"seq": n, "hash": "0" * 64, "kind": "plan", "data": {"inputs": {"emulation": {"actor": node}}}} for n, node in enumerate(nodes)]


def test_one_file_hash_with_two_step_lists_is_refused_too():
    d = defender()
    chain = _chain_of(actor_node(actor_step("T1046")), actor_node(actor_step("T1082")))
    with pytest.raises(d.DefenderError, match="in two forms"):
        d.recorded_actor(chain, d.head(chain), ACTOR)
    assert d.recorded_actor(chain, d.head(chain, 0), ACTOR).techniques == ("T1046",)


@pytest.mark.parametrize("node", [
    {"id": ACTOR, "steps": [actor_step("T1046")]},
    actor_node(actor_step("T1046"), sha256="A" * 64),
    actor_node(actor_step("T1046"), sha256=7),
    actor_node(),
    {"id": ACTOR, "sha256": ACTOR_SHA, "steps": "T1046"},
    actor_node("T1046"),
    actor_node(actor_step("nmap -sS")),
    actor_node(actor_step(7)),
    actor_node(actor_step("T1046", lane="Scout; rm")),
    actor_node(actor_step("T1046", lane=None)),
    actor_node(actor_step("T1046"), {"technique": "T1082"}),
    actor_node(actor_step("T1046")) | {"not_run": "T1486"},
    actor_node(actor_step("T1046")) | {"not_run": ["T1486"]},
    actor_node(actor_step("T1046")) | {"not_run": [{"technique": "T1486", "reason": "https://evil.test/"}]},
    actor_node(actor_step("T1046")) | {"not_run": [{"technique": "T1486", "reason": ["impact"]}]},
    actor_node(actor_step("T1046")) | {"not_run": [{"technique": "encrypt", "reason": "impact"}]},
])
def test_a_recorded_actor_out_of_its_form_is_refused_in_fixed_words(node):
    d = defender()
    chain = _chain_of(node)
    with pytest.raises(d.DefenderError) as refused:
        d.recorded_actor(chain, d.head(chain), ACTOR)
    assert str(refused.value) == "the actor this engagement's plan recorded is not a file hash, steps that each name a technique and a lane, and techniques not run with a reason Knight knows"


@pytest.mark.parametrize("entry", [
    {"kind": "plan", "data": None}, {"kind": "plan", "data": {"inputs": None}}, {"kind": "plan", "data": {"inputs": {"emulation": []}}},
    {"kind": "plan", "data": {"inputs": {"emulation": {"actor": ACTOR}}}},
    {"kind": "call", "data": {"inputs": {"emulation": {"actor": actor_node(actor_step("T1046"))}}}},
])
def test_an_entry_that_holds_no_planned_actor_is_passed_over(entry):
    d = defender()
    chain = [{"seq": 0, "hash": "0" * 64, **entry}]
    with pytest.raises(d.DefenderError, match="no plan of this engagement recorded that actor"):
        d.recorded_actor(chain, d.head(chain), ACTOR)


@needs_opa
def test_the_command_takes_an_actor_or_techniques_and_one_of_them(verified, home, docker, clock, tmp_path, capsys):  # noqa: F811
    committed(verified)
    code, err = score_actor(capsys, actor_id="../actors/x")
    assert code == 2 and "refuse: an actor id is a lower-case letter" in err and "../actors" not in err
    for argv, words in ((["--actor", ACTOR, "--technique", "T1046"], "not allowed with argument"), ([], "one of the arguments --technique --actor is required")):
        capsys.readouterr()
        with pytest.raises(SystemExit) as done:
            cli.main(["joust", "score", ENGAGEMENT, *argv])
        assert done.value.code == 2 and words in capsys.readouterr().err


# The lab's port 22 rule fires when the emulate host accepts the
# step's SSH connection, so an emulate step there reads `alerted` whatever its technique did. The score's paragraph in
# docs/joust.md, its --help text and the known-gaps.md row of the lab's Falco each say so in one sentence.
EMULATE_ALERTED = ("In the bundled lab an emulate step's alerted shows its SSH connection was seen, never that its "
                   "technique was detected.")


def test_the_score_says_where_an_emulate_steps_alerted_means_only_a_connection_seen(capsys, monkeypatch):
    def flat(text: str) -> str:
        return " ".join(text.replace("`", "").split())

    docs = (ROOT / "docs" / "joust.md").read_text(encoding="utf-8")
    paragraph = docs.split("## A profile's score", 1)[1].split("\n## ", 1)[0]
    assert EMULATE_ALERTED in flat(paragraph)
    row = next(line for line in (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| The lab's Falco sees only connections accepted on the ports its rules name |"))
    assert EMULATE_ALERTED in flat(row)
    monkeypatch.setenv("COLUMNS", "200")
    with pytest.raises(SystemExit) as done:
        cli.main(["joust", "score", "--help"])
    assert done.value.code == 0 and EMULATE_ALERTED in flat(capsys.readouterr().out)
