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
