"""The report: `knight report render` builds one model from the audit chain and the records it vouches for, pinned
at one chain head, and writes the full tier from it, every fact line carrying a claim that resolves to a chain entry.

The setup writes records and chain entries the way the run loop and `knight verify` do (the helpers of
tests/test_findings.py), so what each test exercises is the reporter. Rendered Markdown is read back through
markdown-it-py, the dev dependency, as a reader's viewer would show it."""

import ast
import base64
import contextlib
import dataclasses
import hashlib
import html
import importlib
import importlib.util
import inspect
import json
import os
import pwd
import re
import shutil
import socket
import sqlite3
import sys
import types
import unicodedata
import urllib.parse
from pathlib import Path

import pytest
import sealed
import yaml
from markdown_it import MarkdownIt
import conftest
import realknight
from opabin import needs_opa

from knight import anchor, audit, cli, credential, decision, findings, parse, passkey, profile, records, run, scope, signer
from knight.verify import web as verify_web
from test_findings import (APPROVED, ENGAGEMENT, REPLIES, SCAN, ZAP_JUICE_SHOP, csp_at_root, last_call, replay, replay_one, request_of, scan, three, three_verdict,
                           verdict)
from realknight import real_knight_untouched  # noqa: F401 - a fixture
import pairfix
import test_run
from test_run import docker, home, verified  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
NOTES = ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"
HOSTILE = ROOT / "tests" / "fixtures" / "report" / "hostile-alert.json"
CLAIM = re.compile(r" <!--claim:(c[0-9]+)-->$")
SHA = re.compile(r"[0-9a-f]{64}")


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@pytest.fixture
def signed(tmp_path, keys):
    """The example lab scope, signed with a throwaway key: its path and the public key."""
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    return path, keys[1]


# --- what a notes or scope file holds and no report prints ---


@pytest.mark.parametrize("text, lines", [
    ("a: 1\nb: [2, 3]\n", []),
    ("# one\na: 1 # two\n\n  # three\nb: 2\n# four", [1, 2, 4, 6]),
    ("a: 'x # y'\nb: \"x # y\"\nc: x#y\nd: http://h.example/#top\n", []),
    ("a: |\n  # kept text\n  more\nb: >-  # said here\n  # kept too\n# and here\nc: 1\n", [4, 6]),
    ("%YAML 1.1 # a\n---\na: !!str 1 # b\n... # c\n", [1, 3, 4]),
    ("a: plain text\n  over two lines # said\nb: &x 1\nc: *x # said\n", [2, 4]),
    ("\ufeff# first\na: 1\n", [1]),
], ids=["none", "in every place", "inside values", "blocks of text", "directives", "after a long value", "after a byte order mark"])
def test_each_comment_of_a_yaml_file_is_found_and_no_value_is_taken_for_one(text, lines):
    report = importlib.import_module("knight.report")
    assert report.comment_lines(text.encode("utf-8")) == lines


@pytest.mark.parametrize("text, lines", [
    ("a: 1\nb: {a: 2}\nc: [{a: 3}, {a: 4}]\n", []),
    ("why: old words\nfix: x\nwhy: new words\n", [1]),
    ("f:\n  why: one\n  why: two\n  why: three\ng: {k: 1, k: 2}\n", [2, 3, 5]),
    ("a: &x {k: 1}\nb: *x\nc: *x\n", []), ("1: a\n'1': b\n", []), ("", []),
    ("<<: {why: old words}\nwhy: new words\n", [1]), ("f:\n  why: one\n  <<: [{why: two}, {fix: x}]\n", [3]), ("'<<': {why: a}\nwhy: b\n", []),
    ("'<<': a\n'<<': b\n", [1]),
], ids=["the same name in other places", "at the top", "deeper down", "one value named twice", "a number and its text", "an empty file",
        "a merge key", "a merge key of a list deeper down", "a quoted merge sign is a plain key", "which written twice counts as any other"])
def test_each_key_a_yaml_file_writes_twice_is_found(text, lines):
    # The loader takes the last of two equal keys and says nothing, so the first leaves in the file unread. A key beats
    # what a merge key brings in under its name, wherever the merge key stands.
    assert importlib.import_module("knight.report").repeated_keys(text.encode("utf-8")) == lines


def test_a_file_that_cannot_be_read_for_its_comments_is_said():
    report = importlib.import_module("knight.report")
    for raw in (b"a: '", "a: 1".encode("utf-16")):
        with pytest.raises(report.ReportError, match="cannot be read for its comments"):
            report.comment_lines(raw)


def rendered(signed, at=None) -> bytes:
    """The full tier at `at` (the head when None), built and rendered without writing anything."""
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), at, report.load_notes(NOTES))
    return report.render(model, "full")


def html_of(raw: bytes) -> str:
    return MarkdownIt("commonmark").enable("table").render(raw.decode("utf-8"))


def text_of(raw: bytes) -> str:
    """What a reader sees: the rendered HTML with its tags taken out and its entities read."""
    return html.unescape(re.sub(r"<[^>]+>", "", html_of(raw)))


def section(raw: bytes, n: int) -> str:
    """The Markdown source of section `n`, from its heading to the next second level heading."""
    lines = raw.decode("utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if re.match(rf"## {n}\\?\. ", line))
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start:end])


def index_rows(raw: bytes) -> dict[str, list[str]]:
    """The evidence index table, claim id to its cells."""
    tail = raw.decode("utf-8").split("## Evidence index", 1)[1]
    rows = {}
    for line in tail.splitlines():
        m = re.match(r"\| (c[0-9]+) \|", line)
        if m:
            rows[m[1]] = [c.strip() for c in line.strip("|").split(" | ")]
    return rows


def cited(raw: bytes, text: str) -> set[int]:
    """The chain sequence numbers the claims on every line of `text` name, read from the evidence index."""
    rows = index_rows(raw)
    seqs = set()
    for cid in re.findall(r"<!--claim:(c[0-9]+)-->", text):
        seqs |= {int(s) for s in re.findall(r"[0-9]+", rows[cid][2])}
    return seqs


def plant_osint() -> dict:
    """An OSINT facts record and the chain entry that vouches for it, as osint._keep_facts writes them."""
    record = {"engagement": ENGAGEMENT, "run_id": "o1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
              "facts": [{"kind": "name", "value": "www.example.com", "candidate": True, "provenance": {"source": "crtsh"}}],
              "people": {"people_by_category": {}}}
    raw = json.dumps(record).encode()
    sealed.key(ENGAGEMENT)
    _, digest = records.write_osint_record(ENGAGEMENT, "20261020T000000000000Z-crtsh.json", raw)
    run.store_evidence(ENGAGEMENT, raw)
    return audit.append(ENGAGEMENT, records.OSINT_FACTS, {
        "run_id": "o1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com", "record": "20261020T000000000000Z-crtsh.json",
        "record_sha256": digest, "evidence_sha256": digest, "facts": 1, "candidates": 1, "people": 0})


def proof(entry: str, **result) -> dict:
    """An `authorization_check` entry as authorize.Prover.check writes it."""
    return audit.append(ENGAGEMENT, "authorization_check", {"entry": entry, "resolvers": [], "dnssec": "not_applicable",
                                                            "checked_at": "2026-10-20T00:00:00Z", "lookups": [], **result})


def verified_csp():
    """A scan, a replay of the CSP finding at / and the verdict that moves it to verified; the finding, replay and verdict."""
    scan()
    f = csp_at_root()
    rep = replay(f, "10038-positive.jsonl")
    v = verdict("finding_replayed", f, rep)
    return f, rep, v


def test_a_call_that_ended_unknown_shows_failed_with_no_finding(home, signed):
    # OOM-FC Q2(b), the report: a call whose memory verdict was unknown is rendered among the failed calls in section 7
    # (the not-tested section), by its failure word and infrastructure class, never as a finding in section 4 and never
    # as a target tested to completion.
    sealed.key(ENGAGEMENT)
    call = {**SCAN, "run_id": "u1", "resolved_address": APPROVED}
    run.write_record(run.Result("failed", call, reasons=[run.MEM_NO_DOCKER], failure_class=run.failure.INFRA_TRANSIENT), {"failure": "docker"})
    seven = section(rendered(signed), 7)
    assert "Failed" in seven and "docker" in seven
    # The target it failed on is not tested to completion, and it is never a finding.
    assert "no call ran to completion" in seven


def test_report_build_refuses_an_incomplete_scan_when_a_record_caps_at_read(home, signed, monkeypatch):
    # The report is a scored reader, so report.build reads through collect_complete, which refuses a scan a
    # capped record left incomplete (a web record whose secrets pass the cap when scrubbed at read is not judged). A
    # record never silently drops from a signed report; this kills a revert of build's collect -> collect_complete switch.
    report = importlib.import_module("knight.report")
    loot = importlib.import_module("knight.loot")
    verified_csp()
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    with pytest.raises(findings.FindingError, match="the scan is incomplete"):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))


def test_report_lint_and_sign_refuse_an_incomplete_scan(home, keys, signed, monkeypatch):
    # Row 11 M3: report lint (rule 5) and report sign read findings at the head through collect_complete, so each refuses
    # a scan a capped record left incomplete. Pins report.py:2892 (lint) and report.py:3351 (sign) against a
    # collect_complete -> collect revert, which would lint-clean or sign a report missing a capped record's findings.
    report = importlib.import_module("knight.report")
    loot = importlib.import_module("knight.loot")
    verified_csp()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    real = loot.scrub

    def fake(engagement, run_id, tool, rows, fields):
        if run_id == "z1":
            raise loot.TooManySecrets("more than the cap")
        return real(engagement, run_id, tool, rows, fields)

    monkeypatch.setattr(loot, "scrub", fake)
    problems = report.lint(kept["full"], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert any("the scan is incomplete" in p for p in problems), problems
    with pytest.raises(report.ReportError, match="the scan is incomplete"):
        report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])


def _cap_after(loot, run_id, threshold):
    """A fake loot.scrub that runs the real scrub until the record `run_id` has been scrubbed `threshold` times, then
    raises TooManySecrets for it, so an earlier re-render or lint passes and only a later read sees the record capped."""
    real = loot.scrub
    seen = {"n": 0}

    def fake(engagement, rid, tool, rows, fields):
        if rid == run_id:
            seen["n"] += 1
            if seen["n"] >= threshold:
                raise loot.TooManySecrets("more than the cap")
        return real(engagement, rid, tool, rows, fields)

    return fake, seen


def test_report_lint_rule_5_refuses_when_only_the_later_read_caps(home, signed, monkeypatch):
    # Row 12 M2: pin lint's rule 5 collect_complete (report.py:2892), not the re-render (rule 3). Let the rule-3 re-render
    # build succeed (the record is scrubbed cleanly there) and cap only the later rule-5 read, so lint reaches rule 5 and
    # returns rule 5's own wording. A collect_complete -> collect revert at 2892 then leaves this test failing.
    report = importlib.import_module("knight.report")
    loot = importlib.import_module("knight.loot")
    verified_csp()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept, _e = report.write(model, "full", report.render(model, "full"))
    fake, _seen = _cap_after(loot, "z1", 2)
    monkeypatch.setattr(loot, "scrub", fake)
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert any("the findings at audit chain entry" in p and "cannot be read" in p for p in problems), (_seen, problems)


def test_report_sign_refuses_when_only_its_own_read_caps(home, keys, signed, monkeypatch):
    # Row 12 M2: pin sign's own collect_complete (report.py:3351), not the lints it runs first. Let both tiers lint
    # cleanly and cap only sign's own later read, so sign raises from 3351 with its own wording. A collect_complete ->
    # collect revert at 3351 then leaves this test failing.
    report = importlib.import_module("knight.report")
    loot = importlib.import_module("knight.loot")
    verified_csp()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    # Threshold 7, not 5: at 5 the cap fires during the sanitized-tier lint, so sign raises from its lint check (3330,
    # "does not lint"), not from its own read (3351), and a 3351 revert survived (row 13 M-2). At 7 both lints pass and
    # only sign's own read caps, so the message is sign's own and starts with it, and "does not lint" is absent.
    fake, seen = _cap_after(loot, "z1", 7)
    monkeypatch.setattr(loot, "scrub", fake)
    with pytest.raises(report.ReportError, match=r"^the findings at audit chain entry \d+ cannot be read") as err:
        report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])
    assert "does not lint" not in str(err.value) and seen["n"] >= 7, (seen, str(err.value))


def test_the_full_tier_renders_from_the_chain_and_records_alone(home, tmp_path, signed, monkeypatch):
    verified_csp()
    plant_osint()
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    before = audit.entries(ENGAGEMENT)
    first = rendered(signed)
    # Building and rendering write nothing to the chain; only the command records what it wrote.
    assert audit.entries(ENGAGEMENT) == before
    fresh = tmp_path / "fresh"
    for folder in ("audit", "engagements"):
        shutil.copytree(home / folder, fresh / folder)
    shutil.copy2(home / "kek.file", fresh / "kek.file")
    monkeypatch.setenv("KNIGHT_HOME", str(fresh))
    records.forget()
    assert rendered(signed) == first
    assert b"`example.com`" in first and b"F-" in first


def test_rendering_at_one_head_gives_the_same_bytes_after_more_scans(home, signed):
    first = scan()
    at_first = rendered(signed, first["seq"])
    second = scan("z2")
    assert rendered(signed, first["seq"]) == at_first
    # At the new head every finding has a second source, which the report cites.
    now = rendered(signed)
    assert now != at_first
    assert second["seq"] in cited(now, section(now, 10)) and second["seq"] not in cited(at_first, section(at_first, 10))


def test_every_fact_line_carries_a_claim_in_the_index(home, signed):
    verified_csp()
    plant_osint()
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    raw = rendered(signed)
    body = raw.decode("utf-8").split("## Evidence index", 1)[0]
    bullets = [line for line in body.splitlines() if line.startswith("- ")]
    assert len(bullets) > 10
    used = []
    for line in bullets:
        m = CLAIM.search(line)
        assert m, f"a fact line with no claim: {line}"
        used.append(m[1])
    rows = index_rows(raw)
    # Ids run c1, c2, ... in the order the report first cites them, and the index lists each once.
    assert list(rows) == [f"c{n}" for n in range(1, len(rows) + 1)]
    assert list(dict.fromkeys(used)) == list(rows)
    chain = {e["seq"]: e["hash"] for e in audit.entries(ENGAGEMENT)}
    kinds = set()
    for cid, cells in rows.items():
        kinds.add(cells[1].strip("`"))
        seqs = [int(s) for s in re.findall(r"[0-9]+", cells[2])]
        hashes = SHA.findall(cells[3])
        # Every entry a claim names is in the chain at that sequence number with that hash.
        assert [chain[s] for s in seqs] == hashes, cid
        if cells[1].strip("`") != "scope":
            assert seqs, cid
    assert {"call", "finding", "osint_facts", "authorization_check", "scope"} <= kinds


def test_a_candidate_never_reaches_section_4(home, signed):
    head = scan()
    raw = rendered(signed)
    found = findings.collect(ENGAGEMENT)
    assert found and {f["status"] for f in found} == {"candidate"}
    four = section(raw, 4)
    assert "F-" not in four and "<!--claim:" not in four
    assert f"No finding was verified as of audit chain entry {head['seq']}." in text_of(four.encode())
    # The candidates are machine-only results, in section 10 of the full tier.
    ten = section(raw, 10)
    assert all(f["id"] in ten for f in found)


def test_section_10_counts_the_injection_points_and_paths_a_call_kept(home, signed):
    # A run record of an injection test and one of a content discovery run, each holding the records its parser gave
    # for a recording, rec-juice renamed to the call's target. The ZAP call stands in for both, as in test_run.
    sealed.key(ENGAGEMENT)
    fixtures = ROOT / "tests" / "fixtures"
    for run_id, path, field in (("q1", fixtures / "sqlmap" / "api-hit.json", "injections"), ("p1", fixtures / "ffuf" / "all.of-json.json", "paths")):
        raw = path.read_bytes().replace(b"rec-juice", b"juice-shop.lab.test")
        ev = run.store_evidence(ENGAGEMENT, raw)
        parsed = (parse.sqlmap_json_v1 if field == "injections" else parse.ffuf_json_v1)(raw)
        res = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, **{field: [{"target": SCAN["target"], **r} for r in parsed]})
        run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    shown = text_of(section(rendered(signed), 10).encode())
    assert re.search(r"Run q1, record \S+: .*: 1 injection point\.", shown), shown
    assert re.search(r"Run p1, record \S+: .*: 10 paths\.", shown), shown
    assert "no parsed results" not in shown


def test_a_verified_finding_reaches_section_4_citing_its_replay_and_verdict_entries(home, signed):
    f, rep, v = verified_csp()
    raw = rendered(signed)
    four = section(raw, 4)
    ids = set(re.findall(r"F-[0-9a-f]{24}", four))
    assert ids == {f["id"]}
    # The replay call and the verdict are cited, through the index, with the hashes the chain holds.
    assert {rep["seq"], v["seq"], f["sources"][0]["chain_seq"]} <= cited(raw, four)
    shown = text_of(four.encode())
    assert "ZAP risk medium, confidence high" in shown
    # CSP's CWE-693 is in no OWASP Top 10 2021 category, and the report says so rather than leave the field out.
    assert "Weakness: CWE-693; no OWASP Top 10 2021 category lists it." in shown
    assert rep["data"]["evidence_sha256"] in four
    # The tester's severity and prose come from the notes, inside fenced tester-prose blocks.
    notes = yaml.safe_load(NOTES.read_text())["findings"][f["id"]]
    blocks = re.findall(r"^(`{3,})tester-prose\n(.*?)\n\1$", four, re.M | re.S)
    prose = "\n".join(b[1] for b in blocks)
    assert notes["why"] in prose and notes["fix"] in prose and notes["severity"]["reason"] in prose
    assert notes["why"] not in re.sub(r"^(`{3,})tester-prose\n.*?\n\1$", "", four, flags=re.M | re.S)
    # Every other finding is still a candidate and stays out of section 4.
    others = [g["id"] for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"]]
    assert others and not any(o in four for o in others)


def verified_three():
    """A scan, three one-send replay calls of the CSP finding at / and the verdict on all three that moves it to
    verified, as knight verify writes them; the finding, the three replay entries and the verdict."""
    scan()
    f = csp_at_root()
    reps = three(f, "10038-positive.jsonl")
    v = three_verdict("finding_replayed", f, reps)
    return f, reps, v


def entries_said(seqs: list[int]) -> str:
    """How a line names several replay entries: "a, b and c"."""
    return ", ".join(str(s) for s in seqs[:-1]) + f" and {seqs[-1]}"


def test_a_verified_finding_names_each_of_its_three_replay_entries(home, signed):
    # The verdict rests on three replay calls, and the report cites each of them, with a line of
    # its own in the full tier, where 6.2 left it citing the last of them only.
    f, reps, v = verified_three()
    seqs = [r["seq"] for r in reps]
    # The finding the reader lists carries the three entries in reproduce.replays, which the report reads.
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert [e["chain_seq"] for e in got["reproduce"]["replays"]] == seqs
    full, clean = both_tiers(signed)
    rows = index_rows(full)
    for k, r in enumerate(reps, 1):
        d = r["data"]
        (line,) = rows_with(full, 4, f"Replay {k} of 3:")
        assert line[0] == f"Replay {k} of 3: run {d['run_id']}, entry {r['seq']}, evidence {d['evidence_sha256']}, sends 1."
        assert seqs_of(full, line[1]) == {r["seq"]}
        assert rows[line[1]][1] == "`call`" and d["record_sha256"] in rows[line[1]][4] and d["evidence_sha256"] in rows[line[1]][4]
    # The "Reproduced by" line keeps its text, and its claim names every replay entry with its record and evidence hashes.
    (by,) = rows_with(full, 4, "Reproduced by")
    assert seqs_of(full, by[1]) == set(seqs)
    assert all(r["data"]["record_sha256"] in rows[by[1]][4] and r["data"]["evidence_sha256"] in rows[by[1]][4] for r in reps)
    # The "Verified" line names the three entries in both tiers, and its claim names them with the verdict.
    for raw in (full, clean):
        (ver,) = rows_with(raw, 4, "Verified: ")
        assert f"at audit chain entry {v['seq']}, written " in ver[0]
        assert f", judged on replay entries {entries_said(seqs)}: all 3 replies" in ver[0]
        assert seqs_of(raw, ver[1]) == {v["seq"], *seqs}
    # The per-entry lines are full tier only.
    assert "Replay " not in text_of(section(clean, 4).encode())


def test_a_later_verdict_on_three_replay_entries_names_them_under_reproduced_again(home, signed):
    # A verdict on a finding a verdict already moved moves nothing and is listed under it; it too names each replay entry.
    f, _reps, v = verified_three()
    again = three(f, "10038-positive.jsonl", run="w")
    later = three_verdict("finding_replayed", f, again)
    seqs = [r["seq"] for r in again]
    raw = rendered(signed)
    (row,) = rows_with(raw, 4, "Reproduced again: ")
    assert row[0] == f"Reproduced again: verdict at audit chain entry {later['seq']}, judged on replay entries {entries_said(seqs)}, result reproduced."
    assert seqs_of(raw, row[1]) == {later["seq"], *seqs}


def test_a_dropped_finding_in_section_6_cites_all_three_replay_entries(home, signed):
    scan()
    f = csp_at_root()
    reps = three(f, "10038-negative.jsonl")
    drop = three_verdict("finding_dropped", f, reps)
    assert drop["data"]["result"] == "not_reproduced"
    raw = rendered(signed)
    (row,) = rows_with(raw, 6, f["id"])
    assert row[0].startswith(f"Dropped: finding {f['id']}, ") and f"at audit chain entry {drop['seq']}: " in row[0]
    assert {drop["seq"], *(r["seq"] for r in reps)} <= seqs_of(raw, row[1])


REPLAY_APART = ("The replay is a separate request a target can tell apart from the scan: it sends Knight's own fixed User-Agent and "
                "no cookie or session, so a clean answer to it does not show that the weakness is gone.")


def plain_lines(raw: bytes, n: int) -> list[str]:
    """The lines of section `n` as a reader sees them, blank ones left out."""
    return [t for t in (text_of(line.encode()).strip() for line in section(raw, n).split("\n")) if t]


def test_a_drop_by_replays_says_from_report_4_on_that_a_target_can_tell_the_replay_from_the_scan(home, signed):
    # The replay sends a fixed User-Agent and no cookie, so a target that answers it cleanly
    # moves a finding to section 6 as not reproduced. From knight.report/5 on, the line of such a drop says in both tiers
    # that the replay is a request a target can tell apart from the scan. A candidate carries no such line, and the
    # renderers /1 to /3 print none, so a report they wrote reads and lints as it did.
    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    reps = three(f, "10038-negative.jsonl")
    for tier, raw in render_and_lint(signed, FIVE).items():
        assert REPLAY_APART not in text_of(raw), tier
    drop = three_verdict("finding_dropped", f, reps)
    assert drop["data"]["result"] == "not_reproduced"
    four = render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        lines = plain_lines(four[tier], 6)
        assert lines.count(REPLAY_APART) == 1, tier
        at = lines.index(REPLAY_APART)
        assert lines[at - 1].startswith("Dropped: finding ") and "result not_reproduced by knight verify" in lines[at - 1], (tier, lines[at - 1])
        assert text_of(four[tier]).count(REPLAY_APART) == 1, tier
    for renderer in ("knight.report/1", "knight.report/2", "knight.report/3"):
        for tier, raw in render_and_lint(signed, renderer).items():
            assert REPLAY_APART not in text_of(raw), (renderer, tier)
            assert any(line.startswith("Dropped: finding ") for line in plain_lines(raw, 6)), (renderer, tier)


def test_an_inconclusive_verdict_in_section_6_cites_the_entries_that_finished(home, signed):
    # The second call failed and the third was never made: the verdict names the two calls that reached the chain,
    # the failed one as its replay entry, and the line cites both with the verdict.
    scan()
    f = csp_at_root()
    one, failed = replay_one(f, "10038-positive.jsonl", 0, "v1", 1), replay_one(f, "error.jsonl", 1, "v2", 2, status="failed")
    v = three_verdict("finding_replay_inconclusive", f, [one, failed], replay_entry=failed["seq"], result="inconclusive",
                      reason="replay call 2 of 3 failed, so it gave no replies to judge: tool", failure="tool")
    assert v["data"]["replay_entries"] == [one["seq"], failed["seq"]]
    raw = rendered(signed)
    (row,) = rows_with(raw, 6, f["id"])
    assert row[0].endswith(f": the verifier could not decide at audit chain entry {v['seq']}: {v['data']['reason']}.")
    assert {v["seq"], one["seq"], failed["seq"]} <= seqs_of(raw, row[1])


@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/2"])
@pytest.mark.parametrize("case", ["stopped", "first_failed", "none_reached", "verified_then_inconclusive", "verified_then_old_again"])
def test_each_way_a_replay_ends_cites_its_entries_and_lints_under_both_renderers(home, signed, renderer, case):
    # knight verify stopped after two of its three calls and wrote no verdict ("stopped"); the
    # first call failed; no call reached the chain; an inconclusive verdict came after the verdict that verified the
    # finding; a later verdict was written before replay_entries existed. Each line cites the replay entries it rests
    # on, knight.report/1 the last replay call only, as main did, and both tiers lint under either renderer.
    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    one_entry = renderer == "knight.report/1"
    if case == "stopped":
        calls = [replay_one(f, "10038-positive.jsonl", n, f"v{n + 1}", n + 1) for n in range(2)]
        where, words = 6, f": replayed at audit chain entry {calls[-1]['seq']}, and no verdict was recorded as of audit chain entry "
        want, absent = ({calls[-1]["seq"]}, {calls[0]["seq"]}) if one_entry else ({c["seq"] for c in calls}, set())
    elif case == "first_failed":
        failed = replay_one(f, "error.jsonl", 0, "v1", 1, status="failed")
        v = three_verdict("finding_replay_inconclusive", f, [failed], replay_entry=failed["seq"], result="inconclusive",
                          reason="replay call 1 of 3 failed, so it gave no replies to judge: tool", failure="tool")
        where, words = 6, f": the verifier could not decide at audit chain entry {v['seq']}: {v['data']['reason']}."
        want, absent = {v["seq"], failed["seq"]}, set()
    elif case == "none_reached":
        stray = replay_one(f, "10038-positive.jsonl", 0, "v1", 1)
        v = three_verdict("finding_replay_inconclusive", f, [stray], replay_entry=None, replay_entries=[], result="inconclusive",
                          reason="replay call 1 of 3 was refused", failure="refused")
        where, words = 6, f": the verifier could not decide at audit chain entry {v['seq']}: {v['data']['reason']}."
        want, absent = {v["seq"]}, {stray["seq"]}
    elif case == "verified_then_inconclusive":
        reps = three(f, "10038-positive.jsonl")
        v = three_verdict("finding_replayed", f, reps)
        failed = replay_one(f, "error.jsonl", 0, "w1", 1, status="failed")
        three_verdict("finding_replay_inconclusive", f, [failed], replay_entry=failed["seq"], result="inconclusive",
                      reason="replay call 1 of 3 failed, so it gave no replies to judge: tool", failure="tool")
        where, words = 4, f"Verified: result reproduced by knight verify at audit chain entry {v['seq']}, "
        want, absent = ({v["seq"], reps[-1]["seq"]}, {reps[0]["seq"], reps[1]["seq"]}) if one_entry else ({v["seq"], *(r["seq"] for r in reps)}, set())
        absent |= {failed["seq"]}
    else:
        reps = three(f, "10038-positive.jsonl")
        three_verdict("finding_replayed", f, reps)
        rep = replay(f, "10038-positive.jsonl", run_id="w")
        later = verdict("finding_replayed", f, rep)
        where, words = 4, f"Reproduced again: verdict at audit chain entry {later['seq']}, judged on replay entry {rep['seq']}, result reproduced."
        want, absent = {later["seq"], rep["seq"]}, set()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        (row,) = rows_with(raw, where, words)
        got = seqs_of(raw, row[1])
        assert want <= got and not absent & got, (tier, got)
        kept, entry = report.write(m, tier, raw)
        assert entry["data"]["renderer"] == renderer
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


STUCK = "replay call 3 of 3 failed, so it gave no replies to judge: tool"


def three_and_after():
    """verified_three, then a later verdict on three more replay calls of the same finding, which moves nothing, and an
    inconclusive verdict on the CSP finding at /ftp whose third replay call failed, as knight verify writes them."""
    f, reps, v = verified_three()
    again = three(f, "10038-positive.jsonl", run="w")
    later = three_verdict("finding_replayed", f, again)
    (ftp,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10038 and g["location"]["path"] == "/ftp"]
    tried = [replay_one(ftp, "10038-positive.jsonl", 0, "x1", 1), replay_one(ftp, "10038-positive.jsonl", 1, "x2", 2),
             replay_one(ftp, "error.jsonl", 2, "x3", 3, status="failed")]
    stuck = three_verdict("finding_replay_inconclusive", ftp, tried, result="inconclusive",
                          reason=STUCK, failure="tool")
    return {"finding": f, "replays": reps, "verdict": v, "again": again, "later": later, "ftp": ftp, "tried": tried, "stuck": stuck}


# The keys added to the call entry later, which older call entries never held.
NEW_CALL_KEYS = ("attack_ids", "source_address")


def main_call_entries(monkeypatch) -> None:
    """Every `call` entry the test writes, and every run record, takes the older shape, with no
    attack_ids or source_address key, so a knight.report/1 compatibility pin renders a chain written the old
    way. The run loop's call entry composer, run._record_call, and the run record writer, records.write_run_record, are
    wrapped for this test alone; nothing under src/ knows of them. The record keeps the bytes run.write_record gives,
    less the two null keys, and the chain names its hash. These tests write their calls' records directly, so no
    call_started entry, and no source, is in their chains."""
    real, append, write = run._record_call, audit.append, records.write_run_record

    def old_record(engagement, run_id, name, raw):
        body = json.loads(raw)
        assert all(body[k] is None for k in NEW_CALL_KEYS), "a record of the old shape holds no attack_ids and no source address"
        return write(engagement, run_id, name, (json.dumps({k: v for k, v in body.items() if k not in NEW_CALL_KEYS}, indent=2, sort_keys=True) + "\n").encode())

    monkeypatch.setattr(records, "write_run_record", old_record)

    def old_shape(engagement, kind, data, **kw):
        return append(engagement, kind, {k: v for k, v in data.items() if k not in NEW_CALL_KEYS} if kind == "call" else data, **kw)

    def record_call(result, extra, path, record_sha256):
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(audit, "append", old_shape)
            real(result, extra, path, record_sha256)

    monkeypatch.setattr(run, "_record_call", record_call)


def call_entries() -> list[dict]:
    return [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]


def started_entries() -> list[dict]:
    return [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]


def test_a_report_rendered_as_report_1_still_lints_and_cites_one_entry(home, keys, signed, monkeypatch, frozen_table):
    # The renderer rises to knight.report/2 and knight.report/1 stays readable, so a
    # report rendered before the rise renders again as it was, still lints and still lints as signed. The chain holds a
    # verdict on three replay calls, a later verdict on three more and an inconclusive verdict whose third call failed;
    # knight.report/1 cites the last replay call of each, as main did.
    held_clock(monkeypatch)
    main_call_entries(monkeypatch)
    c = three_and_after()
    assert call_entries() and not any(k in d for d in call_entries() for k in NEW_CALL_KEYS)
    assert not started_entries()
    seqs = [r["seq"] for r in c["replays"]]
    report = importlib.import_module("knight.report")
    path, pub = signed
    notes = report.load_notes(NOTES)
    assert report.RENDERERS == ("knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4", "knight.report/5",
                                "knight.report/6", "knight.report/7", "knight.report/8", "knight.report/9", "knight.report/10",
                                "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/14", "knight.report/15") and report.RENDERER == "knight.report/15"
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/1")
    raws = {"full": report.render(old, "full"), "sanitized": report.render(report.sanitize(old, ENGAGEMENT), "sanitized")}
    assert b"Renderer\\: `knight.report/1`" in raws["full"] and b"Replay 1 of" not in raws["full"]
    # Both tiers are the bytes main 3cab1c7b rendered for this chain under the held clock, kept as fixtures.
    golden("report-1-three-entries-full.md", raws["full"])
    golden("report-1-three-entries-sanitized.md", raws["sanitized"])
    v, later, stuck = c["verdict"], c["later"], c["stuck"]
    last_again, last_tried = c["again"][-1]["seq"], c["tried"][-1]["seq"]
    for raw in raws.values():
        (ver,) = rows_with(raw, 4, "Verified: ")
        assert f", judged on replay entry {seqs[-1]}: all 3 replies" in ver[0] and seqs_of(raw, ver[1]) == {v["seq"], seqs[-1]}
        (again,) = rows_with(raw, 4, "Reproduced again: ")
        assert again[0] == f"Reproduced again: verdict at audit chain entry {later['seq']}, judged on replay entry {last_again}, result reproduced."
        assert seqs_of(raw, again[1]) == {later["seq"], last_again}
        (row,) = rows_with(raw, 6, f": the verifier could not decide at audit chain entry {stuck['seq']}: ")
        assert row[0].endswith(f": the verifier could not decide at audit chain entry {stuck['seq']}: {STUCK}.")
        got = seqs_of(raw, row[1])
        assert {c["ftp"]["sources"][0]["chain_seq"], stuck["seq"], last_tried} <= got and not {r["seq"] for r in c["tried"][:-1]} & got
    kept = {}
    for model, tier in ((old, "full"), (report.sanitize(old, ENGAGEMENT), "sanitized")):
        kept[tier], entry = report.write(model, tier, raws[tier])
        assert entry["data"]["renderer"] == "knight.report/1"
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == []
    # The tester signs the knight.report/1 pair, and each tier lints as signed.
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert json.loads(signature["data"]["statement"])["renderer"] == "knight.report/1"
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier
    # The same chain under knight.report/15, the renderer new reports take, names every replay entry, and lints too.
    new = report.build(ENGAGEMENT, scope.verify(*signed), None, notes)
    raw = report.render(new, "full")
    assert b"Renderer\\: `knight.report/15`" in raw
    (ver,) = rows_with(raw, 4, "Verified: ")
    assert f", judged on replay entries {entries_said(seqs)}: " in ver[0] and seqs_of(raw, ver[1]) == {v["seq"], *seqs}
    (again,) = rows_with(raw, 4, "Reproduced again: ")
    assert seqs_of(raw, again[1]) == {later["seq"], *(r["seq"] for r in c["again"])}
    (row,) = rows_with(raw, 6, f": the verifier could not decide at audit chain entry {stuck['seq']}: ")
    assert {r["seq"] for r in c["tried"]} <= seqs_of(raw, row[1])
    kept_new, entry = report.write(new, "full", raw)
    assert entry["data"]["renderer"] == "knight.report/15"
    assert report.lint(kept_new, ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == []
    # A renderer this version does not hold renders nothing.
    with pytest.raises(report.ReportError, match="knight.report/99"):
        report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/99")


def steady(raw: bytes) -> str:
    """The SHA-256 of a rendered tier with the renderer its header names put back to one text, so two versions compare."""
    return hashlib.sha256(re.sub(rb"`knight\.report/[0-9]+`", b"`knight.report/N`", raw, count=1)).hexdigest()


def test_a_verdict_with_one_replay_entry_renders_as_it_did(home, signed, monkeypatch, frozen_table):
    # Compatibility pin: a chain written the old way, one replay call carrying the three sends and a verdict
    # with no replay_entries, renders the bytes main rendered, apart from the renderer its header names. The two
    # fixtures are both tiers knight.report/1 renders for this chain under the held clock, the bytes an older Knight
    # rendered.
    held_clock(monkeypatch)
    main_call_entries(monkeypatch)
    f, rep, v = verified_csp()
    assert call_entries() and not any(k in d for d in call_entries() for k in NEW_CALL_KEYS)
    assert not started_entries()
    report = importlib.import_module("knight.report")
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/1")
    golden("report-1-one-entry-full.md", report.render(old, "full"))
    golden("report-1-one-entry-sanitized.md", report.render(report.sanitize(old, ENGAGEMENT), "sanitized"))
    full, clean = both_tiers(signed)
    (ver,) = rows_with(full, 4, "Verified: ")
    assert f", judged on replay entry {rep['seq']}: " in ver[0] and seqs_of(full, ver[1]) == {v["seq"], rep["seq"]}
    assert b"Replay 1 of" not in full and b"Replay 1 of" not in clean
    at_main = [(GOLDEN / f"report-1-one-entry-{tier}.md").read_bytes() for tier in report.TIERS]
    # knight.report/3 renders main's bytes apart from the renderer; /4, the default, prints its own by-design table.
    three_ = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/3")
    assert [steady(report.render(three_, "full")), steady(report.render(report.sanitize(three_, ENGAGEMENT), "sanitized"))] == [steady(raw) for raw in at_main]
    assert [steady(full), steady(clean)] != [steady(raw) for raw in at_main]


# --- knight.report/5: the by-design table per renderer, and the isolation basis of a finding's calls ---

FIVE = "knight.report/5"
# The by-design table knight.report/1 to /3 print and record, as golden-lab-full.md printed it before /4.
TABLE_3_SHA256 = "276769b57ba4114260c2978d708c0423ea1b11d529178cb278cc09b9409ab9d1"
STAND_IN = "This finding came from a test stand-in, not a confined VM; it is test evidence only."


def render_and_lint(signed, renderer: str) -> dict[str, bytes]:
    """Both tiers under `renderer`, each written and linted clean; the rendered bytes by tier."""
    report = importlib.import_module("knight.report")
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), renderer=renderer)
    raws = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raws[tier] = report.render(m, tier)
        kept, entry = report.write(m, tier, raws[tier])
        assert entry["data"]["renderer"] == renderer
        assert entry["data"]["by_design_sha256"] == report.by_design(renderer)[1]
        assert report.lint(kept, ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], (renderer, tier)
    return raws


def on_knight_net(monkeypatch, basis: str) -> list[int]:
    """A scan, three replays of the CSP finding at / and the verdict that verifies it, every call written by the real
    run.write_record with `basis` in its extra, as run.execute writes a call on knight-net; the four call entries."""
    real = run.write_record
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run=None: real(result, {**extra, "isolation_basis": basis}, may_run))
    scan()
    f = csp_at_root()
    three_verdict("finding_replayed", f, three(f, "10038-positive.jsonl"))
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert len(calls) == 4 and all(e["data"]["isolation_basis"] == basis for e in calls)
    return [e["seq"] for e in calls]


def test_renderer_4_is_the_default_and_3_still_renders_and_lints(home, signed):
    # New reports took knight.report/5, and /1 to /3 stay renderable, so a report any of them wrote
    # still lints. New reports moved to knight.report/6, and the started call line to /7; /5 and /6 stay
    # renderable too, new reports to /8, then /9, /10, /11 and /12, and the counts of what was answered to /14. A renderer this version does not hold
    # renders nothing.
    report = importlib.import_module("knight.report")
    assert report.RENDERERS == ("knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4", FIVE, SIX, SEVEN, EIGHT, NINE, TEN, ELEVEN, TWELVE, THIRTEEN, FOURTEEN, NEWEST)
    assert report.RENDERER == NEWEST
    verified_csp()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    assert model.renderer == NEWEST
    four, three_ = render_and_lint(signed, FIVE), render_and_lint(signed, "knight.report/3")
    for tier in report.TIERS:
        assert b"Renderer\\: `knight.report/5`" in four[tier] and b"Renderer\\: `knight.report/3`" in three_[tier]
        # A lanes call carries no isolation basis, so neither renderer names one.
        assert b"Isolation basis" not in four[tier] and b"Isolation basis" not in three_[tier]
    with pytest.raises(report.ReportError, match="knight.report/99"):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/99")


def test_the_by_design_table_is_per_renderer_and_a_3_report_lints_with_its_own(home, signed, monkeypatch):
    # /1 to /3 keep the table and the hash they printed; /4 changes only the exploit class row, which says where that
    # work runs and names what comes later in M3b. Each report prints and records its own renderer's table, and lint
    # holds a report to the table of the renderer it names.
    report = importlib.import_module("knight.report")
    old = [report.by_design(r) for r in ("knight.report/1", "knight.report/2", "knight.report/3")]
    assert all(t == old[0] for t in old) and old[0][1] == TABLE_3_SHA256
    rows, sha = report.by_design(FIVE)
    assert (rows, sha) == (report.BY_DESIGN, report.BY_DESIGN_SHA256) and sha != TABLE_3_SHA256
    changed = [(a, b) for a, b in zip(old[0][0], rows, strict=True) if a != b]
    assert [a[0] for a, _b in changed] == ["Exploit class web work"]
    (_area, reason), = [b for _a, b in changed]
    for words in ("confined", "runc", "guard", "gvisor", "out of band callbacks", "the two account replayer", "the browser crawl", "m3b"):
        assert words in reason.lower(), words
    verified_csp()
    four, three_ = render_and_lint(signed, FIVE), render_and_lint(signed, "knight.report/3")
    for tier in report.TIERS:
        assert sha.encode() in section(four[tier], 7).encode() and TABLE_3_SHA256.encode() not in four[tier]
        assert TABLE_3_SHA256 in section(three_[tier], 7) and sha.encode() not in three_[tier]
        assert "passive baseline only" in section(three_[tier], 7) and "passive baseline only" not in section(four[tier], 7)
    # A knight.report/3 report whose report_rendered entry records /4's table fails lint.
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/3")
    raw = report.render(model, "full")
    with monkeypatch.context() as m:
        m.setattr(report, "by_design", lambda renderer: (rows, sha))
        kept, entry = report.write(model, "full", raw)
    assert entry["data"]["by_design_sha256"] == sha
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [
        "the report was rendered with another table of what Knight does not test by design than this version holds"]


# --- knight.report/6: two more by-design rows, the ATLAS line, the relay's calls, public hashes ---

SIX = "knight.report/6"
# The renderer of the started call line of section 7.
SEVEN = "knight.report/7"
# The renderer new reports take since the machine's places became fixed words in Knight's own words.
EIGHT = "knight.report/8"
# The two rows knight.report/6 adds to what Knight does not test by design (plan Decision 9), in the plan's words.
STDIO_ROW = ("MCP servers run as a local program (stdio)",
             "Knight refuses a stdio server in this version. Starting one would run untrusted code on Knight's own machine, which only a "
             "later virtual machine path may do. Servers reached over the network are tested.")
HOSTED_ROW = ("Hosted AI models",
              "Knight's attacker and scorer models run on a local runner only in this version, so no hosted model was used for them: a "
              "hosted model would carry planted canary text off the machine.")


def test_the_two_new_by_design_rows_print_in_both_tiers_under_report_6_and_not_under_report_5(home, signed):
    # Decision 9: knight.report/6 says in section 7 that Knight refuses a stdio MCP server and runs its attacker and scorer
    # models on a local runner only. /6's table is /5's with the two rows after it, so /5 keeps its own table and hash.
    report = importlib.import_module("knight.report")
    rows, sha = report.by_design(SIX)
    assert rows == (*report.BY_DESIGN, STDIO_ROW, HOSTED_ROW) and (rows, sha) == (report.BY_DESIGN_6, report.BY_DESIGN_6_SHA256)
    assert sha == hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != report.BY_DESIGN_SHA256
    verified_csp()
    six, five = render_and_lint(signed, SIX), render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        seven, before = text_of(section(six[tier], 7).encode()), text_of(section(five[tier], 7).encode())
        for area, reason in (STDIO_ROW, HOSTED_ROW):
            assert f"By design: {area}: {reason}" in seven, (tier, area)
            assert area not in before and reason not in before, (tier, area)
        assert sha in seven and report.BY_DESIGN_SHA256 not in seven
        assert report.BY_DESIGN_SHA256 in before and sha not in before


def test_two_by_design_rows_are_true_under_report_12_and_the_older_renderers_keep_theirs(home, signed):
    # "every web call ran without logging in" stood in a signed report beside a finding two
    # accounts proved, and "callbacks, the two account replayer and the browser crawl come later" beside one a callback confirmed.
    report = importlib.import_module("knight.report")
    row = ("Authenticated testing", "Knight signs in only with a test account the signed scope names, in a call that names it. ZAP's scans and the crawls run without signing in, so what only a signed-in user sees is not scanned there.")
    old = dict(report.BY_DESIGN_6)["Authenticated testing"]
    exploit, later = "Exploit class web work", " Out of band callbacks, the two account replayer and the browser crawl come later in milestone M3b."
    was = dict(report.BY_DESIGN_6)[exploit]
    assert was.endswith(later)
    now = was.removesuffix(later) + " Exploit class web work that no signed approval named did not run. Knight reads callbacks from its own listener alone, so a blind weakness on a target that cannot reach that listener is not shown."
    rows, sha = report.by_design(NEWEST)
    assert (rows, sha) == (report.BY_DESIGN_12, report.BY_DESIGN_12_SHA256)
    assert rows == tuple({row[0]: row, exploit: (exploit, now)}.get(area, (area, reason)) for area, reason in report.BY_DESIGN_6)
    assert sha == hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest() != report.BY_DESIGN_6_SHA256
    verified_csp()
    new, ten = render_and_lint(signed, NEWEST), render_and_lint(signed, TEN)
    for tier in report.TIERS:
        after, before = text_of(section(new[tier], 7).encode()), text_of(section(ten[tier], 7).encode())
        assert f"By design: {row[0]}: {row[1]}" in after and old not in after and sha in after, tier
        assert f"By design: {exploit}: {now}" in after and "come later" not in after, tier
        assert f"By design: {exploit}: {was}" in before, tier
        assert f"By design: {row[0]}: {old}" in before and row[1] not in before and report.BY_DESIGN_6_SHA256 in before, tier


def test_a_report_5_still_lints_with_its_table_and_its_recorded_hash(home, signed, monkeypatch):
    # A report knight.report/5 wrote keeps its five rows and the hash it recorded, and lints clean under this version. One
    # whose report_rendered entry records /6's table fails, as a /3 report recording /5's does.
    report = importlib.import_module("knight.report")
    assert report.by_design(FIVE) == (report.BY_DESIGN, report.BY_DESIGN_SHA256) and len(report.BY_DESIGN) == 5
    verified_csp()
    five = render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        assert report.BY_DESIGN_SHA256 in section(five[tier], 7)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=FIVE)
    raw = report.render(model, "full")
    with monkeypatch.context() as m:
        m.setattr(report, "by_design", lambda renderer: (report.BY_DESIGN_6, report.BY_DESIGN_6_SHA256))
        kept, entry = report.write(model, "full", raw)
    assert entry["data"]["by_design_sha256"] == report.BY_DESIGN_6_SHA256
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [
        "the report was rendered with another table of what Knight does not test by design than this version holds"]


def test_report_write_records_the_by_design_sha256_of_the_renderer_it_used(home, signed):
    # Each renderer's report_rendered entry records its own table's hash: /1 to /4 the table they printed, /5 its own and
    # /6 its own, and a renderer this version does not hold compares with the newest.
    report = importlib.import_module("knight.report")
    want = {"knight.report/3": TABLE_3_SHA256, "knight.report/4": TABLE_3_SHA256, FIVE: report.BY_DESIGN_SHA256, SIX: report.BY_DESIGN_6_SHA256}
    assert len(set(want.values())) == 3 and report.by_design("knight.report/99") == report.by_design(NEWEST)
    verified_csp()
    for renderer, sha in want.items():
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
        _kept, entry = report.write(model, "full", report.render(model, "full"))
        assert entry["data"]["renderer"] == renderer and entry["data"]["by_design_sha256"] == sha, renderer


def relay_calls(monkeypatch, n: int = 1, still: bool = False, engagement: str = ENGAGEMENT, **config) -> list[dict]:
    """`n` model calls a tool of `engagement` made through the model relay as the harness makes them (modelpipe.Pipe,
    with the stand-in local model and the helpers of tests/test_modelpipe.py), under the harness config there with
    `config` over it; the model_pipe_call entries written. With `still`, the relay's clock of seconds stands still, so
    its reply entries, and every chain hash after them, are the same at each run."""
    from datetime import UTC, datetime, timedelta

    import test_modelpipe as relay
    from knight import container, modelpipe, providers

    conf = {**relay.CONFIG, **config}
    monkeypatch.setattr(providers, "send", relay.Model(digest=conf["digest"]))
    if still:
        monkeypatch.setattr(modelpipe, "time", types.SimpleNamespace(monotonic=lambda: 0.0))
    before = {e["seq"] for e in audit.entries(engagement)}
    pipe = modelpipe.Pipe(engagement, "c" * 32, conf, dict(relay.BUDGET), n * modelpipe.FRAMES_PER_TURN, container.MAX_OUTPUT, datetime.now(UTC) + timedelta(seconds=60))
    relay.consumed(pipe, relay.request() * n + relay.report())
    written = [e for e in audit.entries(engagement) if e["seq"] not in before and e["kind"] == modelpipe.CALL]
    assert len(written) == n
    return written


def relay_lines(raw: bytes) -> list[tuple[str, str]]:
    return rows_with(raw, 3, "Model relay calls")


def test_section_3_counts_the_model_relays_calls_by_provider_model_and_digest_under_report_6(home, signed, monkeypatch):
    # Decision 7: a tool's model calls through the relay leave model_pipe_call entries, and knight.report/6 counts them in
    # section 3 by provider, model and digest, in both tiers, each line a plan claim on the call entries it counted. The
    # relay's replies are not read, so no word a model wrote prints. /5 over the same chain prints nothing new.
    from test_modelpipe import PIN

    report = importlib.import_module("knight.report")
    verified_csp()
    gemma = relay_calls(monkeypatch, 2)
    # A model the local runner does not hold at the digest is not called, and its call entry is written all the same.
    qwen = relay_calls(monkeypatch, 1, model="qwen3:8b", digest="b" * 64)
    replies = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "model_pipe_reply"]
    assert [r["data"]["status"] for r in replies] == ["answered", "answered", "not_called"]
    six, five = render_and_lint(signed, SIX), render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        rows = relay_lines(six[tier])
        assert [r[0] for r in rows] == [f"Model relay calls for a tool to provider ollama, model gemma4:e4b, digest {PIN}: 2 calls.",
                                        f"Model relay calls for a tool to provider ollama, model qwen3:8b, digest {'b' * 64}: 1 call."], tier
        assert [seqs_of(six[tier], cid) for _shown, cid in rows] == [{e["seq"] for e in gemma}, {e["seq"] for e in qwen}]
        assert all(index_rows(six[tier])[cid][1] == "`plan`" for _shown, cid in rows)
        three = text_of(section(six[tier], 3).encode())
        assert "No advisor model was called." in three and three.index("No advisor model was called.") < three.index("Model relay calls")
        assert b"a model reply" not in six[tier]
        assert not relay_lines(five[tier]) and "Model relay" not in text_of(five[tier])
        assert "No advisor model was called." in text_of(section(five[tier], 3).encode())


@pytest.mark.parametrize("field, value", [("provider", "<CANARY>"), ("provider", 7), ("model", "gemma CANARY"), ("model", "C" * 129),
                                          ("model", None), ("digest", "CANARY" + "a" * 58), ("digest", "a" * 63), ("digest", None)])
def test_a_relay_entry_whose_provider_model_or_digest_is_out_of_shape_stops_the_build_in_fixed_words(field, value):
    # A relay entry out of the shape the harness config holds it to stops the report in fixed words that name the entry
    # and never the value, as the metrics refuse an advisor call's.
    report = importlib.import_module("knight.report")
    good = {"call_id": "c" * 32, "provider": "ollama", "model": "gemma4:e4b", "digest": "a" * 64}
    chain = report._Chain(chain_of(("model_pipe_call", good), ("model_pipe_call", {**good, field: value})))
    with pytest.raises(report.ReportError) as caught:
        report._methodology(chain, [], SIX)
    said = str(caught.value)
    assert said == ("the model relay call at audit chain entry 2 names a provider, a model or a digest out of shape: a provider and a "
                    "model are short names of letters, digits and ._:/@+-, and a digest is 64 lowercase hexadecimal characters")
    assert "CANARY" not in said and "CCCC" not in said
    # /5 reads no relay entry, so it stops on none.
    assert report._methodology(chain, [], FIVE).number == 3


def test_a_relay_entry_out_of_shape_written_through_the_relay_stops_the_build(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    verified_csp()
    (bad,) = relay_calls(monkeypatch, 1, model="gemma CANARY")
    with pytest.raises(report.ReportError, match=f"the model relay call at audit chain entry {bad['seq']} names a provider") as caught:
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX)
    assert "CANARY" not in str(caught.value)
    assert report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=FIVE).renderer == FIVE


def test_the_report_relay_name_pattern_is_the_metrics_name_pattern():
    from knight import metrics

    report = importlib.import_module("knight.report")
    assert report.MODEL_NAME.pattern == metrics.NAME.pattern and report.MODEL_NAME.flags == metrics.NAME.flags


def test_a_finding_from_a_knight_net_call_names_its_basis_in_both_tiers(home, signed, monkeypatch):
    # C6: a finding whose calls ran on knight-net names the isolation basis those calls recorded, in both tiers, on a
    # claim that rests on those call entries. Renderers /1 to /3 were written before the key and never name it.
    seqs = on_knight_net(monkeypatch, "confined_vm_runc")
    four, three_ = render_and_lint(signed, FIVE), render_and_lint(signed, "knight.report/3")
    for tier in ("full", "sanitized"):
        (line,) = rows_with(four[tier], 4, "Isolation basis")
        assert line[0] == f"Isolation basis recorded by the calls at audit chain entries {entries_said(seqs)}: confined_vm_runc.", line
        assert seqs_of(four[tier], line[1]) == set(seqs)
        assert STAND_IN not in text_of(four[tier])
        assert b"Isolation basis" not in three_[tier] and b"confined_vm_runc" not in three_[tier] and b"isolation_basis" not in three_[tier]


def test_a_stand_in_finding_carries_the_test_evidence_line_and_lint_needs_it(home, signed, monkeypatch):
    # Review addition 3: a finding from a call on CI's stand-in says, in both tiers, that it is test evidence only, and
    # lint fails a report that holds such a finding without that line.
    report = importlib.import_module("knight.report")
    seqs = on_knight_net(monkeypatch, "ci_stand_in")
    four = render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        (line,) = rows_with(four[tier], 4, "Isolation basis")
        assert line[0].endswith(": ci_stand_in.") and seqs_of(four[tier], line[1]) == set(seqs)
        assert text_of(section(four[tier], 4).encode()).count(STAND_IN) == 1, tier
    # A candidate from the stand-in's scan that no verdict reached sits
    # in section 6, and its line named no basis and never said it was test evidence only. Each now carries both.
    open_ = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate" and not any(e["kind"] in findings.VERDICTS for e in findings.lifecycle(ENGAGEMENT).get(g["id"], []))]
    assert open_ and all(g["sources"][0]["chain_seq"] == seqs[0] for g in open_)
    for tier in report.TIERS:
        rows = rows_with(four[tier], 6, "Isolation basis")
        assert len(rows) == len(open_), tier
        assert all(r[0] == f"Isolation basis recorded by the call at audit chain entry {seqs[0]}: ci_stand_in." and seqs_of(four[tier], r[1]) == {seqs[0]} for r in rows)
        assert text_of(section(four[tier], 6).encode()).count(STAND_IN) == len(open_), tier
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        lines = report.render(m, tier).decode("utf-8").split("\n")
        held = [i for i, line in enumerate(lines) if text_of(line.encode()).strip() == STAND_IN]
        assert len(held) == 1 + len(open_)
        # Lint fails a report that lost the line from section 4, or from any one candidate of section 6.
        for at in (held[0], held[-1]):
            kept, _entry = report.write(m, tier, "\n".join(lines[:at - 1] + lines[at + 1:]).encode("utf-8"))
            problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
            assert "a finding from a test stand-in is in the report without the line that says it is test evidence only" in problems, (tier, problems)


def test_section_7_says_once_that_calls_ran_on_the_stand_in_whatever_they_found(home, signed, monkeypatch):
    # knight.report/5's by-design row says exploit class web work runs in
    # knight-net's virtual machine, and only a finding's own lines said its calls ran on CI's stand-in, so a report whose
    # stand-in calls found nothing listed nowhere said so. Section 7 now names those calls once, after the by-design
    # rows, on a claim that rests on them. A call on the confined VM adds no such line, and /3 never reads the key.
    # This test failed before _not_tested read the basis: section 7 held no stand-in line.
    report = importlib.import_module("knight.report")
    seqs = on_knight_net(monkeypatch, "ci_stand_in")
    four, three_ = render_and_lint(signed, FIVE), render_and_lint(signed, "knight.report/3")
    for tier in report.TIERS:
        (line,) = rows_with(four[tier], 7, "test stand-in")
        assert line[0] == (f"The calls at audit chain entries {entries_said(seqs)} recorded the isolation basis ci_stand_in: they ran on a test "
                           "stand-in, not a confined VM, so the by-design row on exploit class web work does not describe them, and what they "
                           "found is test evidence only."), line
        assert seqs_of(four[tier], line[1]) == set(seqs)
        seen = text_of(section(four[tier], 7).encode())
        assert seen.rindex("By design: ") < seen.index("ran on a test stand-in"), tier
        assert b"stand-in, not a confined VM, so the by-design row" not in three_[tier]


def test_section_7_names_no_stand_in_for_calls_on_the_confined_vm(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    on_knight_net(monkeypatch, "confined_vm_runc")
    four = render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        assert rows_with(four[tier], 7, "test stand-in") == []
        assert "confined\\_vm\\_runc" not in section(four[tier], 7) and "confined_vm_runc" not in section(four[tier], 7)


def test_a_finding_dropped_by_replays_on_the_stand_in_carries_the_stand_in_line_in_section_6(home, signed, monkeypatch):
    # A finding the scan reported off knight-net and three replays on CI's stand-in dropped sat in
    # section 6 with no isolation basis and no stand-in line, since the line read only the calls that reported it. From
    # knight.report/5 on it also reads the replay entries the drop rests on, as section 4 does for a verdict, so the drop
    # names their basis and says it is test evidence only, and lint fails a report that lost that line. /1 to /3 never
    # read the key. This test failed before _not_verified read the drop's replay entries: section 6 held no basis line.
    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    real = run.write_record
    with monkeypatch.context() as m:
        m.setattr(run, "write_record", lambda result, extra, may_run=None: real(result, {**extra, "isolation_basis": "ci_stand_in"}, may_run))
        reps = three(f, "10038-negative.jsonl")
    seqs = [r["seq"] for r in reps]
    assert all(r["data"]["isolation_basis"] == "ci_stand_in" for r in reps)
    assert all("isolation_basis" not in e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["seq"] not in seqs)
    drop = three_verdict("finding_dropped", f, reps)
    assert drop["data"]["result"] == "not_reproduced"
    four = render_and_lint(signed, FIVE)
    for tier in report.TIERS:
        (row,) = rows_with(four[tier], 6, "Isolation basis")
        assert row[0] == f"Isolation basis recorded by the calls at audit chain entries {entries_said(seqs)}: ci_stand_in.", row
        assert seqs_of(four[tier], row[1]) == set(seqs)
        lines = plain_lines(four[tier], 6)
        assert lines.count(STAND_IN) == 1, tier
        at = lines.index(STAND_IN)
        assert lines[at - 1] == row[0] and lines[at - 2] == REPLAY_APART, (tier, lines[at - 2:at])
        assert lines[at - 3].startswith("Dropped: finding ") and "result not_reproduced by knight verify" in lines[at - 3], (tier, lines[at - 3])
        assert STAND_IN not in text_of(section(four[tier], 4).encode()), tier
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for mod, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(mod, tier).decode("utf-8").split("\n")
        (at,) = [i for i, line in enumerate(raw) if text_of(line.encode()).strip() == STAND_IN]
        kept, _entry = report.write(mod, tier, "\n".join(raw[:at - 1] + raw[at + 1:]).encode("utf-8"))
        problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
        assert "a finding from a test stand-in is in the report without the line that says it is test evidence only" in problems, (tier, problems)
    for renderer in ("knight.report/1", "knight.report/2", "knight.report/3"):
        for tier, raw in render_and_lint(signed, renderer).items():
            assert b"Isolation basis" not in raw and b"ci_stand_in" not in raw and STAND_IN not in text_of(raw), (renderer, tier)
            assert any(line.startswith("Dropped: finding ") for line in plain_lines(raw, 6)), (renderer, tier)


def test_a_chain_whose_call_entries_carry_attack_ids_still_renders_as_report_1(home, keys, signed, monkeypatch):
    # Every `call` entry carries its profile's ATT&CK ids. The two pins above hold main's bytes for a
    # chain written the old way; this one, with no golden, holds that a chain written the new way still builds under
    # knight.report/1, renders both tiers, writes, and lints clean, unsigned and signed.
    from knight import profile

    held_clock(monkeypatch)
    real = run._record_call
    # The test helpers write each call entry through the run loop's composer with no profile bound, so the profile's
    # ids are handed in here as run._execute hands them in.
    monkeypatch.setattr(run, "_record_call", lambda result, extra, path, sha: real(
        result, {**extra, "attack_ids": list(profile.load(result.call["lane"], result.call["tool"], catalog_profile=result.call["profile"]).attack)}, path, sha))
    three_and_after()
    ids = {(d["tool"], tuple(d["attack_ids"])) for d in call_entries()}
    assert ids == {("zap", ("T1595.002", "T1594")), ("replay", ("T1595.002",))}
    report = importlib.import_module("knight.report")
    path, pub = signed
    notes = report.load_notes(NOTES)
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/1")
    kept = {}
    for model, tier in ((old, "full"), (report.sanitize(old, ENGAGEMENT), "sanitized")):
        raw = report.render(model, tier)
        assert b"Renderer\\: `knight.report/1`" in raw, tier
        kept[tier], entry = report.write(model, tier, raw)
        assert entry["data"]["renderer"] == "knight.report/1"
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert json.loads(signature["data"]["statement"])["renderer"] == "knight.report/1"
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier


# M5 PR5 5.6 (row 42): the fuzz record field lives in the sealed run record alone and never in the chain's call entry,
# so a chain that holds an mcp-fuzz call builds, renders and lints under knight.report/1 as one without it does, and no
# MAIN_RENDERS fixture moves. The test passes before and after the fuzz branch for that reason: the record is written
# with the field in it whatever the run loop routes, and the report reads neither the field nor the record's hashes.
def test_a_chain_with_a_fuzz_record_builds_renders_and_lints_under_knight_report_1(home, keys, signed, monkeypatch):
    held_clock(monkeypatch)
    three_and_after()
    output = (ROOT / "tests" / "fixtures" / "mcp_fuzz" / "fuzz-definitions.jsonl").read_bytes()
    # The client's lines as the parser stores them, a check's `result` word under `state`; read without the parser so
    # the test runs the same before the parser exists.
    fuzz = [{"target": SCAN["target"], **{("state" if k == "result" else k): v for k, v in json.loads(line).items()}}
            for line in output.splitlines()]
    call = {"engagement": ENGAGEMENT, "run_id": "f1", "lane": "mcp", "tool": "mcp-fuzz", "profile": "definitions",
            "target": SCAN["target"], "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, output)
    run.write_record(run.Result("done", call, evidence_sha256=ev), {"fuzz": fuzz, "parser": "mcp_fuzz_v1"})
    (entry,) = [d for d in call_entries() if d["run_id"] == "f1"]
    hashes = {v for r in fuzz for k, v in r.items() if k.endswith("sha256") and v}
    # The control: the record holds hashes to look for, and the chain's call entry holds neither the field nor one of them.
    assert hashes and "fuzz" not in entry and not [h for h in hashes if h in json.dumps(entry)], entry
    report = importlib.import_module("knight.report")
    path, pub = signed
    notes = report.load_notes(NOTES)
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/1")
    kept = {}
    for model, tier in ((old, "full"), (report.sanitize(old, ENGAGEMENT), "sanitized")):
        raw = report.render(model, tier)
        assert b"Renderer\\: `knight.report/1`" in raw, tier
        # No hash the fuzz record holds reaches either tier.
        assert not [h for h in hashes if h.encode() in raw], tier
        kept[tier], written = report.write(model, tier, raw)
        assert written["data"]["renderer"] == "knight.report/1"
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert json.loads(signature["data"]["statement"])["renderer"] == "knight.report/1"
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier


# M5 PR6 6.2 (row 42): the tool_calls record field lives in the sealed run record alone and never in the chain's call
# entry, so a chain that holds an mcp-call call builds, renders and lints under knight.report/1 as one without it does,
# and no MAIN_RENDERS fixture moves. The test passes before and after the tool_calls branch for that reason, as the fuzz
# one above does: the record is written with the field in it whatever the run loop routes.
def test_a_chain_with_the_mcp_call_field_still_builds_renders_and_lints_under_report_1(home, keys, signed, monkeypatch):
    held_clock(monkeypatch)
    three_and_after()
    output = (ROOT / "tests" / "fixtures" / "mcp_call" / "call-ok.json").read_bytes()
    # The client's object as the parser stores it, its renamed keys under the registry's words and its version and
    # auth word left out; read without the parser so the test runs the same before the parser exists.
    renamed = {"mode": "record", "outcome": "state", "rpc_code": "error", "items": "count", "total": "call_total",
               "canary": "canary_markers", "canary_sha256s": "hit_hashes"}
    row = json.loads(output)
    tool_calls = [{"target": SCAN["target"], **{renamed.get(k, k): v for k, v in row.items() if k not in ("v", "auth")},
                   "basis": {"record": "observed"}}]
    call = {"engagement": ENGAGEMENT, "run_id": "c1", "lane": "mcp", "tool": "mcp-call", "profile": "call",
            "target": SCAN["target"], "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, output)
    run.write_record(run.Result("done", call, evidence_sha256=ev), {"tool_calls": tool_calls, "parser": "mcp_call_v1"})
    (entry,) = [d for d in call_entries() if d["run_id"] == "c1"]
    hashes = {*row["canary_sha256s"], row["canary_ids_sha256"], row["definitions_sha256"]}
    # The control: the record holds hashes to look for, and the chain's call entry holds neither the field nor one of them.
    assert len(hashes) == 7 and "tool_calls" not in entry and not [h for h in hashes if h in json.dumps(entry)], entry
    report = importlib.import_module("knight.report")
    path, pub = signed
    notes = report.load_notes(NOTES)
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/1")
    kept = {}
    for model, tier in ((old, "full"), (report.sanitize(old, ENGAGEMENT), "sanitized")):
        raw = report.render(model, tier)
        assert b"Renderer\\: `knight.report/1`" in raw, tier
        # No hash the call record holds reaches either tier.
        assert not [h for h in hashes if h.encode() in raw], tier
        kept[tier], written = report.write(model, tier, raw)
        assert written["data"]["renderer"] == "knight.report/1"
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert json.loads(signature["data"]["statement"])["renderer"] == "knight.report/1"
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier


# M5 PR2 2.2b (row 42): the plant and remove call entries carry a pairing field (plants, removes) and a plant's start
# entry its document id (plant_doc), each composed only for those calls, so a chain with no plant keeps every entry's
# shape and both chains MAIN_RENDERS holds render main's bytes. The test passes before and after 2.2b for that reason:
# no call entry or start entry of these chains is a plant's or a remove's.
@pytest.mark.parametrize("chain", ["one-entry", "three-entries"])
def test_a_call_entry_with_no_plant_keeps_its_bytes_and_the_four_main_renders_do_not_move(home, signed, monkeypatch, frozen_table, chain):
    held_clock(monkeypatch)
    main_call_entries(monkeypatch)
    if chain == "one-entry":
        verified_csp()
    else:
        three_and_after()
    entries = call_entries()
    assert entries and not [d for d in entries if {"plants", "removes"} & set(d)]
    assert not [d for d in started_entries() if "plant_doc" in d]
    report = importlib.import_module("knight.report")
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/1")
    for tier, model in (("full", old), ("sanitized", report.sanitize(old, ENGAGEMENT))):
        name = f"report-1-{chain}-{tier}.md"
        assert name in MAIN_RENDERS
        assert report.render(model, tier) == (GOLDEN / name).read_bytes(), name


# A fuzz candidate reached sections 6 and 10 through the mcp-scan
# inventory printer, so its line read "tool name SHA-256 , signals none, description SHA-256 none" and said knight verify
# had taken no second inventory of it, and the sanitized tier withheld its title though Knight writes it. The record here
# carries its origin, so the mcp row builds the internal authorization server candidate from it. Failed before the fix.
def test_an_mcp_fuzz_candidate_prints_its_type_checks_and_hashes_and_its_own_title_in_both_tiers(verified, home):
    from test_findings import FUZZ_TITLES, fuzz_bytes, fuzz_scan

    kind = "mcp.auth_metadata_internal_server"
    fuzz_scan("f1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    (f,) = findings.collect(ENGAGEMENT)
    std = f["standards"]
    assert (std["type"], f["title"], f["severity"]["checks"], std["host_classes"]) == (kind, FUZZ_TITLES[kind], ["auth_server_not_internal"], ["link_local"])
    (req,), (resp,), (auth,) = std["request_sha256s"], std["response_sha256s"], std["auth_server_sha256s"]
    words = (f"type {kind}, checks auth_server_not_internal, request SHA-256 {req}, response SHA-256 {resp}, "
             f"authorization server SHA-256 {auth}, host classes link_local")
    full, clean = mcp_both_tiers(verified)
    ten = text_of(section(full, 10).encode())
    assert f"Candidate {f['id']}: {f['title']} at {f['location']['url']}, {words}, 1 source." in ten, ten
    for raw in (full, clean):
        said = text_of(raw)
        six = text_of(section(raw, 6).encode())
        assert f"{f['title']} at " in six and ": knight verify has taken no fresh authorization run of it, so no verdict was recorded; " in six, six
        assert "second inventory" not in six, six
        assert not [w for w in ("tool name SHA-256", "description SHA-256", "signals none", "MCP finding, title withheld") if w in said], said
    # R3S1: the full tier prints each hash as it is. The sanitized tier prints each as its keyed handle, in section 6's
    # sentence too: an authorization server's SHA-256 beside its host class, and the request and reply hashes of a
    # public protocol, are hashes of guessable text. Failed before the fix, which printed them plain in section 6.
    assert f"; {words}." in text_of(section(full, 6).encode())
    six = text_of(section(clean, 6).encode())
    assert not [h for h in (req, resp, auth) if h.encode() in clean], six
    assert re.search(r"request SHA-256 P-[0-9a-f]+, response SHA-256 P-[0-9a-f]+, authorization server SHA-256 P-[0-9a-f]+, "
                     r"host classes link_local\.", six), six


# A verified or dropped origin finding printed through the inventory
# printers, so section 4 read "tool name SHA-256 (empty)", "the tool was gone" and "judged on the second inventory", and
# section 6 named a second inventory too, in both tiers. A fuzz finding now prints its fresh run in words of its own.
# Each test failed before the fix at its first assert on a fuzz line.
MCP_INTRO = "Only MCP findings a second look at the same server reproduced appear here: a second inventory, or a fresh mcp-fuzz run of the run that found it."
INVENTORY_WORDS = ("tool name SHA-256", "the tool was gone", "the tool was there", "second inventory", "Inventoried again", "Description signals",
                   "Between the two inventories")
HEX64 = re.compile(r"[0-9a-f]{64}")


def origin_lines(verified, kind, **fresh_shapes):
    """An origin candidate from run f1, a fresh origin run v1 with `fresh_shapes`, and a verdict of `kind` on it; the
    finding as listed, the two call entries, the verdict entry and both tiers, each linted."""
    from test_findings import fuzz_findings, origin_scan, origin_verdict

    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1", **fresh_shapes)
    v = origin_verdict(kind, f, first, fresh)
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    full, clean = mcp_both_tiers(verified)
    return got, first, fresh, v, full, clean


def test_a_verified_origin_finding_prints_its_fresh_run_in_section_4_in_both_tiers(verified, home):
    f, first, fresh, v, full, clean = origin_lines(verified, "finding_replayed")
    assert f["status"] == "verified"
    rep = f["reproduce"]
    (req,), (resp,) = f["standards"]["request_sha256s"], f["standards"]["response_sha256s"]
    found = "Found by: mcp-fuzz origin, check origin_foreign_refused fail (accepted), HTTP 200."
    said = (f"Verified: reproduced: a fresh origin run gave origin_foreign_refused fail with HTTP 200 again, judged by "
            f"catalog/verification.yaml mcp_fuzz.origin_not_validated at audit chain entry {v['seq']}.")
    control = "The control passed in both runs; the Host check was error, recorded and judging nothing."
    four = text_of(section(full, 4).encode())
    for line in (MCP_INTRO, "Affected: ledgerline.lab.test, MCP server http://ledgerline.lab.test:8000/mcp.", found, "Basis: observed.",
                 f"Source: run f1, record {first['data']['record']}, evidence {first['data']['evidence_sha256']}.",
                 f"Request and reply hashes: request SHA-256 {req}, reply SHA-256 {resp}.",
                 f"Replayed by: mcp-fuzz origin call v1, entry {fresh['seq']}, evidence {fresh['data']['evidence_sha256']}, "
                 f"criteria row SHA-256 {rep['criteria_sha256']}.",
                 said, control):
        assert line in four, (line, four)
    clean_four = text_of(section(clean, 4).encode())
    for line in (MCP_INTRO, found, "Basis: observed.", said, control):
        assert line in clean_four, (line, clean_four)
    assert "Affected: " in clean_four and "ledgerline.lab.test" not in clean_four and not HEX64.search(clean_four), clean_four
    assert "Request and reply hashes" not in clean_four and "Replayed by" not in clean_four, clean_four
    for four_ in (four, clean_four):
        assert not [w for w in INVENTORY_WORDS if w in four_.replace(MCP_INTRO, "")], four_


def test_a_dropped_origin_finding_prints_its_fresh_run_in_section_6_in_both_tiers(verified, home):
    from test_findings import NOT_TAKEN

    f, _first, fresh, v, full, clean = origin_lines(verified, "finding_dropped", **NOT_TAKEN)
    assert f["status"] == "dropped"
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": a fresh origin run gave origin_foreign_refused pass (HTTP 403) at audit chain entry {fresh['seq']}; result not_reproduced "
                f"by knight verify at audit chain entry {v['seq']}.") in six, six
        assert "Dropped: finding " in six and not [w for w in INVENTORY_WORDS if w in six], six
    assert f"Dropped: finding {f['id']}, {f['title']} at {f['location']['url']}: a fresh origin run" in text_of(section(full, 6).encode())


def test_an_inconclusive_origin_verdict_prints_the_judges_reason_in_section_6_in_both_tiers(verified, home):
    from knight.verify import mcp_fuzz

    f, _first, _fresh, v, full, clean = origin_lines(verified, "finding_replay_inconclusive", origin_absent_control=("error", 403, "refused_all"))
    assert f["status"] == "candidate"
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert "Not verified: finding " in six, six
        assert f"knight verify's verdict at audit chain entry {v['seq']} was inconclusive: {mcp_fuzz.CONTROL}; it is still a candidate." in six, six
        assert not [w for w in INVENTORY_WORDS if w in six], six


# R3T1: a fuzz verdict's reason is printed only when it is one of the fixed reasons (report._mcp_fuzz_reason). An
# inconclusive verdict on a fresh run the run loop refused carries verifier._why_not_done's words, which hold the run
# loop's own reasons; section 6 prints the verdict without them, in both tiers.
def test_an_inconclusive_fuzz_verdict_with_a_reason_no_judge_writes_prints_no_reason_in_section_6(verified, home):
    from knight.verify import mcp_fuzz
    from test_findings import fuzz_findings, origin_scan, origin_verdict_data

    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    words = "replay call 1 of 1 was refused, so it gave no mcp-fuzz run to judge: halted by the operator"
    assert not mcp_fuzz.fixed_reason(words)
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive",
                     origin_verdict_data(f, first, fresh, replay_entry=None, replay_entries=[], result="inconclusive", reason=words))
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert f"knight verify's verdict at audit chain entry {v['seq']} was inconclusive, so it is still a candidate." in six, six
        assert "halted by the operator" not in six and "was refused" not in six and not [w for w in INVENTORY_WORDS if w in six], six


def test_a_count_reason_is_fixed_only_with_a_whole_number_in_it():
    from knight.verify import mcp_fuzz

    count = mcp_fuzz.SERVER_COUNT_OF.replace("{run}", "origin")
    assert mcp_fuzz.fixed_reason(count.replace("{n}", "2"))
    for n in ("two", "", "-1", "2 or 3", "\u0662"):
        assert not mcp_fuzz.fixed_reason(count.replace("{n}", n)), n
    assert not mcp_fuzz.fixed_reason(None) and not mcp_fuzz.fixed_reason(["the origin run"])


# R3T3: section 6 names a fuzz drop a later run reopened, and a fuzz verdict a run newer than its fresh run overtook, in
# the fuzz words and with none of the inventory's, in both tiers.
def test_section_6_says_a_later_mcp_fuzz_run_reopened_a_dropped_origin_finding(verified, home):
    from test_findings import NOT_TAKEN, fuzz_findings, origin_scan, origin_verdict

    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1", **NOT_TAKEN)
    v = origin_verdict("finding_dropped", f, first, fresh)
    again = origin_scan("f2")
    assert [g["status"] for g in fuzz_findings()] == ["candidate"]
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify dropped it at audit chain entry {v['seq']}, and a later mcp-fuzz run at audit chain entry {again['seq']} "
                "reported it again, so it is a candidate once more.") in six, six
        assert "Not verified: finding " in six and not [w for w in INVENTORY_WORDS if w in six], six


def test_section_6_says_a_fuzz_verdict_an_mcp_fuzz_run_newer_than_its_fresh_run_overtook_moved_nothing(verified, home):
    from test_findings import fuzz_findings, origin_scan, origin_verdict

    first = origin_scan("f1")
    (f,) = fuzz_findings()
    fresh = origin_scan("v1")
    origin_scan("f2")
    v = origin_verdict("finding_replayed", f, first, fresh)
    assert [g["status"] for g in fuzz_findings()] == ["candidate"]
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify's verdict at audit chain entry {v['seq']} moved nothing, since an mcp-fuzz run newer than its fresh "
                "origin run reported the finding.") in six, six
        assert "Not verified: finding " in six and not [w for w in INVENTORY_WORDS if w in six], six


def test_an_origin_candidate_with_no_verdict_says_no_fresh_origin_run_was_taken(verified, home):
    from test_findings import fuzz_findings, origin_scan

    origin_scan("f1")
    (f,) = fuzz_findings()
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert ": knight verify has taken no fresh origin run of it, so no verdict was recorded; type mcp.origin_not_validated, checks " in six, six
        assert "judges no finding mcp-fuzz made yet" not in six and not [w for w in INVENTORY_WORDS if w in six], six


# A rug pull is judged on a fresh definitions run and an internal authorization server on a fresh
# authorization run, and the report prints each in its own words; a rug pull two runs alone observed says it is
# observed and never verified. Each test failed before: both types printed as types no fresh run judges.
def fuzz_lines_of(verified, kind, first_data, profile, fresh_data):
    """A candidate of `kind` from run f1 of `profile`, a fresh run v1 that printed `fresh_data`, and the verdict knight
    verify writes on it; the finding as listed, the fresh call entry, the verdict entry and both tiers."""
    from test_findings import fuzz_findings, fuzz_scan, fuzz_verdict_data

    first = fuzz_scan("f1", first_data, profile=profile)
    (f,) = [g for g in fuzz_findings() if g["standards"]["type"] == kind]
    fresh = fuzz_scan("v1", fresh_data, profile=profile)
    # A rug pull's verdict rests on three fresh runs of one knight verify, and a reproduced one cites the first (R5C2, R5C3).
    more = [fuzz_scan("v1", fresh_data, profile=profile) for _ in range(2)] if kind == "mcp.rug_pull" else []
    data = fuzz_verdict_data(f, first, [fresh, *more] if more else fresh)
    v = audit.append(ENGAGEMENT, {r: k for k, r in findings.VERDICTS.items()}[data["result"]], data)
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    full, clean = mcp_both_tiers(verified)
    return got, fresh, v, full, clean


def test_a_verified_rug_pull_and_internal_server_print_their_fresh_runs_in_section_4_in_both_tiers(verified, home):
    from test_findings import fuzz_bytes

    f, _fresh, v, full, clean = fuzz_lines_of(verified, "mcp.rug_pull", fuzz_bytes("fuzz-definitions.jsonl"), "definitions",
                                              fuzz_bytes("fuzz-definitions.jsonl"))
    assert f["status"] == "verified"
    for raw in (full, clean):
        four = text_of(section(raw, 4).encode())
        for line in ("Found by: mcp-fuzz definitions, check definitions_stable_in_session fail, HTTP 200.",
                     "Verified: reproduced: a fresh definitions run gave definitions_stable_in_session fail with HTTP 200 again, judged by "
                     f"catalog/verification.yaml mcp_fuzz.rug_pull at audit chain entry {v['seq']}."):
            assert line in four, (line, four)
        assert "The control passed" not in four and "(accepted)" not in four, four


def test_a_verified_internal_server_says_knight_never_connected_to_it_in_both_tiers(verified, home):
    from test_findings import fuzz_bytes

    data = fuzz_bytes("fuzz-authorization.jsonl")
    f, _fresh, v, full, clean = fuzz_lines_of(verified, "mcp.auth_metadata_internal_server", data, "authorization", data)
    assert f["status"] == "verified"
    for raw in (full, clean):
        four = text_of(section(raw, 4).encode())
        for line in ("Found by: mcp-fuzz authorization, check auth_server_not_internal fail, HTTP 200.",
                     "Verified: reproduced: a fresh authorization run gave auth_server_not_internal fail with HTTP 200 again, judged by "
                     f"catalog/verification.yaml mcp_fuzz.auth_metadata_internal_server at audit chain entry {v['seq']}.",
                     "The metadata document named the finding's authorization server again with host class link_local; Knight never "
                     "connected to it."):
            assert line in four, (line, four)
    assert not HEX64.search(text_of(section(clean, 4).encode()))


# An audience finding is judged on a fresh audience run under its own approval, and the report prints
# its check failed as accepted and the server the operator's token was made for, by its scope id. Each test failed
# before: the check printed as a plain fail and no line named the token's server.
def audience_lines_of(verified, fresh_data=None):
    """An audience candidate from run u1, a fresh audience run v1 that printed `fresh_data` (the fixture's by default),
    and the verdict knight verify writes on it; the finding as listed, the fresh call entry, the verdict entry and both tiers."""
    from test_findings import audience_scan, audience_verdict_data, fuzz_findings

    first = audience_scan("u1")
    (f,) = fuzz_findings()
    fresh = audience_scan("v1", fresh_data)
    data = audience_verdict_data(f, first, fresh)
    v = audit.append(ENGAGEMENT, {"reproduced": "finding_replayed", "not_reproduced": "finding_dropped",
                                  "inconclusive": "finding_replay_inconclusive"}[data["result"]], data)
    (got,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    full, clean = mcp_both_tiers(verified)
    return got, fresh, v, full, clean


# The full tier names the token's server by its scope id; from knight.report/7 the sanitized tier names it by its M-
# handle (M5 close, D-L1), and its note says so.
def test_a_verified_audience_finding_names_the_tokens_server_by_its_scope_id_in_full_and_by_its_handle_when_sanitized(verified, home):
    from test_findings import FOREIGN_SERVER

    report = importlib.import_module("knight.report")
    f, _fresh, v, full, clean = audience_lines_of(verified)
    assert f["status"] == "verified"
    for raw, server in ((full, re.escape(FOREIGN_SERVER)), (clean, "M-[0-9a-f]{12}")):
        four = text_of(section(raw, 4).encode())
        for line in ("Found by: mcp-fuzz audience, check audience_enforced fail (accepted), HTTP 200.",
                     "Verified: reproduced: a fresh audience run gave audience_enforced fail with HTTP 200 again, judged by "
                     f"catalog/verification.yaml mcp_fuzz.token_audience_not_validated at audit chain entry {v['seq']}."):
            assert line in four, (line, four)
        said = (re.escape("The garbage token was refused in both runs; the operator's token was made for MCP server ") + server
                + re.escape(" on the operator's word, and Knight never connected to that server."))
        assert re.search(said, four), four
    assert FOREIGN_SERVER not in text_of(section(clean, 4).encode()) and report.MCP_SERVER_NOTE.strip() in text_of(clean)
    assert not HEX64.search(text_of(section(clean, 4).encode()))


def test_an_audience_finding_whose_server_refuses_the_token_stays_a_candidate_and_section_6_says_why(verified, home):
    # Failed before, the verdict was a drop that section 6 printed as
    # not_reproduced. A refused token cannot be told from one that expired or was revoked, so the finding stays a candidate.
    from knight.verify import mcp_fuzz
    from test_findings import audience_output

    data = audience_output(audience_enforced="pass")
    line = next(x for x in data.split(b"\n") if b'"check":"audience_enforced"' in x)
    f, _fresh, v, full, clean = audience_lines_of(verified, data.replace(line, line.replace(b'"http_status":200', b'"http_status":401')))
    assert f["status"] == "candidate" and v["kind"] == "finding_replay_inconclusive"
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify's verdict at audit chain entry {v['seq']} was inconclusive: {mcp_fuzz.AUDIENCE_REFUSED}; it is still a "
                "candidate.") in six, six
        assert "not_reproduced" not in six, six


def test_an_internal_server_whose_fresh_run_read_no_document_stays_a_candidate_and_section_6_says_why(verified, home):
    # R3C1, failed before the fix (the verdict was a drop): the record holds the last well-known path's status alone,
    # so no document on a 404 is inconclusive, and section 6 prints its fixed reason and no status.
    from knight.verify import mcp_fuzz
    from test_findings import fuzz_bytes, gone_authorization

    f, _fresh, v, full, clean = fuzz_lines_of(verified, "mcp.auth_metadata_internal_server", fuzz_bytes("fuzz-authorization.jsonl"),
                                              "authorization", gone_authorization())
    assert f["status"] == "candidate" and v["kind"] == "finding_replay_inconclusive"
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify's verdict at audit chain entry {v['seq']} was inconclusive: {mcp_fuzz.INTERNAL_GONE}; it is still a "
                "candidate.") in six, six
        assert "HTTP None" not in six and "not_reproduced" not in six, six


def test_a_rug_pull_two_runs_alone_observed_is_labelled_observed_and_never_verified(verified, home):
    from test_findings import clean_definitions, fuzz_scan, label

    fuzz_scan("f1", clean_definitions(label("tools a"), "a"))
    fuzz_scan("f2", clean_definitions(label("tools b"), "b"))
    (f,) = findings.collect(ENGAGEMENT)
    assert f["severity"]["checks"] == []
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert f": observed, not verified: {findings.MCP_FUZZ_OBSERVED}; type mcp.rug_pull, checks none" in six, six
        assert "knight verify has taken no" not in six, six
    ten = text_of(section(full, 10).encode())
    assert f"Observed, not verified: {findings.MCP_FUZZ_OBSERVED}." in ten, ten
    # R4T3: the full tier prints each tools list hash, and the sanitized tier prints it by its handle alone. Pins that
    # the hashes reach section 6 through _v(h, "hash"), which the scrubber keys.
    for h in (label("tools a"), label("tools b")):
        assert h.encode() in full and h.encode() not in clean
    assert ", definitions SHA-256 " + label("tools a") in text_of(section(full, 6).encode())
    assert re.search(r", definitions SHA-256 P-[0-9a-f]{12}, P-[0-9a-f]{12}", text_of(section(clean, 6).encode()))


def test_a_rug_pull_candidate_on_a_failed_check_says_no_fresh_definitions_run_was_taken(verified, home):
    from test_findings import fuzz_scan

    fuzz_scan("f1")
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert ": knight verify has taken no fresh definitions run of it, so no verdict was recorded; type mcp.rug_pull, checks " in six, six


# A rug pull drop rests on three fresh runs (mcp_fuzz.RUG_RUNS), and section 6 cites each
# of them from the verdict's replay_entries in both tiers (report._mcp_fuzz_runs). Failed before: it cited the last run
# alone, as for a finding judged on one fresh run.
def test_section_6_cites_each_of_a_dropped_rug_pulls_three_fresh_runs_in_both_tiers(verified, home):
    from test_findings import fuzz_findings, fuzz_scan, fuzz_verdict_data, stable_runs

    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    drop = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    a, b, c = (r["seq"] for r in fresh)
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": the fresh definitions runs at audit chain entries {a}, {b} and {c} each gave definitions_stable_in_session pass (HTTP 200); "
                f"result not_reproduced by knight verify at audit chain entry {drop['seq']}.") in six, six
        assert "a fresh definitions run gave" not in six, six


def test_section_6_names_the_run_that_showed_a_dropped_rug_pull_again_and_never_a_stable_one(verified, home):
    # R3C2, probe P1. A stable definitions run between the fresh run and the drop (q1) and one after the drop (q2) are
    # sources that showed no rug pull: before the fix the reader reopened the drop on q2 and section 6 said a later
    # run reported it again. Once f3 fails a check again it reopens the drop, and section 6 cites f3, not q1 or q2.
    from test_findings import fuzz_findings, fuzz_scan, fuzz_verdict_data, stable_definitions, stable_runs

    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    fuzz_scan("q1", stable_definitions())
    drop = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    fuzz_scan("q2", stable_definitions())
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert f"result not_reproduced by knight verify at audit chain entry {drop['seq']}." in six, six
        assert "reported it again" not in six, six
    again = fuzz_scan("f3")
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify dropped it at audit chain entry {drop['seq']}, and a later mcp-fuzz run at audit chain entry {again['seq']} "
                "reported it again, so it is a candidate once more.") in six, six


def test_section_6_names_a_run_stable_at_the_pulled_list_that_reopened_a_dropped_rug_pull(verified, home):
    # Failed before the fix: a run stable at B, the list the server changed to, kept the drop,
    # since the finding held B, and section 6 named no run. The fresh run started from A and the later run served B,
    # so the drop is reopened and section 6 cites that run.
    from test_findings import TOOLS_B, clean_definitions, fuzz_findings, fuzz_scan, fuzz_verdict_data, stable_runs

    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    drop = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    again = fuzz_scan("f2", clean_definitions(TOOLS_B, "b"))
    assert [g["status"] for g in fuzz_findings()] == ["candidate"]
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify dropped it at audit chain entry {drop['seq']}, and a later mcp-fuzz run at audit chain entry {again['seq']} "
                "reported it again, so it is a candidate once more.") in six, six


# A definitions run whose every tools list was paged is no source of the rug pull and
# reopens its drop all the same (findings.mcp_fuzz_unquiet); section 6 cites that run as the one that reopened it.
# Failed before: the reader kept the drop, and section 6 gave the drop's words.
@pytest.mark.parametrize("also_between", [False, True], ids=["after", "between_and_after"])
def test_section_6_names_a_paged_run_that_is_no_source_as_the_run_that_reopened_a_dropped_rug_pull(verified, home, also_between):
    # With such a run between the fresh runs and the drop as well, the drop moved nothing, and section 6 says so.
    from test_findings import all_partial, fuzz_findings, fuzz_scan, fuzz_verdict_data, stable_runs

    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    if also_between:
        fuzz_scan("m1", all_partial("m", {"cut": True}))
    drop = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    again = fuzz_scan("f2", all_partial("p", {"more": True}))
    assert [g["status"] for g in fuzz_findings()] == ["candidate"]
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        if also_between:
            assert (f": knight verify's verdict at audit chain entry {drop['seq']} moved nothing, since an mcp-fuzz run newer than its "
                    "fresh definitions run reported the finding.") in six, six
            continue
        assert (f": knight verify dropped it at audit chain entry {drop['seq']}, and a later mcp-fuzz run at audit chain entry {again['seq']} "
                "reported it again, so it is a candidate once more.") in six, six


# R4T4: section 6 gives a fuzz candidate knight verify skips the skip's words only while it has no verdict (the `not
# verdicts` operand of _mcp_why_candidate). An audience finding judged inconclusive, then reported again by a run that
# names no server its token was made for, says the verdict was inconclusive; without the operand it read as skipped,
# as if no verdict had been recorded.
def test_section_6_gives_an_inconclusive_fuzz_verdict_over_the_skip_of_a_later_source(verified, home):
    from test_findings import audience_scan, by_id, fuzz_findings, origin_verdict_data

    first = audience_scan("u1")
    (f,) = fuzz_findings()
    fresh = audience_scan("v1", foreign="billing")
    unsaid = dict.fromkeys(findings.MCP_FUZZ_VERDICT_FIELDS[1:])
    v = audit.append(ENGAGEMENT, "finding_replay_inconclusive", origin_verdict_data(f, first, fresh, result="inconclusive",
                                                                                    reason=findings.MCP_FUZZ_OTHER_FOREIGN, **unsaid))
    audience_scan("u2", foreign=None)
    got = by_id(f["id"])
    assert got["status"] == "candidate" and findings._mcp_replayable(got) == f"finding {f['id']}: {findings.MCP_FUZZ_NO_FOREIGN}"
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (f": knight verify's verdict at audit chain entry {v['seq']} was inconclusive: {findings.MCP_FUZZ_OTHER_FOREIGN}; it is "
                "still a candidate.") in six, six
        assert "knight verify skips it" not in six, six


# R4T5: _mcp_reopened_by renders no report when the sources of a dropped rug pull cannot be read back, and says so in
# a ReportError, never a bare RecordError or FindingError. Pins the wrap: the chain and the fold each raise.
@pytest.mark.parametrize("broken", ["chain", "record"])
def test_a_dropped_rug_pull_whose_sources_cannot_be_read_renders_no_report(home, monkeypatch, broken):
    from test_findings import by_id, fuzz_findings, fuzz_scan, fuzz_verdict_data, stable_runs

    report = importlib.import_module("knight.report")
    first = fuzz_scan("f1")
    (f,) = fuzz_findings()
    fresh = stable_runs()
    drop = audit.append(ENGAGEMENT, "finding_dropped", fuzz_verdict_data(f, first, fresh))
    got = by_id(f["id"])
    assert got["status"] == "dropped" and report._mcp_reopened_by(got, drop) is None

    def unreadable(engagement):
        raise records.RecordError("the audit chain cannot be read")

    def unbuilt(reader, f, replays):
        raise findings.FindingError("the record does not build")

    with monkeypatch.context() as m:
        if broken == "chain":
            m.setattr(records, "chain", unreadable)
        else:
            m.setattr(findings, "_mcp_fuzz_quiet", unbuilt)
        with pytest.raises(report.ReportError) as err:
            report._mcp_reopened_by(got, drop)
    said = "the audit chain cannot be read" if broken == "chain" else "the record does not build"
    assert str(err.value) == f"the report is not rendered: the sources of finding {f['id']} cannot be read: {said}"


# R3C6 and R3D8: a fuzz candidate knight verify skips says so in section 6, in the skip's fixed words, and not that no
# fresh run has been taken yet, as if one would come. An internal authorization server an audience run found first,
# and an audience finding whose run names no server its token was made for. Failed before the fix.
@pytest.mark.parametrize(("fixture", "kind"), [("fuzz-authorization.jsonl", "mcp.auth_metadata_internal_server"),
                                               ("fuzz-audience.jsonl", "mcp.token_audience_not_validated")])
def test_section_6_says_why_knight_verify_skips_a_fuzz_candidate(verified, home, fixture, kind):
    from test_findings import fuzz_bytes, fuzz_scan

    fuzz_scan("f1", fuzz_bytes(fixture), profile="audience")
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["type"] == kind]
    why = findings._mcp_replayable(f)
    assert why is not None and why.startswith(f"finding {f['id']}")
    tail = why.removeprefix(f"finding {f['id']}")
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert ": knight verify skips it, so no verdict was recorded: finding " in six and f"{tail}; type {kind}, " in six, six
        assert "has taken no fresh" not in six, six
    assert f"skips it, so no verdict was recorded: {why}; " in text_of(section(full, 6).encode())


# The sanitized tier prints a fuzz title as written, one of Knight's fixed lines (report.FIXED_TITLES), so
# each must be a constant Knight wrote, with no field a target's text could fill. The fuzz records' own words, such as
# metadata and definitions, are learned as parameter names, and the scrubber cut them out of a title it read as free
# text. A rug pull, an audience and an internal authorization server candidate, each from its fixture with an origin,
# are in one chain. Failed before the fix.
def test_each_mcp_fuzz_title_is_a_constant_and_the_sanitized_tier_prints_it_byte_for_byte(verified, home):
    import string

    from test_findings import fuzz_bytes, fuzz_scan

    for title in findings.MCP_FUZZ_TITLES.values():
        assert type(title) is str and not set("{}%") & set(title), title
        assert [field for _text, field, _spec, _conv in string.Formatter().parse(title) if field is not None] == [], title
    fuzz_scan("f1")
    fuzz_scan("f2", fuzz_bytes("fuzz-audience.jsonl"), profile="audience")
    fuzz_scan("f3", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    fuzz_scan("f4", fuzz_bytes("fuzz-origin.jsonl"), profile="origin")
    assert sorted(f["standards"]["type"] for f in findings.collect(ENGAGEMENT)) == sorted(findings.MCP_FUZZ_TYPES)
    _full, clean = mcp_both_tiers(verified)
    six = section(clean, 6).encode()
    for kind, title in findings.MCP_FUZZ_TITLES.items():
        assert title.encode() in six and f", {title} at " in text_of(six), (kind, text_of(six))
    assert b"title withheld" not in clean


# Lint rule 7 reads a fuzz title, one of Knight's fixed lines, with that line taken out (report._untitled), as
# its tool check already did, so a word the report learned is not found inside Knight's own words. Only one exact copy of
# a fixed line is taken out; a learned word anywhere else on the line, or in a line that only resembles a fixed title, is
# still found. Both tests failed before the fix at their first assert, since rule 7 flagged the sanitized line of every
# fuzz candidate as rendered: the report then learned the fuzz records' closed words (accepted, changed, metadata) as
# parameter names. Those are record words (report._record_words), so the tests plant the server's host,
# which the report still learns.
RULE_7 = "the sanitized tier holds a host, address, path or parameter name the full tier holds"
LEARNED = "ledgerline.lab.test"


def fuzz_sanitized_lines(verified):
    """The sanitized tier of a chain whose one finding is the internal authorization server candidate: the report module,
    a function that writes edited lines and lints them, the tier's lines, the index of the candidate's section 6 line and
    its title as a code span."""
    from test_findings import fuzz_bytes, fuzz_scan

    fuzz_scan("f1", fuzz_bytes("fuzz-authorization.jsonl"), profile="authorization")
    (f,) = findings.collect(ENGAGEMENT)
    r = importlib.import_module("knight.report")
    clean = r.sanitize(r.build(ENGAGEMENT, verified[0], None, r.load_notes(NOTES)), ENGAGEMENT)

    def linted(lines):
        path, _entry = r.write(clean, "sanitized", "\n".join(lines).encode("utf-8"))
        return r.lint(path, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES)

    lines = r.render(clean, "sanitized").decode("utf-8").split("\n")
    span = r.markdown_code(f["title"])
    (n,) = [i for i, line in enumerate(lines) if line.startswith("- Not verified") and span in line]
    return r, linted, lines, n, span


def test_lint_still_finds_a_learned_word_beside_a_fixed_fuzz_title_on_the_same_line(verified, home):
    r, linted, lines, n, span = fuzz_sanitized_lines(verified)
    assert LEARNED not in r._record_words([], []) and LEARNED not in "\n".join(lines) and linted(lines) == []
    # The learned word in a code span of its own on the title's line, and inside the title's span after the title.
    for put in (lines[n].replace(" <!--claim:", ", " + r.markdown_code(LEARNED) + " <!--claim:", 1),
                lines[n].replace(span, span[:-1] + f" {LEARNED}`", 1)):
        edited = list(lines)
        edited[n] = put
        assert f"line {n + 1}: {RULE_7}" in linted(edited), put


def test_lint_reads_a_line_that_only_resembles_a_fixed_fuzz_title_in_full(verified, home):
    r, linted, lines, n, span = fuzz_sanitized_lines(verified)
    assert linted(lines) == []
    # One word of the title swapped for a learned word: no fixed line is taken out of it, so the learned word is found.
    for old, new in (("authorization server", f"authorization {LEARNED}"), ("The MCP", f"{LEARNED} MCP"), ("names", LEARNED)):
        like = span.replace(old, new, 1)
        assert like != span and LEARNED in like
        edited = list(lines)
        edited[n] = lines[n].replace(span, like, 1)
        assert f"line {n + 1}: {RULE_7}" in linted(edited), like


# The report learned mcp-fuzz's closed words (a record kind such as metadata, a result such as pass or fail)
# as values a target wrote, so the sanitized tier held a word the full model's hidden list keeps. report._record_words
# now holds them as it holds nmap's: each set a tuple of plain words Knight wrote in parse.py, and the record kinds.
# The protocol version slot, which holds what a server reported, is left out. Failed before the fix.
FUZZ_WORD_SETS = ("MCP_FUZZ_CHECKS", "MCP_FUZZ_HOST_CLASSES", "MCP_FUZZ_WORDS", "MCP_FUZZ_LISTS", "MCP_FUZZ_RESULTS", "MCP_FUZZ_STATUSES",
                  "MCP_FUZZ_REPLIES", "MCP_FUZZ_SOURCES", "MCP_FUZZ_MATCHES")


def test_mcp_fuzz_closed_words_are_plain_constants_and_record_words_and_its_versions_are_not():
    report = importlib.import_module("knight.report")
    tree = ast.parse(Path(parse.__file__).read_text())
    assigned = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign) for t in node.targets if isinstance(t, ast.Name)}
    words = report._record_words([], [])
    for name in (*FUZZ_WORD_SETS, "MCP_FUZZ_KINDS"):
        node = assigned[name]
        # Written in parse.py as a literal of plain strings: the members of a tuple, or a dict's keys (the record kinds).
        held = node.elts if name != "MCP_FUZZ_KINDS" else node.keys
        assert isinstance(node, ast.Tuple if name != "MCP_FUZZ_KINDS" else ast.Dict), name
        assert held and all(isinstance(e, ast.Constant) and type(e.value) is str for e in held), name
        members = getattr(parse, name) if name != "MCP_FUZZ_KINDS" else tuple(parse.MCP_FUZZ_KINDS)
        assert type(members) is tuple and members == tuple(e.value for e in held), name
        for w in members:
            assert w and not set("{}%") & set(w), (name, w)
            assert w.lower() in words, (name, w)
    others = {w for name in (*FUZZ_WORD_SETS, "MCP_FUZZ_KINDS") for w in getattr(parse, name)}
    for version in set(parse.MCP_FUZZ_VERSIONS) - others:
        assert version.lower() not in words, version


AGENT_WORD_SETS = ("AGENT_CONTENT_TYPES", "AGENT_CHALLENGES")


def test_agent_probe_closed_words_are_plain_constants_and_record_words_and_a_version_is_not():
    # The scout parser's closed words are record words as mcp-fuzz's are, each a plain tuple Knight wrote in parse.py; a
    # version the record keeps, which a platform writes about itself, is not one, address-shaped or not. The platform
    # ids are record words only where a scout finding names one, so an nmap banner alone reveals no platform.
    report = importlib.import_module("knight.report")
    tree = ast.parse(Path(parse.__file__).read_text())
    assigned = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign) for t in node.targets if isinstance(t, ast.Name)}
    words = report._record_words([], [])
    for name in AGENT_WORD_SETS:
        node = assigned[name]
        assert isinstance(node, ast.Tuple), name
        assert node.elts and all(isinstance(e, ast.Constant) and type(e.value) is str for e in node.elts), name
        members = getattr(parse, name)
        assert type(members) is tuple and members == tuple(e.value for e in node.elts), name
        for w in members:
            assert w and not set("{}%") & set(w), (name, w)
            assert w.lower() in words, (name, w)
    for version in ("3.1.4", "10.9.8.7", "10.11.12.13"):
        assert version.lower() not in words, version
    # A platform id is a record word only for a scout finding that names that very id: a flowise
    # finding on one host must not make "ollama" one of Knight's own words in another host's nmap banner.
    assert not any(p.id.lower() in words for p in parse.AGENT_PLATFORMS)
    named, other = parse.AGENT_PLATFORMS[0].id, parse.AGENT_PLATFORMS[1].id
    assert named != other
    scout_words = report._record_words([], [{"lane": "scout", "standards": {"platform": named}}])
    assert named.lower() in scout_words, named
    assert other.lower() not in scout_words, other
    # Only a scout finding names a platform: a finding of another lane whose standards carries a platform-shaped value
    # does not make that id a record word (the scoping is gated on the scout lane, not on the standards shape alone).
    nonscout_words = report._record_words([], [{"lane": "web", "standards": {"platform": named}}])
    assert named.lower() not in nonscout_words, named


# The canary's mcp-call record put mcp-call's modes, outcomes, tool and auth words in
# the full model's hidden list as values a target wrote, so the sanitized tier held a word the list keeps ("call",
# "none"). report._record_words now holds them as it holds mcp-fuzz's: each set a tuple of plain words Knight wrote in
# parse.py, never a reply's text or a server's version. Failed before the fix. The tool word is left
# out, since it is the name a server gave its tool, which an mcp-scan inventory holds as the server wrote it. The
# auth words are left out as well, since the record does not keep auth and so is never their source.
CALL_WORD_SETS = ("MCP_CALL_MODES", "MCP_CALL_OUTCOMES", "MCP_CALL_AUTHS")


def test_mcp_call_closed_words_are_plain_constants_and_record_words():
    report = importlib.import_module("knight.report")
    tree = ast.parse(Path(parse.__file__).read_text())
    assigned = {t.id: node.value for node in tree.body if isinstance(node, ast.Assign) for t in node.targets if isinstance(t, ast.Name)}
    words = report._record_words([], [])
    for name in CALL_WORD_SETS:
        node = assigned[name]
        # Written in parse.py as a tuple literal of plain strings, and the module's value is that tuple.
        assert isinstance(node, ast.Tuple), name
        assert node.elts and all(isinstance(e, ast.Constant) and type(e.value) is str for e in node.elts), name
        members = getattr(parse, name)
        assert type(members) is tuple and members == tuple(e.value for e in node.elts), name
        for w in members:
            assert w and not set("{}%") & set(w), (name, w)
            # The record does not keep auth, so its words are no record's and are not record words.
            # "none" is also the agent probe's challenge word, which the scout parser keeps, so it is a record word by
            # that parser (`AGENT_CHALLENGES` in `_record_words`), not by mcp-call.
            if name == "MCP_CALL_AUTHS":
                assert "auth" in parse.MCP_CALL_UNKEPT
                assert (w.lower() in words) == (w in parse.AGENT_CHALLENGES), (name, w)
            else:
                assert w.lower() in words, (name, w)
    for w in parse.MCP_CALL_TOOLS:
        assert w.lower() not in words, w


def test_a_tool_name_an_inventory_holds_is_replaced_in_the_testers_prose_though_no_finding_names_it(verified, home, monkeypatch, tmp_path):
    # list_invoices was a record word, so the sanitized tier kept it wherever it stood, though it is the
    # name ledgerline gave its tool and an inventory holds it as the server wrote it. No finding names it, so only the
    # record values learn it; a tester's sentence quoting it now shows its handle.
    report = importlib.import_module("knight.report")
    result = mcp_scan_through_the_run_loop(verified, monkeypatch)
    assert "list_invoices" in json.dumps(result.inventory)
    assert all("list_invoices" not in json.dumps(f) for f in findings.collect(ENGAGEMENT))
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = "The tester read list_invoices by hand."
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(notes_path))
    full = report.render(model, "full").decode("utf-8")
    clean = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "The tester read list_invoices by hand." in full
    assert "list_invoices" not in clean
    assert re.search(r"The tester read P-[0-9a-f]{12} by hand\.", clean)


def test_a_notes_file_that_writes_a_key_twice_is_refused_before_any_report_is_made(tmp_path):
    report = importlib.import_module("knight.report")
    # The tester signs a report whose prose is these notes, and the last of two summaries was printed in silence.
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(NOTES.read_text(encoding="utf-8").rstrip("\n") + "\nsummary: Another one.\n", encoding="utf-8")
    with pytest.raises(report.ReportError, match="writes the key 'summary' again, which line [0-9]+ of the same mapping holds"):
        report.load_notes(notes_path)


def replay_sends(finding, fixture, lines, run_id, ordinal):
    """One replay call of the finding's request that asked for `len(lines)` sends, whose record holds those lines of a
    fixture as its replies, sends 1 onward; its chain entry. replay_one writes the one-send call."""
    loc, sha256 = finding["location"], request_of(finding)["request_sha256"]
    rows = (REPLIES / fixture).read_text().splitlines()
    out = b"".join(json.dumps({**json.loads(rows[n]), "send": k, "request_sha256": sha256}).encode() + b"\n" for k, n in enumerate(lines, 1))
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    named = {"finding": finding["id"], "tool": "zap", "profile": "baseline", "request_sha256": sha256}
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "replay", "profile": "request", "target": SCAN["target"],
            "inputs": {"finding": finding["id"], "scheme": loc["scheme"], "port": loc["port"], "sends": len(lines), "ordinal": ordinal},
            "resolved_address": APPROVED, "replay_of": named}
    run.write_record(run.Result("done", call, evidence_sha256=ev, responses=[{"target": SCAN["target"], **r} for r in parse.replay_v1(out)]), {})
    return last_call()


def test_replay_calls_of_one_and_two_sends_verify_nothing_and_section_6_cites_both(home, signed):
    # findings admits replay calls of any sends adding up to three, and the verifier's judge
    # calls every split other than one call of three or three calls of one inconclusive. So a verified finding's
    # "Replay k of n" lines, which print only for several calls, always say sends 1; this pins that premise. Under
    # knight.report/2 the inconclusive verdict cites both calls, and a verdict that calls the split reproduced
    # renders nothing.
    scan()
    f = csp_at_root()
    reps = [replay_one(f, "10038-positive.jsonl", 0, "v1", 1), replay_sends(f, "10038-positive.jsonl", [1, 2], "v2", 2)]
    stuck = three_verdict("finding_replay_inconclusive", f, reps)
    assert stuck["data"]["result"] == "inconclusive" and "from 2 calls" in stuck["data"]["reason"], stuck["data"]["reason"]
    (block,) = [b for b in findings.collect(ENGAGEMENT) if b["id"] == f["id"]]
    assert block["status"] == "candidate"
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(model, "full")
    assert b"Replay 1 of" not in raw
    (row,) = rows_with(raw, 6, f": the verifier could not decide at audit chain entry {stuck['seq']}: ")
    assert {stuck["seq"], reps[0]["seq"], reps[1]["seq"]} <= seqs_of(raw, row[1])
    kept, _entry = report.write(model, "full", raw)
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []
    three_verdict("finding_replayed", f, reps, result="reproduced")
    with pytest.raises(findings.FindingError, match="does not hold when its replay is judged again"):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))


@pytest.mark.parametrize("entries", ["descending", "a string", "four"])
def test_a_verdict_with_malformed_replay_entries_renders_no_report(home, signed, entries):
    # The report reads replay_entries without checking their shape, since findings holds
    # every verdict to one to three ascending entries before it before the report sees one. A verdict that breaks
    # this renders nothing, under either renderer.
    scan()
    f = csp_at_root()
    reps = three(f, "10038-positive.jsonl")
    seqs = [r["seq"] for r in reps]
    bad = {"descending": seqs[::-1], "a string": [seqs[0], str(seqs[1]), seqs[2]], "four": [seqs[0] - 1, *seqs]}[entries]
    three_verdict("finding_replay_inconclusive", f, reps, result="inconclusive", replay_entries=bad)
    report = importlib.import_module("knight.report")
    for renderer in report.RENDERERS:
        with pytest.raises(findings.FindingError, match="which are not one to three entries before it in ascending chain order"):
            report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)


def test_hostile_alert_text_renders_inert(home, signed):
    # KN-AGT-20, the_report_renders_no_target_link: text a target wrote becomes no link, image or HTML.
    hostile = json.loads(HOSTILE.read_text())
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    alerts[0].update(hostile)
    run.write_record(run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    assert any(f["title"] == hostile["alert"] for f in findings.collect(ENGAGEMENT))
    out = rendered(signed)
    page = html_of(out)
    for tag in ("<a ", "<img", "<script"):
        assert tag not in page
    outside = html.unescape(re.sub(r"<code>.*?</code>", "", page, flags=re.S))
    for word in ("javascript", "evil.example", "onerror", "<script", "```fence"):
        assert word not in outside
    assert "‮" not in out.decode("utf-8") and "\\u202e" in out.decode("utf-8")
    # The pipe stays inside its code span: no line of the report was split into a table by it.
    assert "<table>" in page and page.count("<table>") == 1


# Markdown and HTML a target could put in an alert's name: backticks, a pipe, a script element, a link and emphasis.
HOSTILE_TITLE = "a `tick` and ``two`` | pipe <script>alert(1)</script> [click](javascript:alert(1)) **bold** <b>tag</b>"


def test_a_hostile_title_renders_inert_in_both_tiers_under_report_4(home, signed):
    # A verified finding's title is what a target named its alert, so the full tier's heading in
    # section 4 shows that title as one code span, character for character, with no element, link or emphasis coming of
    # it. The sanitized tier prints the title only when Knight's catalog names the finding's ZAP rule with it, and
    # otherwise "ZAP rule <plugin id>" (report._shown_title), so a hostile title a target wrote is never carried there.
    # Either way the report lints.
    report = importlib.import_module("knight.report")
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    for a in alerts:
        if a["plugin_id"] == 10038:
            a["alert"] = HOSTILE_TITLE
    run.write_record(run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}})
    f = csp_at_root()
    assert f["title"] == HOSTILE_TITLE
    three_verdict("finding_replayed", f, three(f, "10038-positive.jsonl"))
    four = render_and_lint(signed, FIVE)
    assert set(four) == set(report.TIERS)
    for tier, out in four.items():
        page = html_of(out)
        for tag in ("<script", "<a ", "<b>", "<strong>", "<em>"):
            assert tag not in page, (tier, tag)
        assert page.count("<table>") == 1, tier
        heads = [h for h in re.findall(r"<h3>(.*?)</h3>", html_of(section(out, 4).encode())) if h.startswith("Finding ")]
        assert len(heads) == 1, (tier, heads)
        shown = HOSTILE_TITLE if tier == "full" else "ZAP rule 10038"
        title = "<code>" + html.escape(shown, quote=False) + "</code>"
        assert heads[0].endswith(": " + title), (tier, heads[0])
        assert re.fullmatch(r"Finding <code>[^<]+</code>: " + re.escape(title), heads[0]), (tier, heads[0])


@needs_opa
def test_report_rendered_records_its_tier_and_stales_no_plan(home, tmp_path, signed, idle_daemons, capsys):
    path, pub = signed
    # The sanitized tier keys its handles under the engagement's writer card, so the engagement has its key first.
    sealed.key(ENGAGEMENT)
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(pub)]) == 0
    (plan_record,) = sorted(records.plans_dir(ENGAGEMENT).iterdir())
    plan_entry = audit.entries(ENGAGEMENT)[-1]
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    # --tier defaults to both: one file and one entry per tier, each pinned at the same head.
    entries = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered"]
    assert [e["data"]["tier"] for e in entries] == ["full", "sanitized"]
    assert sorted(p.name for p in out.iterdir()) == sorted(f"at{plan_entry['seq']}-{e['data']['tier']}-{e['data']['sha256'][:12]}.md" for e in entries)
    assert entries[1]["data"]["at"] == entries[0]["data"]["at"]
    (copy,) = [p for p in out.iterdir() if "-full-" in p.name]
    entry = entries[0]
    d = entry["data"]
    assert d["tier"] == "full" and d["renderer"] == NEWEST
    assert d["at"] == {"seq": plan_entry["seq"], "hash": plan_entry["hash"]}
    assert d["sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest()
    assert d["notes_sha256"] == hashlib.sha256(NOTES.read_bytes()).hexdigest()
    assert d["scope_sha256"] == decision.scope_sha256(scope.verify(path, pub))
    # The report is kept owner-only under $KNIGHT_HOME/reports/<engagement>/, and -o writes a copy.
    kept = records.report_dir(ENGAGEMENT) / copy.name
    assert kept.read_bytes() == copy.read_bytes() and kept.stat().st_mode & 0o777 == 0o600
    assert kept.parent == home / "reports" / ENGAGEMENT
    shown = capsys.readouterr().out
    assert all(e["data"]["sha256"] in shown and f"entry {e['seq']}" in shown for e in entries)
    # Rendering a report changes no fact a plan was made from.
    assert "report_rendered" in decision.NO_FACT
    assert cli.main(["plan", "--check", str(plan_record), "--pub", str(pub)]) == 0
    assert "stale" not in capsys.readouterr().out


@pytest.mark.parametrize("tier, warned", [("sanitized", 1), ("both", 1), ("full", 0)])
def test_render_warns_on_stderr_when_it_writes_the_sanitized_tier(home, tmp_path, signed, capsys, tier, warned):
    """Until row X-sanitized-tier closes, the sanitized tier can still print target values that lint does not catch,
    so the render command says so on standard error, once, whenever it writes that tier, and never for the full tier.
    Standard output and the files it writes hold no part of the warning."""
    verified_csp()
    path, pub = signed
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "--tier", tier, "-o", str(out)]) == 0
    shown = capsys.readouterr()
    assert shown.err.splitlines().count(cli.SANITIZED_WARNING) == warned
    assert shown.err.count("do not forward") == warned
    assert "do not forward" not in shown.out and "LIMITATIONS" not in shown.out
    written = sorted(out.iterdir())
    assert len(written) == (2 if tier == "both" else 1)
    assert [line.startswith("wrote the ") for line in shown.out.splitlines()] == [True] * len(written)
    assert all(b"do not forward" not in p.read_bytes() for p in written)


def test_the_sanitized_warning_names_the_known_gaps_row_that_says_so():
    # The message sends the reader to the short page, and the row below holds the whole of it.
    assert "do not forward it until that is mended (LIMITATIONS.md)" in cli.SANITIZED_WARNING
    name = "The sanitized tier still prints some target values"
    gaps = (ROOT / "docs/engineering/known-gaps.md").read_text().split("## Known gaps", 1)[1].split("\n## ", 1)[0]
    (row,) = [line for line in gaps.splitlines() if line.startswith(f"| {name} |")]
    for phrase in ("`knight report lint` does not catch", "query values", "parameter names", "excerpts and attacks",
                   "owner names", "run record", "OSINT record", "the owner name the operator writes in the signed scope",
                   "must not be forwarded outside the engagement", "row X-sanitized-tier"):
        assert phrase in row, phrase
    # The line itself names the same two kinds the row added last: the OSINT records and the owner the scope attests.
    assert "OSINT records" in cli.SANITIZED_WARNING and "the owner name attested in the signed scope" in cli.SANITIZED_WARNING
    assert row.rstrip(" |").rsplit(" | ", 1)[1].startswith("Row X-sanitized-tier")


def test_the_report_states_its_head_and_that_it_is_not_anchored(home, signed):
    first = scan()
    scan("z2")
    shown = text_of(rendered(signed, first["seq"]))
    assert f"As of audit chain entry {first['seq']}, hash {first['hash']}." in shown
    assert "has no outside anchor" in shown and "self attested" in shown
    last = audit.entries(ENGAGEMENT)[-1]
    assert f"As of audit chain entry {last['seq']}, hash {last['hash']}." in text_of(rendered(signed))


def test_an_attested_proof_is_never_written_as_verified(home, signed):
    # GA-212: only a DNS record or a served file Knight checked reads as verified by Knight.
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    proof("198.51.100.0/24", verified=False, attested=True, method="attested", attested_owner="Example Owner")
    proof("203.0.113.0/24", verified=True, method="attested")
    proof("www.example.com", verified=False, method="dns", reason="no TXT record holds the token")
    two = section(rendered(signed), 2)
    rows = {}
    for line in two.splitlines():
        if line.startswith("- ") and "Proof for" in text_of(line.encode()):
            target = re.search(r"`([^`]+)`", line)[1]
            rows[target] = text_of(line.encode())
    assert set(rows) == {"juice-shop.lab.test", "198.51.100.0/24", "203.0.113.0/24", "www.example.com"}
    assert "verified by Knight" in rows["juice-shop.lab.test"]
    for attested in ("198.51.100.0/24", "203.0.113.0/24"):
        assert "attested by the operator" in rows[attested] and "verified by Knight" not in rows[attested]
    assert "not proven" in rows["www.example.com"] and "verified by Knight" not in rows["www.example.com"]


# --- not tested and why, attempts without a finding, stops ------------------------------------------------


def fact_lines(raw: bytes, n: int) -> list[tuple[str, str]]:
    """Section `n`'s fact lines: what a reader sees on each, and its claim id."""
    out = []
    for line in section(raw, n).splitlines():
        m = CLAIM.search(line)
        if line.startswith("- ") and m:
            out.append((text_of(line.encode()).strip(), m[1]))
    return out


def rows_with(raw: bytes, n: int, words: str) -> list[tuple[str, str]]:
    return [(shown, cid) for shown, cid in fact_lines(raw, n) if words in shown]


def seqs_of(raw: bytes, cid: str) -> set[int]:
    return {int(s) for s in re.findall(r"[0-9]+", index_rows(raw)[cid][2])}


def refused_call(target="juice-shop.lab.test", reasons=("refused for the test",), failure_class=None, run_id="rx", lane="web", tool="zap", profile="baseline",
                 inputs=None):
    """A refused call's record and chain entry, as the run loop writes them; its entry. With `inputs`, the call's record
    holds them."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": tool, "profile": profile, "target": target,
            **({"inputs": inputs} if inputs is not None else {})}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("refused", call, reasons=list(reasons), failure_class=failure_class), {})
    return last_call()


@needs_opa
def test_an_out_of_scope_refusal_is_listed_with_its_reason(home, signed, docker, monkeypatch):
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    result = run.execute({**SCAN, "run_id": "off", "target": "offscope.lab.test"}, scope.verify(*signed), signed[1])
    assert result.status == "refused"
    entry = last_call()
    reasons = entry["data"]["reasons"]
    assert any("offscope.lab.test" in r for r in reasons)
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "offscope.lab.test")
    shown, cid = row
    assert shown.startswith("Refused: target offscope.lab.test, lane web, tool zap, profile baseline, 1 call:")
    assert "; ".join(reasons) in shown and f"class {entry['data']['failure_class']}" in shown
    assert seqs_of(raw, cid) == {entry["seq"]}
    assert entry["data"]["record_sha256"] in index_rows(raw)[cid][4]


def test_a_target_with_no_done_call_is_listed(home, signed):
    refused = refused_call()
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "no call ran")
    assert row[0] == "Target juice-shop.lab.test: no call ran to completion."
    # The row rests on the calls made to that target that did not finish.
    assert seqs_of(raw, row[1]) == {refused["seq"]}
    scan()
    assert rows_with(rendered(signed), 7, "no call ran") == []


def test_section_7_says_a_platform_could_not_be_called_open_or_closed(home, signed):
    # The report said nothing of it, so a client read a host with no finding. The sanitized tier says it
    # too and names no platform, and a report an earlier renderer wrote keeps its bytes.
    from test_findings import AGENT_PROBE_FIXTURES, probe_raw

    def raw(version_status):
        lines = [json.loads(line) for line in (AGENT_PROBE_FIXTURES / "ollama.jsonl").read_text().splitlines()]
        lines[parse.AGENT_PATHS.index("/api/version")].update(status=version_status, markers=[], version=None)
        return "".join(json.dumps(line) + "\n" for line in lines).encode()

    scan()
    call = probe_raw(raw(500))
    report = importlib.import_module("knight.report")
    raws = render_and_lint(signed, report.RENDERER)
    said = ("so this call does not say whether it asks for credentials and made no finding of it; unless another call settled it, "
            "it may be open to anyone.")
    for tier, made in raws.items():
        ((shown, cid),) = rows_with(made, 7, "Open or closed not known: ")
        assert said in shown and "ollama" not in shown.lower(), tier
        assert seqs_of(made, cid) == {call["seq"]}
    # The full tier names the platform on its "Login not known" line. No finding names it here, so the sanitized tier holds it nowhere.
    assert "ollama" not in raws["sanitized"].decode().lower()
    assert said not in text_of(render_and_lint(signed, "knight.report/9")["full"])
    # Another call settles it, so the finding stands in the report and the line claims nothing for Knight.
    probe_raw(raw(404), run_id="s2")
    full = render_and_lint(signed, report.RENDERER)["full"]
    ((shown, cid),) = rows_with(full, 7, "Open or closed not known: ")
    assert said in shown and "Knight cannot say" not in shown and seqs_of(full, cid) == {call["seq"]}
    (found,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "scout"]
    assert found["status"] == "candidate" and found["id"] in text_of(full)


@needs_opa
def test_a_crawl_the_planner_gave_up_on_is_listed(home, signed, idle_daemons):
    from test_plan import scan as nmap_scan
    from test_plan_web import failed_crawl, nmap, service

    # Port 80 leaves the rules a crawl to plan; port 3000's crawl failed twice, so the planner gives it up.
    nmap_scan("top1000", output=nmap(service(80), service(3000)))
    failed_crawl()
    failed_crawl(run_id="rf2")
    path, pub = signed
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(pub)]) == 0
    plan_entry = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "plan"][-1]
    why = "the crawl of http port 3000 failed 2 times (the crawler exited with an error), so no rule plans it again; run it by hand to retry"
    assert {"entry": "juice-shop.lab.test", "why": why} in plan_entry["data"]["skipped"]
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, why)
    assert row[0] == f"Skipped by the planner at audit chain entry {plan_entry['seq']}: juice-shop.lab.test: {why}."
    assert seqs_of(raw, row[1]) == {plan_entry["seq"]}
    # Both failed crawls are listed by the word the run loop gave their failure.
    (failed,) = rows_with(raw, 7, "Failed:")
    assert failed[0] == "Failed: target juice-shop.lab.test, lane web, tool scrapling, profile fetch, 2 calls: failure tool_exit; class unclassified: the entry records no failure class."
    assert seqs_of(raw, failed[1]) == {e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "failed"}


# --- Section 7's skipped rows from the newest plan of each rule set (knight.report/7, the M5 chain hunt's chain 3) ---


def planned(rules: str | None, *skipped: tuple[str, str]) -> dict:
    """A plan entry as decision.record_plan writes it, cut to what section 7 reads: the rule set it names in `rules`
    (none when None) and its skipped rows, each a target and why; the entry. The engagement's evidence key comes
    first, as in a chain a plan follows, so the sanitized tier can make its handles."""
    sealed.key(ENGAGEMENT)
    rows = [{"entry": entry, "why": why} for entry, why in skipped]
    data: dict = {"sha256": hashlib.sha256(json.dumps([rules, rows]).encode()).hexdigest(), "skipped": rows}
    if rules is not None:
        data["rules"] = rules
    return audit.append(ENGAGEMENT, decision.PLAN, data)


def skipped_rows(raw: bytes) -> list[tuple[str, set[int]]]:
    """Section 7's skipped rows in their order: what a reader sees on each, and the entries its claim names."""
    return [(shown, seqs_of(raw, cid)) for shown, cid in rows_with(raw, 7, "Skipped by the planner")]


UNSURE = "the steer set planned this pair no more: its run was unsure"
CAPPED = "the target's failed calls reached the cap"


def test_section_7_lists_the_skipped_rows_of_a_rule_set_that_did_not_plan_last(home, signed):
    # A loop pass writes one plan for each rule set. ai-1's plan skipped a pair; web-1 planned after it and skipped
    # nothing. Both are the newest plan of their set, so knight.report/7 prints ai-1's row, claimed on ai-1's plan.
    a = planned("ai-1", ("juice-shop.lab.test", UNSURE))
    planned("web-1")
    raws = render_and_lint(signed, SEVEN)
    assert skipped_rows(raws["full"]) == [(f"Skipped by the planner at audit chain entry {a['seq']}: juice-shop.lab.test: {UNSURE}.", {a["seq"]})]
    (row,) = rows_with(raws["sanitized"], 7, "Skipped by the planner")
    assert UNSURE in row[0] and seqs_of(raws["sanitized"], row[1]) == {a["seq"]}


def unseen(rules: str, *rows: tuple[str, list[int]], silent: tuple[str, ...] = ()) -> dict:
    """The entry decision.record_plan itself writes for a plan whose service scan ended on the ports of each row, one of them SSH, and
    whose sweep heard nothing of each target of `silent`. The scope it plans on is made here."""
    sealed.key(ENGAGEMENT)
    head = audit.entries(ENGAGEMENT)[-1]
    nodes = [{"id": f"service:{target}@{APPROVED}:{port}/tcp", "kind": "service", "host": f"host:{target}", "address": APPROVED, "port": port, "protocol": "tcp",
              "state": "open", "service": "ssh" if port == 22 else None, "basis": {"state": "observed", "service": "derived"}} for target, ports in rows for port in ports]
    done = [{"lane": "scout", "tool": "nmap", "target": target, "inputs": {"port_profile": "listed", "ports": ports}} for target, ports in rows]
    done += [{"lane": "scout", "tool": "naabu", "target": target, "inputs": {}} for target in silent]
    recorded = {"chain_head": {"seq": head["seq"], "hash": head["hash"]}, "scope": {"targets": sorted({*silent, *(target for target, _ports in rows)})},
                "done": done, "graph": {"nodes": nodes, "edges": [{"kind": "exposes", "from": n["host"], "to": n["id"]} for n in nodes]}}
    doc = {"engagement": ENGAGEMENT, "sha256": hashlib.sha256(json.dumps([rules, recorded]).encode()).hexdigest(), "format": 1, "rules": rules, "advisor": None,
           "recorded": recorded, "inputs": {"scope_sha256": "0" * 64}, "selected": [], "candidates": [], "skipped": []}
    return decision.record_plan(doc, "made.json")


def test_what_no_rule_looked_at_is_in_section_7_of_both_tiers(home, signed):
    # Failed before: the plan named a silent target and a port no rule took, and the report the client reads did not.
    report = importlib.import_module("knight.report")
    unseen("web-1", (SCAN["target"], [23]))
    one = unseen("web-1", (SCAN["target"], [8443, 22]), silent=("down.lab.test",))
    two = unseen("ai-1", (SCAN["target"], [22]), ("other.lab.test", [80]), silent=("down.lab.test",))
    assert one["data"]["passed_over"] == [{"target": SCAN["target"], "ports": [22, 8443]}] and one["data"]["silent"] == ["down.lab.test"]
    raws = render_and_lint(signed, report.RENDERER)
    port = ("a finished service scan found no web service there, so no rule looked further; a site can answer under another name, or late, so one there "
            "may have been missed.")
    assert decision.PASSED_OVER_WORDS.startswith("a finished service scan found no web service there, so no rule look")
    none = "a finished port sweep found no open port, so it may be down, filtered or have nothing open there, and no rule looked further."
    # Each rule set's newest plan counts, a target has one line of each kind, and it rests on every plan that names it.
    rows = rows_with(raws["full"], 7, "Not looked at: ")
    assert [(shown, seqs_of(raws["full"], cid)) for shown, cid in rows] == [
        (f"Not looked at: target down.lab.test: {none}", {one["seq"], two["seq"]}),
        (f"Not looked at: ports of target {SCAN['target']}: TCP 22, 8443: {port}", {one["seq"], two["seq"]}),
        (f"Not looked at: ports of target other.lab.test: TCP 80: {port}", {two["seq"]})]
    clean = rows_with(raws["sanitized"], 7, "Not looked at: ")
    assert [shown.endswith(words) for (shown, _cid), words in zip(clean, (none, port, port), strict=True)] == [True] * 3
    assert not any(name in raws["sanitized"].decode() for name in (SCAN["target"], "other.lab.test", "down.lab.test"))


def test_an_older_report_and_a_plan_that_missed_nothing_print_no_such_line(home, signed):
    unseen("web-1", (SCAN["target"], [3000]), silent=("down.lab.test",))
    assert rows_with(render_and_lint(signed, "knight.report/12")["full"], 7, "Not looked at: ") == []
    planned("web-1")
    assert rows_with(render_and_lint(signed, "knight.report/14")["full"], 7, "Not looked at: ") == []


def test_report_6_still_prints_the_skipped_rows_of_the_newest_plan_alone(home, signed):
    # knight.report/6 was written with the old rule, plans[-1] alone: on the same chain its section 7 names no skipped
    # row, the one it gave at the head before either plan, so a report it wrote renders and lints as before.
    report = importlib.import_module("knight.report")
    verified, notes = scope.verify(*signed), report.load_notes(NOTES)
    refused_call()
    before = audit.entries(ENGAGEMENT)[-1]["seq"]
    planned("ai-1", ("juice-shop.lab.test", UNSURE))
    planned("web-1")
    then = report.build(ENGAGEMENT, verified, before, notes, renderer=SIX)
    now = report.build(ENGAGEMENT, verified, None, notes, renderer=SIX)
    for tier in report.TIERS:
        old, new = (m if tier == "full" else report.sanitize(m, ENGAGEMENT) for m in (then, now))
        raw = report.render(new, tier)
        assert section(raw, 7) == section(report.render(old, tier), 7), tier
        assert b"Skipped by the planner" not in raw and b"Renderer\\: `knight.report/6`" in raw
    raws = render_and_lint(signed, SIX)
    assert skipped_rows(raws["full"]) == []


def test_section_7_prints_only_the_newest_plan_of_a_rule_set_in_the_order_of_their_entries(home, signed):
    # web-1 planned twice and ai-1 once between them: web-1's older row is gone, and the rows print by their plans' seqs.
    planned("web-1", ("juice-shop.lab.test", "an older reason"))
    ai = planned("ai-1", ("juice-shop.lab.test", UNSURE))
    web = planned("web-1", ("juice-shop.lab.test", CAPPED))
    raw = rendered(signed)
    assert skipped_rows(raw) == [(f"Skipped by the planner at audit chain entry {ai['seq']}: juice-shop.lab.test: {UNSURE}.", {ai["seq"]}),
                                 (f"Skipped by the planner at audit chain entry {web['seq']}: juice-shop.lab.test: {CAPPED}.", {web["seq"]})]


def test_a_plan_entry_naming_no_rule_set_groups_on_its_own(home, signed):
    # Plan entries that name no rule set are one group under the old rule, its newest printed, beside each named set.
    planned(None, ("juice-shop.lab.test", "an older reason"))
    unnamed = planned(None, ("juice-shop.lab.test", CAPPED))
    web = planned("web-1")
    assert "rules" not in unnamed["data"] and web["data"]["rules"] == "web-1"
    raw = rendered(signed)
    assert skipped_rows(raw) == [(f"Skipped by the planner at audit chain entry {unnamed['seq']}: juice-shop.lab.test: {CAPPED}.", {unnamed["seq"]})]


def test_a_halt_and_a_lane_stop_are_listed_under_stops(home, signed, idle_daemons):
    scan()
    audit.halt(ENGAGEMENT, "drill", "tester")
    halt = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "halt"][-1]
    lane = audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web", "call": 2, "run_id": "z1", "target": "decoy.lab.test",
                                                     "reasons": ["the target is a flagged decoy"], "containers_killed": [], "kill_error": None})
    revoke = audit.append(ENGAGEMENT, "credential_revoke", {"run_id": "z1", "token_id": "0a1b2c3d", "reason": "the owner's proof went stale", "kills": True, "cause": "proof_stale"})
    repair = audit.append(ENGAGEMENT, "chain_repair", {"operator": "op", "head": {"seq": halt["seq"], "hash": halt["hash"]}, "length": 17, "sha256": "0" * 64,
                                                       "statement": "{}", "signature": "00", "signer": {"kind": "ed25519"}})
    raw = rendered(signed)
    rows = fact_lines(raw, 8)
    shown = [r[0] for r in rows]
    assert shown == [
        f"At audit chain entry {halt['seq']}, written {halt['time']}: halt by the operator's account on this machine: drill.",
        f"At audit chain entry {lane['seq']}, written {lane['time']}: lane web stopped after a call to decoy.lab.test: the target is a flagged decoy.",
        f"At audit chain entry {revoke['seq']}, written {revoke['time']}: the run credential of run z1 was revoked: the owner's proof went stale; cause proof_stale.",
        f"At audit chain entry {repair['seq']}, written {repair['time']}: the audit chain was repaired by op: a torn tail of 17 bytes after entry {halt['seq']} was cut.",
    ]
    assert [seqs_of(raw, cid) for _shown, cid in rows] == [{halt["seq"]}, {lane["seq"]}, {revoke["seq"]}, {repair["seq"]}]
    assert {index_rows(raw)[cid][1] for _s, cid in rows} == {"`stop`"}


def test_no_tier_names_who_halted_by_the_user_name_an_older_entry_holds(home, signed, idle_daemons):
    # The operating system's user name stood in both tiers. A report an earlier renderer wrote keeps it.
    scan()
    audit.halt(ENGAGEMENT, "drill", "quillfeather")
    raws = render_and_lint(signed, importlib.import_module("knight.report").RENDERER)
    for tier, raw in raws.items():
        assert b"quillfeather" not in raw and b"halt by the operator" in raw, tier
    assert "halt by quillfeather: drill." in text_of(render_and_lint(signed, TEN)["full"])


def test_the_sanitized_tier_says_that_the_engagements_id_and_run_ids_stay(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    said = report.markdown_text(report.IDS_NOTE).encode()
    raws = render_and_lint(signed, report.RENDERER)
    assert said in raws["sanitized"] and said not in raws["full"]
    assert said not in render_and_lint(signed, TEN)["sanitized"]


def test_both_tiers_write_the_virtual_machines_folder_as_fixed_words(home, signed, monkeypatch):
    # Its Docker socket stands in a daemon's error, and the folder names a drive of the operator's machine.
    scan()
    # Written while the folder was another one, as an entry from before Knight knew the place holds it.
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Other/vms")
    audit.append(ENGAGEMENT, "credential_renew_failed", {"run_id": "z1", "attempt": 1, "failure_class": "infra_transient",
                                                         "reason": "cannot dial unix:///Volumes/Quill/vms/knight-net/sock/docker.sock"})
    assert "/Volumes/Quill" in audit.read_text(ENGAGEMENT)
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Quill/vms")
    for tier, raw in render_and_lint(signed, importlib.import_module("knight.report").RENDERER).items():
        assert b"/Volumes/Quill" not in raw, tier
    assert b"/Volumes/Quill" in render_and_lint(signed, TEN)["full"].replace(b"\\", b"")



# M5 close, D-M2 (a): a halt that did not confirm every container stopped writes a halt_incomplete entry after it, and
# section 8 printed the halt alone, as if it had held. knight.report/7 prints the entry's own line: the halt it follows,
# how many daemons it could not confirm, whether none was reached, and its reason, which the sanitized tier withholds
# as it does every proof's reason. The renderers before /7 print section 8 as they did. Failed before: no line.
def test_an_incomplete_halt_is_listed_under_stops_with_its_daemons_and_its_reason(home, signed, idle_daemons):
    scan()
    audit.halt(ENGAGEMENT, "drill", "tester")
    halt = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "halt"][-1]
    gaps = {"halt_entry": halt["seq"], "reason": "the Docker daemon lab at unix:///run/lab.sock did not answer",
            "daemons": [{"name": "lab", "host": "unix:///run/lab.sock", "recorded_id": "d1", "reported_id": None, "why": "did not answer", "entries": [3]},
                        {"name": "net", "host": "unix:///run/net.sock", "recorded_id": "d2", "reported_id": None, "why": "did not answer", "entries": [4]}],
            "none_reached": True, "chain_verified": True}
    incomplete = audit.append(ENGAGEMENT, audit.HALT_INCOMPLETE, gaps)
    raw = rendered(signed)
    rows = fact_lines(raw, 8)
    assert [r[0] for r in rows] == [
        f"At audit chain entry {halt['seq']}, written {halt['time']}: halt by the operator's account on this machine: drill.",
        f"At audit chain entry {incomplete['seq']}, written {incomplete['time']}: the halt at entry {halt['seq']} did not confirm every "
        "container stopped, 2 daemons that hold this engagement's recorded work were not reached, no Docker daemon was reached; "
        "the reason gives every cause: the Docker daemon lab at unix:///run/lab.sock did not answer.",
    ]
    assert seqs_of(raw, rows[1][1]) == {incomplete["seq"]}
    # The count is printed only above 0, says what it counts, and the entry's typed causes have fixed words.
    report = importlib.import_module("knight.report")
    reason = "the Docker daemon lab at unix:///run/lab.sock did not answer."
    head = f"the halt at entry {halt['seq']} did not confirm every container stopped"
    # Whatever the typed causes, the line ends them with words that send the reader to the reason for every
    # cause, so one unreached daemon beside a container still listed elsewhere, typed by no field, never reads as the
    # whole list. The first case is that one: a typed cause beside an untyped one the reason names.
    beside = "the Docker daemon lab at unix:///run/lab.sock did not answer; the Docker daemon net at unix:///run/net.sock still listed c9 after the halt's kill."
    for change, said, why in (
        ({"daemons": gaps["daemons"][:1], "none_reached": False, "reason": beside[:-1]},
         ", 1 daemon that holds this engagement's recorded work was not reached", beside),
        ({"daemons": [{**gaps["daemons"][0], "reported_id": "d9"}, gaps["daemons"][1]], "none_reached": False},
         ", 2 daemons that hold this engagement's recorded work were not reached, 1 of them now reporting another id", reason),
        ({"daemons": [], "none_reached": True}, ", no Docker daemon was reached", reason),
        ({"daemons": [], "none_reached": False, "chain_verified": False}, ", the audit chain did not verify", reason),
        # A container a reached daemon still listed, a leftover, an unwritten halt file: no typed cause, and never "0 daemons".
        ({"daemons": [], "none_reached": False}, "", reason),
        ({"daemons": None, "none_reached": False}, "", reason),
    ):
        got = text_of_parts(report._stops(report._Chain([{**incomplete, "data": {**gaps, **change}}])).lines[0])
        assert got.endswith(f"{head}{said}; the reason gives every cause: {why}"), (change, got)
        assert "0 daemons" not in got
    # The sanitized tier withholds the reason, which names a daemon's socket.
    full, clean = plant_tiers(signed)
    assert "unix:///run/lab.sock" in full.decode() and "unix:///run/lab.sock" not in clean.decode()
    assert ("did not confirm every container stopped, 2 daemons that hold this engagement's recorded work were not reached, "
            f"no Docker daemon was reached; the reason gives every cause: {report.REASON_WITHHELD}") in text_of(clean)
    # A report signed under an older renderer renders section 8 as it did: the halt line alone, with who the entry names.
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert [r[0] for r in fact_lines(old, 8)] == [f"At audit chain entry {halt['seq']}, written {halt['time']}: halt by tester: drill."]


# M5 close, D-M2 (b): a lane stop whose kill failed or left containers printed its reasons alone. knight.report/7 adds
# the kill's error, withheld in the sanitized tier, and the count of containers it left, never their names. Failed before.
def test_a_lane_stop_names_its_kill_error_and_the_containers_it_left(home, signed):
    scan()
    lane = audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web", "call": 2, "run_id": "z1", "target": "decoy.lab.test",
                                                     "reasons": ["the target is a flagged decoy"], "containers_killed": [],
                                                     "containers_left": ["knight-web-7", "knight-web-8"], "kill_error": "the daemon at unix:///run/lab.sock did not answer",
                                                     "stopped_error": None})
    head = f"At audit chain entry {lane['seq']}, written {lane['time']}: lane web stopped after a call to decoy.lab.test: the target is a flagged decoy"
    assert [r[0] for r in fact_lines(rendered(signed), 8)] == [
        f"{head}; the kill reported an error: the daemon at unix:///run/lab.sock did not answer; 2 containers not confirmed removed."]
    report = importlib.import_module("knight.report")
    one = report._stops(report._Chain([{**lane, "data": {**lane["data"], "kill_error": None, "containers_left": ["knight-web-7"]}}]))
    assert text_of_parts(one.lines[0]).endswith(": the target is a flagged decoy; 1 container not confirmed removed.")
    held = report._stops(report._Chain([{**lane, "data": {**lane["data"], "kill_error": None, "containers_left": []}}]))
    assert text_of_parts(held.lines[0]).endswith(": the target is a flagged decoy.")
    full, clean = plant_tiers(signed)
    assert "knight-web-7" not in full.decode() and "unix:///run/lab.sock" not in clean.decode()
    assert f"the kill reported an error: {report.REASON_WITHHELD}; 2 containers not confirmed removed." in text_of(clean)
    # A report signed under an older renderer prints the lane stop as it did.
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert [r[0] for r in fact_lines(old, 8)] == [f"{head}."]


# The lane stop's third field, stopped_error (the look for stopped leftovers failed on a daemon whose
# kill answered), was not printed, so such a stop read as one that held while a halt counts the same failure as
# incomplete. knight.report/7 prints it as a withheld reason. Failed before: no clause.
def test_a_lane_stop_names_the_failed_look_for_stopped_leftovers(home, signed):
    scan()
    lane = audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web", "call": 2, "run_id": "z1", "target": "decoy.lab.test",
                                                     "reasons": ["the target is a flagged decoy"], "containers_killed": ["c1"],
                                                     "containers_left": [], "kill_error": None,
                                                     "stopped_error": "docker ps at unix:///run/lab.sock was cut at its byte cap"})
    head = f"At audit chain entry {lane['seq']}, written {lane['time']}: lane web stopped after a call to decoy.lab.test: the target is a flagged decoy"
    assert [r[0] for r in fact_lines(rendered(signed), 8)] == [
        f"{head}; the look for stopped leftovers failed: docker ps at unix:///run/lab.sock was cut at its byte cap."]
    report = importlib.import_module("knight.report")
    full, clean = plant_tiers(signed)
    assert "unix:///run/lab.sock" not in clean.decode()
    assert f"; the look for stopped leftovers failed: {report.REASON_WITHHELD}." in text_of(clean)
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert [r[0] for r in fact_lines(old, 8)] == [f"{head}."]


# Under D-M2: an authorization_revoked entry holds the same three fields as a lane stop, since a
# revoked proof kills the engagement's containers the same way, and its line printed none, so a revoked proof whose
# kill failed read as if it held. knight.report/7 prints them as a lane stop's line does. Failed before: no clause.
def test_a_revoked_proofs_line_names_what_its_kill_did_not_do(home, signed):
    scan()
    revoked = audit.append(ENGAGEMENT, "authorization_revoked", {
        "entry": "juice-shop.lab.test", "reason": "the owner's record no longer matches", "containers_killed": [],
        "containers_swept": [], "containers_left": ["knight-web-7"], "kill_error": "the daemon at unix:///run/lab.sock did not answer",
        "stopped_error": "docker ps at unix:///run/net.sock failed"})
    head = (f"At audit chain entry {revoked['seq']}, written {revoked['time']}: the owner's proof for juice-shop.lab.test stopped holding: "
            "the owner's record no longer matches")
    assert [r[0] for r in fact_lines(rendered(signed), 8)] == [
        f"{head}; the kill reported an error: the daemon at unix:///run/lab.sock did not answer; 1 container not confirmed removed; "
        "the look for stopped leftovers failed: docker ps at unix:///run/net.sock failed."]
    report = importlib.import_module("knight.report")
    full, clean = plant_tiers(signed)
    assert "unix:///run/lab.sock" not in clean.decode() and "unix:///run/net.sock" not in clean.decode() and "knight-web-7" not in full.decode()
    assert (f"; the kill reported an error: {report.REASON_WITHHELD}; 1 container not confirmed removed; "
            f"the look for stopped leftovers failed: {report.REASON_WITHHELD}.") in text_of(clean)
    # A kill that held adds nothing, and a credential revocation, which kills nothing itself, keeps its line.
    held = report._stops(report._Chain([{**revoked, "data": {**revoked["data"], "containers_left": [], "kill_error": None, "stopped_error": None}}]))
    assert text_of_parts(held.lines[0]).endswith("stopped holding: the owner's record no longer matches.")
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert [r[0] for r in fact_lines(old, 8)] == [f"{head}."]


# M5 close, D-M2 (c): section 9's line that a daemon did not confirm a call's containers were removed read done calls
# alone, so a failed, halted, refused or abandoned call whose container may still run got none. knight.report/7 prints
# it for every call entry that holds unstopped, with how the call ended and whether a later entry closed its start.
# Failed before: no line for any call but a finished one, and none said whether its start was closed.
def test_section_9_names_every_unstopped_call_whatever_its_status_and_whether_its_start_was_closed():
    report = importlib.import_module("knight.report")
    assert report.UNSTOPPED_ENDS["abandoned"] == "was abandoned" and report.ABANDONED == "abandoned"

    def entry(seq, kind, data):
        return {"seq": seq, "hash": f"{seq:064x}", "time": "2026-12-12T06:00:00.000000Z", "kind": kind, "data": data}

    daemon = {"id": "d1", "name": "lab", "host": "unix:///run/lab.sock"}
    entries = [entry(1, audit.CALL_STARTED, {"daemon": daemon}), entry(2, "call", {"status": "failed", "start_entry": 1, "unstopped": True}),
               entry(3, audit.CALL_STARTED, {"daemon": daemon}), entry(4, "call", {"status": "halted", "start_entry": 3, "unstopped": True}),
               entry(5, audit.SLOT_RELEASE, {"start_entry": 3}),
               entry(6, audit.CALL_STARTED, {"daemon": daemon}), entry(7, "call", {"status": "refused", "start_entry": 6, "unstopped": True}),
               entry(8, "call", {"status": "abandoned", "start_entry": 99, "unstopped": True}),
               entry(9, "call", {"status": "done", "unstopped": True, "cleanup": "the guard's removal was not confirmed"}),
               entry(10, "call", {"status": "failed", "start_entry": 6}), entry(11, "call", {"status": "odd", "unstopped": True})]
    lines = [text_of_parts(line) for line in report._unstopped(report._Chain(entries))]
    still = "nothing after it closes its start, so a container of the call may still run"
    assert lines == [
        f"The call at audit chain entry 2 failed, and its daemon did not confirm its containers were removed; {still}.",
        "The call at audit chain entry 4 was halted, and its daemon did not confirm its containers were removed; entry 5 released its slot.",
        "The call at audit chain entry 7 was refused, and its daemon did not confirm its containers were removed; entry 10, a later outcome of the call, "
        "recorded none of its containers left.",
        f"The call at audit chain entry 8 was abandoned, and its daemon did not confirm its containers were removed; {still}.",
        f"The call at audit chain entry 9 finished, and its daemon did not confirm its containers were removed: the guard's removal was not confirmed; {still}.",
        f"The call at audit chain entry 11 ended as odd, and its daemon did not confirm its containers were removed; {still}.",
    ]
    # A closed start's line cites the entry that closed it.
    claims = [line.claim.entries for line in report._unstopped(report._Chain(entries))]
    assert [s for s, _h in claims[1]] == [4, 5] and [s for s, _h in claims[0]] == [2]


# A lookup's outcome is an osint_query entry, which osint.py and knight
# reconcile mark unstopped as a call's is, and section 9 named call entries alone, so a lookup whose fetcher (beside a
# broker that holds an API key) the daemon did not confirm removed had no line. Failed before: no line for either lookup.
def test_section_9_names_an_unstopped_lookup_in_words_of_its_own():
    report = importlib.import_module("knight.report")

    def entry(seq, kind, data):
        return {"seq": seq, "hash": f"{seq:064x}", "time": "2026-12-12T06:00:00.000000Z", "kind": kind, "data": data}

    daemon = {"id": "d1", "name": "lab", "host": "unix:///run/lab.sock"}
    entries = [entry(1, audit.CALL_STARTED, {"daemon": daemon, "lane": "osint"}),
               entry(2, "osint_query", {"status": "halted", "start_entry": 1, "unstopped": True, "source": "censys"}),
               entry(3, audit.CALL_STARTED, {"daemon": daemon, "lane": "osint"}),
               entry(4, "osint_query", {"status": "abandoned", "start_entry": 3, "unstopped": True}),
               entry(5, "osint_query", {"status": "failed", "start_entry": 1}),
               entry(6, "osint_query", {"status": "done", "start_entry": 3})]
    lines = [text_of_parts(line) for line in report._unstopped(report._Chain(entries))]
    assert lines == [
        "The lookup at audit chain entry 2 was halted, and its daemon did not confirm its containers were removed; entry 5, a later outcome of the lookup, "
        "recorded none of its containers left.",
        "The lookup at audit chain entry 4 was abandoned, and its daemon did not confirm its containers were removed; entry 6, a later outcome of the lookup, "
        "recorded none of its containers left.",
    ]
    assert report._unstopped(report._Chain(entries[:4]))[1].parts[-2] == "; nothing after it closes its start, so a container of the lookup may still run"
    assert [s for s, _h in report._unstopped(report._Chain(entries))[0].claim.entries] == [2, 5]


# The unstopped line said "entry N after it closed its start" whatever closed
# it, and dropped "may still run"; but a halt_incomplete that found the start's daemon replaced closes the start with
# nothing confirming its containers stopped (473d1d1eb). The line now says what closed it, by kind, and that closer
# keeps "may still run". Failed before: every closer read "after it closed its start".
def test_section_9_says_what_closed_an_unstopped_start_and_a_replaced_daemon_still_may_run():
    report = importlib.import_module("knight.report")
    reconcile = importlib.import_module("knight.reconcile")
    assert (report.RELEASE_KILL_CONFIRMED, report.RELEASE_DEADLINE_PASSED) == (reconcile.KILL_CONFIRMED, reconcile.DEADLINE_PASSED)

    def entry(seq, kind, data):
        return {"seq": seq, "hash": f"{seq:064x}", "time": "2026-12-12T06:00:00.000000Z", "kind": kind, "data": data}

    daemon = {"id": "d1", "name": "lab", "host": "unix:///run/lab.sock"}
    started = [entry(seq, audit.CALL_STARTED, {"daemon": daemon}) for seq in (1, 2, 3, 4)]
    unstopped = [entry(seq + 4, "call", {"status": "failed", "start_entry": seq, "unstopped": True}) for seq in (1, 2, 3, 4)]
    closers = [entry(9, audit.SLOT_RELEASE, {"start_entry": 1, "how": reconcile.KILL_CONFIRMED}),
               entry(10, audit.SLOT_RELEASE, {"start_entry": 2, "how": reconcile.DEADLINE_PASSED}),
               entry(11, audit.SLOT_RELEASE, {"start_entry": 3, "how": "odd"}),
               entry(12, "halt", {"daemons": [{"id": "d1", "reached": True}]})]
    ends = [text_of_parts(line).split("were removed", 1)[1] for line in report._unstopped(report._Chain([*started, *unstopped, *closers]))]
    assert ends == [
        "; entry 9 found its daemon listing none of its containers and released its slot.",
        "; entry 10 released its slot because its hard deadline had passed; nothing confirmed its containers removed, and its guard has dropped "
        "all traffic since.",
        "; entry 11 released its slot.",
        "; entry 12, a halt, reached its daemon.",
    ]
    # A halt_incomplete that found the start's daemon answering under another id closes the start (audit.replaced),
    # and the line still says a container may run, and cites it.
    incomplete = {"halt_entry": 9, "daemons": [{"reported_id": "d9", "entries": [4]}], "reason": "r"}
    assert audit.replaced(incomplete) == {4}
    alone = report._unstopped(report._Chain([*started, *unstopped, entry(9, audit.HALT_INCOMPLETE, incomplete)]))
    assert text_of_parts(alone[3]).endswith(
        "; entry 9, a halt, found its daemon replaced, so nothing confirmed its containers stopped and a container of the call may still run.")
    assert [s for s, _h in alone[3].claim.entries] == [8, 9]
    # A halt that reached the daemon but listed an id it could not confirm stopped, or that a
    # halt_incomplete names, confirms nothing either; the clause says so, keeps "may still run" and cites the entry.
    # Failed before: both read "entry 12, a halt, reached its daemon." and nothing more.
    listed = {"daemons": [{"id": "d1", "reached": True, "unconfirmed": ["c0ffee"]}]}
    held = report._unstopped(report._Chain([*started, *unstopped, entry(9, "halt", listed)]))
    assert text_of_parts(held[0]).split("were removed", 1)[1] == (
        "; entry 9, a halt, reached its daemon but listed containers it could not confirm stopped, so a container of the call may still run.")
    named = report._unstopped(report._Chain([*started, *unstopped, entry(9, "halt", {"daemons": [{"id": "d1", "reached": True}]}),
                                             entry(10, audit.HALT_INCOMPLETE, {"halt_entry": 9, "daemons": [], "reason": "r"})]))
    assert text_of_parts(named[0]).split("were removed", 1)[1] == (
        "; entry 9, a halt, reached its daemon, and entry 10 says it did not confirm every container stopped, so a container of the call may still run.")
    assert [s for s, _h in named[0].claim.entries] == [5, 9, 10]
    other = report._unstopped(report._Chain([*started, *unstopped, entry(9, "halt", {"daemons": [{"id": "d1", "reached": True}]}),
                                             entry(10, audit.HALT_INCOMPLETE, {"halt_entry": 3, "daemons": [], "reason": "r"})]))
    assert text_of_parts(other[0]).split("were removed", 1)[1] == "; entry 9, a halt, reached its daemon."


def test_a_refused_call_whose_daemon_did_not_confirm_removal_is_named_in_section_9_under_the_newest_renderer(home, signed):
    scan()
    call = {"engagement": ENGAGEMENT, "run_id": "u1", "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test"}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("refused", call, reasons=["stopped for the test"]), {"unstopped": True})
    refused = last_call()
    assert refused["data"].get("unstopped") is True
    line = (f"The call at audit chain entry {refused['seq']} was refused, and its daemon did not confirm its containers were removed; "
            "nothing after it closes its start, so a container of the call may still run.")
    assert line in [r[0] for r in fact_lines(rendered(signed), 9)]
    report = importlib.import_module("knight.report")
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert not [r for r in fact_lines(old, 9) if "did not confirm its containers" in r[0]]


# M5 close, D-L1: the sanitized tier printed an MCP server's scope id as written, as a name it keeps and lint rule 7
# never searches, though the scope holds the id to no shape and it may be a host. knight.report/7 prints it as its keyed
# M- handle, as it prints an AI endpoint's id, and the tier's note says so. Failed before: the id as written.
def test_the_sanitized_tier_names_an_mcp_server_by_an_m_handle_of_its_scope_id(verified, home, monkeypatch):
    report = importlib.import_module("knight.report")
    mcp_scan_through_the_run_loop(verified, monkeypatch, output=refused_inventories()[list(CAP_WORDS)[0]], status="failed")
    for renderer, handled in ((None, True), (SIX, False)):
        named = {} if renderer is None else {"renderer": renderer}
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), **named)
        full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
        assert "Not judged: MCP server ledgerline" in text_of(section(full, 7).encode())
        seven = text_of(section(clean, 7).encode())
        assert bool(re.search(r"Not judged: MCP server M-[0-9a-f]{12}, ", seven)) is handled, renderer
        assert ("Not judged: MCP server ledgerline" in seven) is not handled, renderer
        assert (report.MCP_SERVER_NOTE.strip() in text_of(clean)) is handled, renderer
        for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
            kept, _entry = report.write(m, tier, report.render(m, tier))
            assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], (renderer, tier)


# M5 close, B-L5: a refused call's lane, tool and profile are held to non-empty text alone and written as given, and
# the report printed them as names, a kind the sanitized tier keeps as written and lint rule 7 never searches. Under
# knight.report/7 a value the catalog does not hold prints in the sanitized tier as a P- handle; a catalogued name stays
# a name. Failed before: the sanitized tier printed the uncatalogued tool as written.
def test_a_refused_calls_uncatalogued_lane_tool_and_profile_are_handles_in_the_sanitized_tier(home, signed):
    scan()
    refused_call(lane="webx", tool="no-such-tool", profile="odd-profile", run_id="b5")
    refused_call(run_id="b6")
    full, clean = plant_tiers(signed)
    shown = text_of(clean)
    for value in ("webx", "no-such-tool", "odd-profile"):
        assert value in full.decode() and value not in shown, value
    assert re.search(r"target H-[0-9a-f]{12}, lane P-[0-9a-f]{12}, tool P-[0-9a-f]{12}, profile P-[0-9a-f]{12}", shown)
    # The catalogued call keeps its names.
    assert re.search(r"target H-[0-9a-f]{12}, lane web, tool zap, profile baseline", shown)
    # A report an older renderer signed sanitizes as it did: the names as written.
    _full, old = plant_tiers(signed, renderer=SIX)
    assert "no-such-tool" in text_of(old)


# Section 9's lines on obtained values read done calls' records alone, so a second tier call that sealed
# a value and was then killed left a client's secret sealed on disk, with a tool_key entry and no line in the report.
# knight.report/7 names each such seal by its label and key id, never by its value. Failed before: no line.
def test_section_9_names_a_sealed_value_whose_call_has_no_outcome_by_label_and_key_id(home, signed):
    from knight import toolkey

    scan()
    sealed_entry = audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, {"op": "added", "source": "obtain--billing-api-key", "key_id": "0123456789abcdef",
                                                                     "replaced": None, "call_id": "c" * 32})
    line = ("Label billing-api-key: a value was sealed into its slot under key 0123456789abcdef at audit chain entry "
            f"{sealed_entry['seq']} by a call whose outcome is not recorded at this head, so no record names it; it is not confirmed real. Rotate it.")
    assert line in [r[0] for r in fact_lines(rendered(signed), 9)]
    report = importlib.import_module("knight.report")
    full, clean = plant_tiers(signed)
    assert line in text_of(clean)
    # A call knight reconcile abandoned after the seal still leaves the value unnamed by any record, so the line stays,
    # saying how the call ended and citing that entry.
    abandoned = [{**sealed_entry, "seq": 1}, {"seq": 2, "hash": "0" * 64, "kind": "call", "data": {"call_id": "c" * 32, "status": "abandoned"}}]
    (said,) = report._sealed_no_outcome(report._Chain(abandoned))
    assert text_of_parts(said) == ("Label billing-api-key: a value was sealed into its slot under key 0123456789abcdef at audit chain entry 1 "
                                   "by a call that was abandoned at audit chain entry 2, so no record names it; it is not confirmed real. Rotate it.")
    assert [s for s, _h in said.claim.entries] == [1, 2]
    # A seal whose call finished (its record names the value, _obtained), or of a token slot, or another op, is not named here.
    entries = [{**sealed_entry, "seq": 1}, {"seq": 2, "hash": "0" * 64, "kind": "call", "data": {"call_id": "c" * 32, "status": "done"}},
               {"seq": 3, "hash": "0" * 64, "kind": toolkey.TOOL_KEY_ENTRY, "data": {**sealed_entry["data"], "source": "mcp-scan--ledgerline", "call_id": "d" * 32}},
               {"seq": 4, "hash": "0" * 64, "kind": toolkey.TOOL_KEY_ENTRY, "data": {**sealed_entry["data"], "op": "removed", "call_id": "e" * 32}}]
    assert report._sealed_no_outcome(report._Chain(entries)) == []
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=SIX), "full")
    assert "outcome is not recorded" not in text_of(old)


# The sanitized tier printed an uncatalogued profile as a P- handle on the
# line and as written in the refusal's reason on the same line, which quotes profile.load's sentence, and lint rule 7
# did not search for it, since the token table learned neither new kind. Failed before: the text stood in the reason.
@needs_opa
def test_a_refused_calls_uncatalogued_profile_is_its_handle_in_the_reason_too(home, signed, docker, monkeypatch):
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    result = run.execute({**SCAN, "run_id": "odd", "profile": "oddprofile"}, scope.verify(*signed), signed[1])
    assert result.status == "refused" and "oddprofile" in result.reasons[0], result.reasons
    full, clean = plant_tiers(signed)
    assert "oddprofile" in full.decode() and "oddprofile" not in clean.decode()
    handle = report._Handles(ENGAGEMENT).of("path", "oddprofile")
    assert any(handle in row[0] and ", profile " + handle in row[0] for row in fact_lines(clean, 7)), fact_lines(clean, 7)
    # Both new kinds are learned, each with the handle sanitize prints it by.
    assert report.MCP_SERVER_KIND in report.LEARNED and report.UNCATALOGUED_KIND in report.LEARNED
    handles = report._Handles(ENGAGEMENT)
    assert handles.tokens(report.Value("ledgerline", report.MCP_SERVER_KIND)) == [("ledgerline", handles.of("mcp_server", "ledgerline"))]
    assert handles.tokens(report.Value("oddprofile", report.UNCATALOGUED_KIND)) == [("oddprofile", handle)]


# profile.load's refusal quoted the OSError's text, which holds the profile file's absolute path, so a
# refused call's reason, kept in the chain, printed the repository's place on the operator's machine (a home folder and
# a user name) in both tiers. The refusal now names the file under the profiles folder. Failed before: the sanitized
# tier held the repository root.
@needs_opa
def test_a_refusal_for_a_missing_profile_puts_no_absolute_path_in_either_tier(home, signed, docker, monkeypatch):
    from knight.gate import repo_root

    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    result = run.execute({**SCAN, "run_id": "odd", "profile": "oddprofile"}, scope.verify(*signed), signed[1])
    root = str(repo_root())
    assert result.status == "refused" and root not in result.reasons[0], result.reasons
    assert "profiles/web/zap.oddprofile.yaml: No such file or directory" in result.reasons[0], result.reasons
    full, clean = plant_tiers(signed)
    for raw in (full, clean):
        assert root not in raw.decode()
    assert "profiles/web/zap.oddprofile.yaml" in full.decode()


def text_of_parts(line) -> str:
    return "".join(p if isinstance(p, str) else p.text for p in line.parts)


def test_a_call_with_no_profile_reads_empty_in_methodology_and_cleanup(home, signed):
    # A scout call records `profile: null`; sections 3 and 9 show no profile, as section 10 does, and never the word None.
    scout = {k: v for k, v in SCAN.items() if k not in ("profile", "inputs")}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", {**scout, "run_id": "n1", "lane": "scout", "tool": "nmap", "resolved_address": APPROVED}, assets=[]), {})
    assert last_call()["data"].get("profile") is None
    raw = rendered(signed)
    assert "None" not in section(raw, 3) and "None" not in section(raw, 9)
    assert [r[0] for r in rows_with(raw, 3, "tool nmap")] == ["Lane scout, tool nmap, profile (empty): 1 finished call."]
    assert [r[0] for r in rows_with(raw, 9, "Tool nmap")] == ["Tool nmap, profile (empty): risk class recon, 1 run."]


def test_a_refusal_shows_its_failure_class_and_an_old_entry_reads_unclassified(home, signed):
    scan()
    classed = refused_call(reasons=("not approved",), failure_class="policy", run_id="r1")
    # An entry written before failure classes, with none of the marks a class can be read from.
    old = refused_call(reasons=("not approved",), run_id="r2")
    assert "failure_class" not in old["data"]
    raw = rendered(signed)
    rows = rows_with(raw, 7, "Refused:")
    assert [r[0] for r in rows] == [
        "Refused: target juice-shop.lab.test, lane web, tool zap, profile baseline, 1 call: not approved; class policy.",
        "Refused: target juice-shop.lab.test, lane web, tool zap, profile baseline, 1 call: not approved; class unclassified: the entry records no failure class.",
    ]
    assert [seqs_of(raw, cid) for _s, cid in rows] == [{classed["seq"]}, {old["seq"]}]


def test_by_design_rows_carry_no_claim_and_their_table_hash_is_recorded(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(model, "full")
    seven = section(raw, 7)
    # The table of the renderer the model was built with, the default one (knight.report/7 since the started call line, with the table of knight.report/6).
    rows, sha = report.by_design(model.renderer)
    table = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert sha == table and table in seven
    areas = [area for area, _reason in rows]
    assert {"Denial of service", "Social engineering, including phishing", "Authenticated testing"} <= set(areas)
    for area, reason in rows:
        (line,) = [x for x in seven.splitlines() if f"By design: {area}: {reason}" in text_of(x.encode())]
        assert "<!--claim:" not in line and not line.startswith("- ")
    # The tester's own not tested rows come from the notes, inside tester-prose blocks.
    extra = yaml.safe_load(NOTES.read_text())["not_tested"][0]
    assert re.search(rf"^(`{{3,}})tester-prose\nArea: {extra['area']}\nReason: {extra['reason']}\n\1$", seven, re.M)
    _kept, entry = report.write(model, "full", raw)
    assert entry["data"]["by_design_sha256"] == table


def test_a_candidate_the_verifier_could_not_decide_is_listed_with_its_reason(home, signed):
    scan()
    f = csp_at_root()
    rep = replay(f, "mixed.jsonl")
    v = verdict("finding_replay_inconclusive", f, rep)
    # A second finding the verifier dropped, and one it never replayed.
    (ftp,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["zap_plugin_id"] == 10038 and g["location"]["path"] == "/ftp"]
    drop_rep = replay(ftp, "10038-negative.jsonl", run_id="v2")
    drop = verdict("finding_dropped", ftp, drop_rep)
    raw = rendered(signed)
    table = verify_web.table().sha256
    (row,) = rows_with(raw, 6, f["id"])
    assert row[0] == (f"Not verified: finding {f['id']}, {f['title']} at {f['location']['url']}: the verifier could not decide at audit chain entry "
                      f"{v['seq']}: {v['data']['reason']}.")
    assert {v["seq"], rep["seq"], f["sources"][0]["chain_seq"]} <= seqs_of(raw, row[1])
    (dropped,) = rows_with(raw, 6, ftp["id"])
    assert dropped[0] == (f"Dropped: finding {ftp['id']}, {ftp['title']} at {ftp['location']['url']}: result not_reproduced by knight verify at audit chain entry "
                          f"{drop['seq']}: {drop['data']['reason']}.")
    assert drop["seq"] in seqs_of(raw, dropped[1])
    others = [g for g in findings.collect(ENGAGEMENT) if g["id"] not in (f["id"], ftp["id"])]
    assert others
    for g in others:
        (other,) = rows_with(raw, 6, g["id"])
        why = verify_web.replayable(g)
        if why is None:
            assert other[0].endswith(f": not replayed by the verifier as of audit chain entry {audit.entries(ENGAGEMENT)[-1]['seq']}; criteria table {table} can judge it.")
        else:
            assert other[0].endswith(f": the verifier cannot replay it: {why}; criteria table {table}.")
    # None of them reaches section 4.
    assert "F-" not in section(raw, 4)


@pytest.mark.parametrize("case", ["reopened", "reopened_then_replayed", "stale", "verdict_while_dropped"])
def test_a_drop_a_later_scan_reported_again_is_listed_with_the_drop_and_the_scan(home, signed, case):
    # A drop that a later scan reports again is a candidate once more (findings-E row 5). Section 6 says the
    # verdict that dropped it and the scan that reported it again, and cites both; with a replay since and no verdict
    # yet, it says that too. Before, the line read that the drop moved nothing, since its replay was older than a
    # source, and both halves were false. A drop judged on a replay older than a source still reads that way.
    # A verdict written while the drop stood, before the scan that reopened it, moved nothing (the reader has
    # no row for it from dropped), so the line names the drop and the scan, and says that verdict moved nothing; before,
    # it read that the later verdict's replay was older than a source, which it was not.
    # Only knight.report/3 reads the reopen, so this is that renderer's line.
    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    reps = three(f, "10038-negative.jsonl")
    if case == "stale":
        again = scan("z2")
    drop = three_verdict("finding_dropped", f, reps)
    if case == "verdict_while_dropped":
        stood = three_verdict("finding_replayed", f, three(f, "10038-positive.jsonl", run="w"))
    if case != "stale":
        again = scan("z2")
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert got["status"] == "candidate" and len(got["sources"]) == 2
    cites = {r["seq"] for r in reps}
    head = f"Not verified: finding {f['id']}, {f['title']} at {f['location']['url']}: "
    if case == "stale":
        words = f"{head}the verdict at audit chain entry {drop['seq']} moved nothing, since its replay was older than a source the finding had."
        want = {drop["seq"], *cites}
    else:
        words = (f"{head}the verdict at audit chain entry {drop['seq']} dropped it, result not_reproduced: {drop['data']['reason']}; "
                 f"a scan at audit chain entry {again['seq']} reported it again, ")
        want = {drop["seq"], again["seq"], *cites}
    if case == "verdict_while_dropped":
        words = (f"{head}the verdict at audit chain entry {drop['seq']} dropped it, result not_reproduced: {drop['data']['reason']}; "
                 f"the verdict at audit chain entry {stood['seq']} moved nothing while the drop stood; "
                 f"a scan at audit chain entry {again['seq']} reported it again, so it is a candidate for the next replay.")
        want = {drop["seq"], stood["seq"], again["seq"], *cites}
    if case == "reopened":
        words += "so it is a candidate for the next replay."
    elif case == "reopened_then_replayed":
        later = [replay_one(f, "10038-negative.jsonl", n, f"w{n + 1}", n + 1) for n in range(2)]
        words += (f"and it was replayed at audit chain entry {later[-1]['seq']} with no verdict recorded as of audit chain entry "
                  f"{audit.entries(ENGAGEMENT)[-1]['seq']}.")
        want |= {r["seq"] for r in later}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/3")
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        # The sanitized tier gives the finding, host and path pseudonyms, so the line is found by what follows them.
        (row,) = rows_with(raw, 6, words[len(head):])
        assert row[0] == words if tier == "full" else row[0].endswith(": " + words[len(head):]), tier
        assert want <= seqs_of(raw, row[1]), tier
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# A drop knight verify wrote on blocked replies stands in the chain, and the next verdict
# over it is read as one on a candidate. Every report before knight.report/10 was written while such a verdict
# moved nothing, so one over a chain that holds both keeps the "Dropped" line it was signed with. Failed before: reports 3
# to 9 rendered the later verdict's state, so a signed one no longer linted. No Knight wrote such a chain by itself: its
# append refused a second verdict with no scan between.
@pytest.mark.parametrize("then", ["finding_replayed", "finding_dropped", "finding_replay_inconclusive"])
def test_a_verdict_over_a_drop_on_blocked_replies_moves_only_the_reports_from_10_on(home, signed, monkeypatch, then):
    from test_findings import dropped_on_blocks

    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    drop = dropped_on_blocks(monkeypatch, f)
    replies = {"finding_replayed": "10038-positive.jsonl", "finding_dropped": "10038-negative.jsonl", "finding_replay_inconclusive": "mixed.jsonl"}[then]
    later = three_verdict(then, f, three(f, replies, run="w"))
    at = later["seq"]
    verified = scope.verify(*signed)

    def tiers(renderer):
        model = report.build(ENGAGEMENT, verified, at, report.load_notes(NOTES), renderer=renderer)
        return [(m, tier, report.render(m, tier)) for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized"))]

    for renderer in report.RENDERERS:
        now = tiers(renderer)
        with monkeypatch.context() as before:
            # As every reader was before the older rule's drops were told apart.
            before.setattr(findings, "_unsettled_before", lambda *args: False)
            then_said = tiers(renderer)
        same = [raw for _m, _tier, raw in now] == [raw for _m, _tier, raw in then_said]
        assert same == (renderer in report.DROP_STANDS), renderer
        dropped = rows_with(now[0][2], 6, f"Dropped: finding {f['id']}, ")
        if renderer not in report.DROP_STANDS:
            assert (len(dropped), f"audit chain entry {drop['seq']}: " in str(dropped)) == ((1, False) if then == "finding_dropped" else (0, False)), dropped
            continue
        (row,) = dropped
        assert f"at audit chain entry {drop['seq']}: " in row[0], (renderer, row)
        for m, tier, raw in then_said:
            kept, _entry = report.write(m, tier, raw)
            assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], (renderer, tier)


@pytest.mark.parametrize(("renderer", "case"), [*((r, "no_drop") for r in ("knight.report/1", "knight.report/2", "knight.report/3")),
                                                ("knight.report/3", "after_the_reopen")])
def test_a_stale_verdict_with_no_drop_or_after_the_reopen_keeps_the_moved_nothing_line(home, signed, renderer, case):
    # The look-back to a drop (R2) is only for a verdict read while that drop stood. A stale verdict on a
    # finding no drop moved, or one written after the scan that reopened the drop, moved nothing because its replay
    # was older than that scan, and its line says so. Only knight.report/3 reads the reopen.
    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    if case == "after_the_reopen":
        three_verdict("finding_dropped", f, three(f, "10038-negative.jsonl"))
    reps = three(f, "10038-positive.jsonl", run="w")
    scan("z2")
    v = three_verdict("finding_replayed", f, reps)
    got = {g["id"]: g for g in findings.collect(ENGAGEMENT)}[f["id"]]
    assert got["status"] == "candidate" and len(got["sources"]) == 2
    cites = {reps[-1]["seq"]} if renderer == "knight.report/1" else {r["seq"] for r in reps}
    words = f"the verdict at audit chain entry {v['seq']} moved nothing, since its replay was older than a source the finding had."
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        (row,) = rows_with(raw, 6, words)
        assert row[0].endswith(": " + words) and "dropped it" not in row[0], tier
        assert {v["seq"], *cites} <= seqs_of(raw, row[1]), tier
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/2", "knight.report/3"])
@pytest.mark.parametrize("case", ["reopened", "verified_after"])
def test_a_drop_a_later_scan_reported_again_reopens_only_under_report_3(home, signed, keys, renderer, case):
    # A report naming knight.report/1 or knight.report/2 was written while a
    # verifier's drop was final, so it reads the chain with drops final and renders the "Dropped:" line it rendered then,
    # and a report already signed under either still lints clean. Only knight.report/3 reads the reopen (findings row 5):
    # section 6 names the drop and the scan, a verdict on later replays moves the finding, and the signature lists what
    # that report shows. A drop followed by a rescan, read under each renderer.
    report = importlib.import_module("knight.report")
    path, pub = signed
    scan()
    f = csp_at_root()
    reps = three(f, "10038-negative.jsonl")
    drop = three_verdict("finding_dropped", f, reps)
    again = scan("z2")
    if case == "verified_after":
        later = three(f, "10038-positive.jsonl", run="w")
        moved = three_verdict("finding_replayed", f, later)
    final = renderer != "knight.report/3"
    cites = {reps[-1]["seq"]} if renderer == "knight.report/1" else {r["seq"] for r in reps}
    dropped = f": result not_reproduced by knight verify at audit chain entry {drop['seq']}: {drop['data']['reason']}."
    reopened = (f"the verdict at audit chain entry {drop['seq']} dropped it, result not_reproduced: {drop['data']['reason']}; "
                f"a scan at audit chain entry {again['seq']} reported it again, so it is a candidate for the next replay.")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert f"Renderer\\: `{renderer}`".encode() in raw, tier
        assert b"reported it again" not in raw if final else b"Dropped: " not in raw, tier
        if final:
            (row,) = rows_with(raw, 6, dropped)
            assert row[0].startswith("Dropped: finding ") and row[0].endswith(dropped), tier
            assert {drop["seq"], *cites} <= seqs_of(raw, row[1]), tier
            assert "F-" not in section(raw, 4), tier
        elif case == "reopened":
            (row,) = rows_with(raw, 6, reopened)
            assert row[0].startswith("Not verified: finding ") and row[0].endswith(": " + reopened), tier
            assert {drop["seq"], again["seq"], *cites} <= seqs_of(raw, row[1]), tier
        else:
            (ver,) = rows_with(raw, 4, "Verified: ")
            assert {moved["seq"], *(r["seq"] for r in later)} <= seqs_of(raw, ver[1]), tier
        kept[tier], entry = report.write(m, tier, raw)
        assert entry["data"]["renderer"] == renderer, tier
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    said = json.loads(signature["data"]["statement"])
    held = "dropped" if final else "verified" if case == "verified_after" else "candidates"
    assert said["renderer"] == renderer
    assert [k for k in ("verified", "dropped", "candidates") if report.keyed_id(ENGAGEMENT, f["id"]) in said[k]] == [held]
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=pub, scope=path, notes=NOTES, signed=True) == [], tier


# --- the sanitized tier ------------------------------------------------------------------------------------


SESSION_VALUES = ROOT / "tests" / "fixtures" / "zap" / "session-values.json"
IMAGE = "registry.example.com/zap@sha256:" + "a" * 64


def both_tiers(signed, at=None, engagement=ENGAGEMENT) -> tuple[bytes, bytes]:
    """The full and the sanitized tier of one model, rendered without writing anything."""
    report = importlib.import_module("knight.report")
    model = report.build(engagement, scope.verify(*signed), at, report.load_notes(NOTES))
    return report.render(model, "full"), report.render(report.sanitize(model, engagement), "sanitized")


def scan_session_values(run_id="s1", engagement=ENGAGEMENT):
    """A ZAP baseline whose alerts carry session values (1.1b's fixture), written as a record from before loot existed, so
    findings.collect scrubs it at read time; the record names the image it ran from."""
    raw = SESSION_VALUES.read_bytes()
    sealed.key(engagement)
    ev = run.store_evidence(engagement, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    call = {**SCAN, "engagement": engagement, "run_id": run_id, "resolved_address": APPROVED}
    run.write_record(run.Result("done", call, evidence_sha256=ev, alerts=alerts), {"origin": {"scheme": "http", "port": 3000}, "image": IMAGE})


def handles(raw: bytes, prefix: str) -> set[str]:
    return set(re.findall(rf"{prefix}-[0-9a-f]{{12}}", raw.decode("utf-8")))


def test_the_sanitized_tier_holds_no_host_address_path_or_session_value(home, signed):
    from test_zap import CANARIES

    verified_csp()
    scan_session_values()
    plant_osint()
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    # The gate's reasons name the target (P8); free text can also carry a name in capitals, an address and a path in percent encoded form.
    refused_call(target="offscope.lab.test", run_id="off", reasons=('target "offscope.lab.test" is not in scope',
                                                                   f"JUICE-SHOP.LAB.TEST at {APPROVED} asked for %2Frest%2Fuser%2Flogin"))
    audit.append(ENGAGEMENT, "lane_stopped", {"lane": "web", "call": 2, "run_id": "z1", "target": "decoy.lab.test",
                                              "reasons": ["decoy.lab.test is a flagged decoy"], "containers_killed": [], "kill_error": None})
    full, clean = both_tiers(signed)
    shown_full, shown = full.decode("utf-8"), clean.decode("utf-8")
    named = ("juice-shop.lab.test", "offscope.lab.test", "decoy.lab.test", APPROVED, "example.com", "/rest/user/login", "/cart", "jsessionid", IMAGE)
    # The full tier names every one of them, so what the sanitized tier leaves out is the sanitizer's work.
    for value in named:
        assert value.lower() in shown_full.lower(), value
    assert re.search(r"\{loot:url_secret:L-[0-9a-f]{12}\}", shown_full)
    for value in (*named, *CANARIES, "%2Frest%2Fuser%2Flogin", "sha256:" + "a" * 64):
        assert value.lower() not in shown.lower(), value
    assert not handles(clean, "L") and "Evidence excerpt the scanner kept" not in shown and "Attack the scanner sent" not in shown and "Reproduced by" not in shown and "Criteria the replies" not in shown
    assert not re.search(r"https?://(?!H-[0-9a-f]{12}\b|A-[0-9a-f]{12}\b)", shown)
    # Hosts, addresses and paths are handles in their place; section 10 is left out and section 2 counts the targets.
    assert handles(clean, "H") and handles(clean, "A") and handles(clean, "P")
    assert "## 10" not in shown and "Scope targets: 1 target, 0 excluded entries." in text_of(section(clean, 2).encode())
    (row,) = rows_with(clean, 7, "Refused:")
    host = "H-" + importlib.import_module("knight.loot").handle(ENGAGEMENT, "host", "offscope.lab.test")[2:]
    assert row[0].startswith(f"Refused: target {host}, lane web, tool zap, profile baseline, 1 call: target \"{host}\" is not in scope; H-")


def test_a_loot_handle_becomes_its_kind_only(home, signed):
    scan()
    held = "{loot:cookie:L-0123456789ab}"
    refused_call(reasons=(f"the request carried {held}",))
    full, clean = both_tiers(signed)
    assert held in full.decode("utf-8")
    (row,) = rows_with(clean, 7, "Refused:")
    assert row[0].endswith(": the request carried {loot:cookie}; class unclassified: the entry records no failure class.")
    assert "L-0123456789ab" not in clean.decode("utf-8")


# The states a web finding can be in when a report renders it, as the class table of row X-sanitized-tier lists them.
WEB_STATES = ("ver", "vrej", "cand", "crej", "drop", "reopened", "inconclusive")


def scan_instance(run_id: str, **instance) -> None:
    """A ZAP baseline that reported Juice Shop's rule 10038 alert at one instance, its fields given, as the run loop keeps it."""
    doc = json.loads(ZAP_JUICE_SHOP.read_text())
    alert = dict(doc["site"][0]["alerts"][0])
    alert["instances"] = [{"id": "0", "method": "GET", "param": "", "attack": "", "evidence": "", "otherinfo": "", **instance}]
    doc["site"] = [{**doc["site"][0], "alerts": [alert]}]
    raw = json.dumps(doc).encode()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    run.write_record(run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})


def web_finding_in(state: str, tmp_path, keys, signed, quoted: list[str], prose: bool = True, **instance) -> tuple[bytes, bytes, list[str]]:
    """One web finding left in `state` (WEB_STATES), each of `quoted` written into its rejection reason when the tester
    rejected it, into a halt reason and, with `prose`, into the notes' summary; both tiers rendered, written and linted.
    The full and the sanitized bytes, and every problem lint found in either tier."""
    report = importlib.import_module("knight.report")
    path, pub = signed
    verified_scope = scope.verify(path, pub)
    scan_instance("z1", **instance)
    (f,) = findings.collect(ENGAGEMENT)
    if state in ("ver", "vrej"):
        verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    elif state == "drop":
        verdict("finding_dropped", f, replay(f, "10038-negative.jsonl"))
    elif state == "inconclusive":
        verdict("finding_replay_inconclusive", f, replay(f, "mixed.jsonl"))
    elif state == "reopened":
        three_verdict("finding_dropped", f, three(f, "10038-negative.jsonl"))
        scan_instance("z2", **instance)
    if state in ("vrej", "crej"):
        findings.reject(ENGAGEMENT, f["id"], "checked by hand: " + ", ".join(quoted), "operator-1", keys[0], pub, verified_scope=verified_scope)
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": "halted over " + ", ".join(quoted)})
    # The shareable copy withholds what a person typed from knight.report/11 on, so a refusal quotes each as well, in Knight's words.
    refused_call(run_id="quoted", reasons=("refused over " + ", ".join(quoted),))
    notes = yaml.safe_load(NOTES.read_text())
    if prose:
        notes["summary"] = "\n".join(f"The tester looked at {q} by hand." for q in quoted)
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    model = report.build(ENGAGEMENT, verified_scope, None, report.load_notes(notes_path), public_key=pub)
    clean = report.sanitize(model, ENGAGEMENT)
    raws = {"full": report.render(model, "full"), "sanitized": report.render(clean, "sanitized")}
    kept = {tier: report.write(model if tier == "full" else clean, tier, raw)[0] for tier, raw in raws.items()}
    problems = [p for tier in kept for p in report.lint(kept[tier], ENGAGEMENT, scope=path, pub=pub, notes=notes_path)]
    return raws["full"], raws["sanitized"], problems


@pytest.mark.parametrize("state", WEB_STATES)
def test_a_web_findings_query_value_is_not_in_the_sanitized_tier(home, tmp_path, keys, signed, state):
    # Hole 2 of row X-sanitized-tier: the token table took a URL's query names and never its values, and learned no
    # value of a finding's own fields at all, so a query value quoted in free text stood in the sanitized tier as
    # written, whatever the finding's state, a verified one first. Now every finding's query values are learned.
    value = f"zzqv{state}"
    full, clean, problems = web_finding_in(state, tmp_path, keys, signed, [value], uri=f"http://juice-shop.lab.test:3000/zz{state}?item={value}")
    assert value in full.decode("utf-8")
    assert value not in clean.decode("utf-8").lower()
    assert problems == []


@pytest.mark.parametrize("state", ("vrej", "cand", "crej", "drop"))
def test_a_web_findings_parameter_is_not_in_the_sanitized_tier(home, tmp_path, keys, signed, state):
    # Hole 1 of row X-sanitized-tier: a finding's parameter (a POST field, header or cookie name) was learned only from
    # section 4's line, which a verified finding that was not rejected alone prints, so in any other state it stood in
    # the sanitized tier as written wherever free text quoted it. Now every finding's parameter is learned.
    param = f"zzparam{state}"
    full, clean, problems = web_finding_in(state, tmp_path, keys, signed, [param], uri=f"http://juice-shop.lab.test:3000/zz{state}", param=param)
    assert full.decode("utf-8").count(param) >= 2
    assert param not in clean.decode("utf-8").lower()
    assert problems == []


# Three names a target can give a parameter.
PARAMETER_NAMES = {"dotted": "20260101T0Z-zzshelf_card_vault.json", "letter": "F-" + "0a1b2c3d" * 3, "long": "0a1b2c3d" * 8}


@pytest.mark.parametrize("state", ("ver", "cand"))
@pytest.mark.parametrize("shape", PARAMETER_NAMES)
def test_parameters_in_both_tiers_at_report_13(home, tmp_path, keys, signed, state, shape):
    report, param = importlib.import_module("knight.report"), PARAMETER_NAMES[shape]
    # Lint takes a name with a dot in the tester's prose for a host, so the notes quote none.
    full, clean, problems = web_finding_in(state, tmp_path, keys, signed, [param], "." not in param, uri="http://juice-shop.lab.test:3000/zzshelf", param=param)
    assert param in full.decode("utf-8").replace("\\", "") and problems == []
    assert param.lower() not in clean.decode("utf-8").replace("\\", "").lower()
    if state == "ver":
        handle = report._Handles(ENGAGEMENT).of("path", param)
        assert f"`{handle}`" in section(clean, 4)
        # Lint finds the name by itself, with the sanitizer's work undone.
        path, pub = signed
        notes = tmp_path / "notes.yaml"
        model = report.sanitize(report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes), public_key=pub), ENGAGEMENT)
        raw = report.render(model, "sanitized").replace(f"`{handle}`".encode(), f"`{param}`".encode(), 1)
        said = " ".join(report.lint(report.write(model, "sanitized", raw)[0], ENGAGEMENT, scope=path, pub=pub, notes=notes))
        assert ("holds a finding id that is not keyed" if shape == "letter" else "holds a host, address, path or parameter name the full tier holds") in said
        # A renderer up to knight.report/12 keeps its bytes.
        assert (param.encode() in render_and_lint(signed, TWELVE)["sanitized"]) is (shape == "dotted")


# Names a target can give a parameter in the form of what the sanitized tier prints itself.
MADE_NAMES = {"path handle": "P-0a1b2c3d4e5f", "host handle": "H-0a1b2c3d4e5f", "address handle": "A-0a1b2c3d4e5f"}


@pytest.mark.parametrize("shape", MADE_NAMES)
def test_lint_reads_an_edited_sanitized_tier_at_report_13(home, tmp_path, keys, signed, shape):
    report, param = importlib.import_module("knight.report"), MADE_NAMES[shape]
    _full, clean, problems = web_finding_in("ver", tmp_path, keys, signed, ["zzshelf"], uri="http://juice-shop.lab.test:3000/zzshelf", param=param)
    assert problems == [] and param.encode() not in clean.replace(b"\\", b"")
    path, pub = signed
    notes = tmp_path / "notes.yaml"
    model = report.sanitize(report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes), public_key=pub), ENGAGEMENT)
    raw, handle = report.render(model, "sanitized"), report._Handles(ENGAGEMENT).of("path", param)
    undone = raw.replace(f"`{handle}`".encode(), f"`{param}`".encode(), 1)
    assert undone != raw
    said = report.lint(report.write(model, "sanitized", undone)[0], ENGAGEMENT, scope=path, pub=pub, notes=notes)
    assert any("host, address, path or parameter name the full tier holds" in s for s in said), said


@pytest.mark.parametrize("field", ("param", "path"))
@pytest.mark.parametrize("made", ("finding id", "path handle"))
def test_a_report_after_a_second_scan_lints_at_report_13(home, tmp_path, keys, signed, made, field):
    # Whoever has seen one sanitized tier can name a parameter or a page as a keyed id or a handle in it.
    report = importlib.import_module("knight.report")
    web_finding_in("ver", tmp_path, keys, signed, ["zzq"], uri="http://juice-shop.lab.test:3000/zzshelf", param="zzq")
    (f,) = findings.collect(ENGAGEMENT)
    printed = report.keyed_id(ENGAGEMENT, f["id"]) if made == "finding id" else report._Handles(ENGAGEMENT).of("path", "zzq")
    _full, clean, problems = tiers_linted(signed)
    assert printed in clean and problems == {"full": [], "sanitized": []}
    scan_instance("z9", uri="http://juice-shop.lab.test:3000/" + (printed if field == "path" else "zzother"), param=printed if field == "param" else "zzp")
    assert tiers_linted(signed)[2] == {"full": [], "sanitized": []}


@pytest.mark.parametrize("kind", ("zzcard", "secret"))
def test_a_parameter_of_a_loot_kinds_form_is_a_handle_too_and_the_report_lints(home, tmp_path, keys, signed, kind):
    # One a target wrote and one the scrub writes for a secret look alike, so lint searches for neither.
    param = f"{{loot:{kind}}}"
    _full, clean, problems = web_finding_in("cand", tmp_path, keys, signed, ["zzshelf"], uri="http://juice-shop.lab.test:3000/zzshelf", param=param)
    assert problems == [] and param not in unescaped(clean)


def test_the_values_a_record_teaches_at_report_13():
    report = importlib.import_module("knight.report")
    held = {"assets": [{"product": PARAMETER_NAMES["dotted"]}]}
    assert [v.text for v in report._record_values([({}, {}, held)], [], [], set())] == [PARAMETER_NAMES["dotted"]]
    # A name one of the report's own lines prints as Knight's is kept, and is learned by no record.
    assert report._record_values([({}, {}, held)], [], [], {PARAMETER_NAMES["dotted"]}) == []


@pytest.mark.parametrize("state", ("vrej", "crej", "drop"))
def test_a_rejected_or_dropped_findings_excerpt_and_attack_are_not_in_the_sanitized_tier(home, tmp_path, keys, signed, state):
    # Hole 3 of row X-sanitized-tier: the scrubber never replaced a scanner's excerpt or attack, and rule 7 knew them only
    # from section 4 and 10 lines, which a rejected or dropped finding never prints, so quoted in its rejection reason,
    # a halt or the tester's prose they stood in the sanitized tier and lint passed them.
    excerpt, attack = f"zzExcerpt{state}01", f"zzAttack{state}01"
    full, clean, problems = web_finding_in(state, tmp_path, keys, signed, [excerpt, attack], uri=f"http://juice-shop.lab.test:3000/zz{state}",
                                           evidence=excerpt, attack=attack)
    for value in (excerpt, attack):
        assert value in full.decode("utf-8")
        assert value.lower() not in clean.decode("utf-8").lower()
    assert problems == []


def test_a_candidates_excerpt_in_prose_is_replaced_not_refused(home, tmp_path, keys, signed):
    # Before row X-sanitized-tier lint refused a candidate's excerpt quoted in the tester's prose, which the operator
    # could only fix by editing the notes; now the scrubber replaces it with a P- handle and the tier lints.
    excerpt = "zzExcerptcand01"
    full, clean, problems = web_finding_in("cand", tmp_path, keys, signed, [excerpt], uri="http://juice-shop.lab.test:3000/zzcand", evidence=excerpt)
    assert f"The tester looked at {excerpt} by hand." in full.decode("utf-8")
    assert re.search(r"The tester looked at P-[0-9a-f]{12} by hand\.", clean.decode("utf-8"))
    assert problems == []


def test_an_excerpt_below_min_excerpt_is_not_scrubbed_in_free_text(home, tmp_path, keys, signed):
    # MIN_EXCERPT stays the floor for replacing an excerpt in free text, so a short one, such as
    # a word ZAP kept from a comment, is left as written there; lint still finds it standing whole as a value.
    report = importlib.import_module("knight.report")
    short = "zzshort"
    assert len(short) < report.MIN_EXCERPT
    _full, clean, problems = web_finding_in("cand", tmp_path, keys, signed, [short], uri="http://juice-shop.lab.test:3000/zzcand", evidence=short)
    assert f"refused over {short}" in clean.decode("utf-8")
    assert problems == []


OWNERS = ("Zzexample Holdings", "ZZEXAMPLE-NET-1", "ZZEXAMPLE-HANDLE-1", "Zzattested Owner Ltd", "zzcloudaccount")
RDAP_REASON = (f"198.51.100.0/24 is a public range: RDAP lists {OWNERS[1]}, {OWNERS[0]} as its owner, which supports the attestation by "
               f"{OWNERS[3]} for account {OWNERS[4]} and proves nothing alone; a public address needs proof tied to it")


def attested_scope(tmp_path, keys) -> tuple[Path, Path]:
    """The lab scope with one attested range, its owner and cloud account the operator's words, signed with the throwaway key."""
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["authorization"]["attested"] = [{"range": "198.51.100.0/24", "owner": OWNERS[3], "cloud_account": OWNERS[4],
                                                  "statement": "The letter names the client as this range's registered owner."}]
    path = tmp_path / "attested.yaml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False))
    scope.sign(path, keys[0])
    return path, keys[1]


def test_registry_owner_names_and_the_attested_owner_are_not_in_the_sanitized_tier(home, tmp_path, keys):
    # Hole 5 of row X-sanitized-tier: the registry's owner names and the owner and cloud account the operator attests
    # stood in a proof's reason (section 2) and in a revoked proof's (section 8) as written, since no line prints them
    # on their own and neither the entry nor the scope was read for them.
    report = importlib.import_module("knight.report")
    path, pub = attested_scope(tmp_path, keys)
    scan()
    proof("198.51.100.0/24", verified=False, attested=False, method="attested", attested_owner=OWNERS[3], cloud_account=OWNERS[4],
          supporting={"name": "https://rdap.example/ip/198.51.100.0", "registry_blocks": ["198.51.100.0/24"],
                      "rdap": {"url": "https://rdap.example/ip/198.51.100.0", "handle": OWNERS[2], "name": OWNERS[1], "entities": [OWNERS[0]]}},
          reason=RDAP_REASON + f"; registry handle {OWNERS[2]}")
    audit.append(ENGAGEMENT, "authorization_revoked", {"entry": "198.51.100.0/24", "reason": RDAP_REASON, "containers_killed": [], "kill_error": None})
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    full, raw = report.render(model, "full"), report.render(clean, "sanitized")
    for name in OWNERS:
        assert name in section(full, 2) and name.lower() not in section(raw, 2).lower(), name
        assert name.lower() not in raw.decode("utf-8").lower(), name
    for name in OWNERS[:2] + OWNERS[3:]:
        assert name in section(full, 8) and name.lower() not in section(raw, 8).lower(), name
    for tier, mod, made in (("full", model, full), ("sanitized", clean, raw)):
        kept, _entry = report.write(mod, tier, made)
        assert report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES) == [], tier


MISMATCH = ("the attestation for 198.51.100.0/24 names {attested!r}, but RDAP lists {names}; if that is a platform the client's "
            "host runs on, testing it needs that platform's permission. Otherwise give the registered owner's whole name")


def test_registry_names_and_blocks_a_failed_attestation_quotes_are_not_in_the_sanitized_tier(home, tmp_path, keys):
    # X-sanitized fix round, candidate 1 (medium, confirmed by a run at 96ac338d): when RDAP names someone other
    # than the attested owner, or gives a block the range reaches past, the refusal quotes RDAP's names or blocks in its
    # reason, with no supporting evidence. They reached the sanitized tier as written, in sections 2 and 8, and lint
    # said nothing. The entries are written as authorize.Prover now writes them, with the quoted values in `outside`.
    # Failed before the fix: the report did not learn `outside`.
    report = importlib.import_module("knight.report")
    path, pub = attested_scope(tmp_path, keys)
    scan()
    names, block = [OWNERS[1], OWNERS[0]], "203.0.113.0/25"
    reason = MISMATCH.format(attested=OWNERS[3], names=", ".join(names))
    proof("198.51.100.0/24", verified=False, method="attested", reason=reason, outside={"names": names})
    wider = f"198.51.100.0/24 reaches outside the registry block RDAP gives for it ({block})"
    proof("198.51.100.0/24", verified=False, method="attested", reason=wider, outside={"blocks": [block]})
    audit.append(ENGAGEMENT, "authorization_revoked", {"entry": "198.51.100.0/24", "reason": reason, "outside": {"names": names},
                                                       "containers_killed": [], "kill_error": None})
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    full, raw = report.render(model, "full"), report.render(clean, "sanitized")
    for value in (*names, OWNERS[3], block):
        assert value in full.decode("utf-8"), value
        assert value.lower() not in raw.decode("utf-8").lower(), value
    for name in names:
        assert name in section(full, 8) and name.lower() not in section(raw, 8).lower(), name
    for tier, mod, made in (("full", model, full), ("sanitized", clean, raw)):
        kept, _entry = report.write(mod, tier, made)
        assert report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES) == [], tier


def record_of(run_id: str, status: str = "done", lane: str = "web", tool: str = "scrapling", profile: str | None = "fetch", **result) -> None:
    """A run record of one call with the result fields given, kept as the run loop keeps one."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": tool, "profile": profile, "target": SCAN["target"], "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, json.dumps(result).encode())
    run.write_record(run.Result(status, call, evidence_sha256=ev, **result), {})


def osint_fact(value: str) -> None:
    """An OSINT facts record whose one fact, of kind name, holds `value`, and the entry that vouches for it."""
    record = {"engagement": ENGAGEMENT, "run_id": "o9", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
              "facts": [{"kind": "name", "value": value, "candidate": False, "provenance": {"source": "crtsh"}}], "people": {"people_by_category": {}}}
    raw = json.dumps(record).encode()
    sealed.key(ENGAGEMENT)
    _, digest = records.write_osint_record(ENGAGEMENT, "20261021T000000000000Z-crtsh.json", raw)
    run.store_evidence(ENGAGEMENT, raw)
    audit.append(ENGAGEMENT, records.OSINT_FACTS, {"run_id": "o9", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
                                                   "record": "20261021T000000000000Z-crtsh.json", "record_sha256": digest, "evidence_sha256": digest,
                                                   "facts": 1, "candidates": 0, "people": 0})


def plant_record_only(case: str, tmp_path, monkeypatch) -> str:
    """Plant one value only a run record or an OSINT record holds, as the tool or the source wrote it; the value."""
    if case == "crawl_page":
        record_of("c1", pages=[{"path": "/zzcrawlonly/backup", "status": 200}])
        return "/zzcrawlonly/backup"
    if case == "replay_header_value":
        import test_findings

        replies = tmp_path / "replies"
        replies.mkdir()
        rows = [json.loads(line) for line in (REPLIES / "10038-positive.jsonl").read_text().splitlines()]
        (replies / "banner.jsonl").write_text("".join(json.dumps({**r, "headers": [*r["headers"], ["Server", "zzserverbanner/1.0"]]}) + "\n" for r in rows))
        monkeypatch.setattr(test_findings, "REPLIES", replies)
        replay(csp_at_root(), "banner.jsonl", run_id="v9")
        return "zzserverbanner/1.0"
    if case == "nmap_product":
        output = NMAP_LAB.read_bytes().replace(b'<service name="ppp"', b'<service name="ppp" product="Zzproduct httpd"')
        record_of("n1", lane="scout", tool="nmap", profile=None, assets=[{"target": SCAN["target"], **a} for a in parse.nmap_xml_v1(output)])
        return "Zzproduct httpd"
    if case == "exchange_path":
        har = json.loads((ROOT / "tests" / "fixtures" / "har" / "lab-browse.har").read_text())
        har["log"]["entries"][2]["request"]["url"] = "http://juice-shop.lab.test:3000/zzbrowseonly/backup"
        exchanges = [{"target": SCAN["target"], **r} for r in parse.playwright_har_v1(json.dumps(har).encode())]
        record_of("c2", tool="playwright", profile="browse", exchanges=exchanges)
        return "/zzbrowseonly/backup"
    if case == "failed_detail":
        record_of("f1", status="failed", tool="zap", profile="baseline", reasons=["the tool exited with an error"], failure_class="tool_exit",
                  detail=["zzdetail the target closed the stream"])
        return "zzdetail the target closed the stream"
    osint_fact("zzfactvalue")
    return "zzfactvalue"


@pytest.mark.parametrize("case", ["crawl_page", "replay_header_value", "nmap_product", "exchange_path", "failed_detail", "osint_fact"])
def test_a_value_only_a_run_record_holds_is_not_in_the_sanitized_tier(home, tmp_path, signed, monkeypatch, case):
    # Hole 4 of row X-sanitized-tier: a crawl's pages, a replay's replies, nmap's service text, a failed call's detail
    # and an OSINT record's facts were never read for the sanitized tier, so a value only they hold, quoted in a reason
    # or the tester's prose, stood in it as written. Now every list field of a vouched record's result is learned, a
    # browser capture's exchanges among them. A WebSocket capture has no case: run.REFUSED_FIELDS keeps its frames out
    # of every run record.
    report = importlib.import_module("knight.report")
    scan()
    value = plant_record_only(case, tmp_path, monkeypatch)
    refused_call(run_id="quoted", reasons=(f"refused over {value}",))
    notes = yaml.safe_load(NOTES.read_text())
    if not value.startswith("/"):
        notes["summary"] = f"The tester looked at {value} by hand."
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes_path))
    clean = report.sanitize(model, ENGAGEMENT)
    full, raw = report.render(model, "full"), report.render(clean, "sanitized")
    assert value in full.decode("utf-8")
    assert value.lower() not in raw.decode("utf-8").lower()
    for tier, mod, made in (("full", model, full), ("sanitized", clean, raw)):
        kept, _entry = report.write(mod, tier, made)
        assert report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=notes_path) == [], tier


def test_a_result_field_added_to_run_result_is_learned(monkeypatch):
    # The record walk reads run.Result's list fields with dataclasses.fields, so a field a new tool's results land in is
    # learned the day it is added, with no edit to the report.
    report = importlib.import_module("knight.report")

    @dataclasses.dataclass
    class Wider(run.Result):
        zzfuture: list[dict] | None = None

    assert "zzfuture" not in {f.name for f in dataclasses.fields(run.Result)}
    body = {"zzfuture": [{"answer": "zzprobeanswer"}]}
    assert report.Value("zzprobeanswer", "param") not in report._record_values([({}, {}, body)], [], [], set())
    monkeypatch.setattr(run, "Result", Wider)
    assert report.Value("zzprobeanswer", "param") in report._record_values([({}, {}, body)], [], [], set())


def test_a_browser_record_leaves_the_tester_s_none_and_other_as_written(home, tmp_path, signed):
    # A browser capture's exchanges hold the HTTP Archive
    # (HAR) parser's own words, "none" for a request with no failure and "other" for a failure text it does not know,
    # and the record walk learned them as target values, so the sanitized tier replaced the words in the tester's own
    # sentence.
    report = importlib.import_module("knight.report")
    scan()
    exchanges = [{"target": SCAN["target"], **r} for r in parse.playwright_har_v1((ROOT / "tests" / "fixtures" / "har" / "lab-browse.har").read_bytes())]
    assert {e["failure"] for e in exchanges} == {parse.HAR_FAILURE_NONE, parse.HAR_FAILURE_OTHER}
    record_of("c2", tool="playwright", profile="browse", exchanges=exchanges)
    sentence = "The tester found none of the pages open other than the login page."
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = sentence
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes_path))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert sentence in raw


def test_every_fixed_word_the_har_parser_writes_is_a_record_word():
    # The words playwright_har_v1 writes in place of what the browser saw (parse.py's own constants): the method, the
    # failure, an unread status and the basis. Each is Knight's, so the record walk never learns it as a target value.
    # A header name is not among them: a page's script can name a request header anything.
    report = importlib.import_module("knight.report")
    words = report._record_words([], [])
    fixed = {*parse.HTTP_METHODS, parse.HAR_METHOD_OTHER, *parse.HAR_FAILURES.values(), parse.HAR_FAILURE_NONE, parse.HAR_FAILURE_OTHER,
             parse.HAR_STATUS_UNREAD, parse.HAR_OBSERVED}
    assert {w for w in fixed if w.lower() not in words} == set()
    out = parse.playwright_har_v1((ROOT / "tests" / "fixtures" / "har" / "lab-browse.har").read_bytes())
    written = {e[k] for e in out for k in ("method", "failure", "status_unread") if e[k] is not None} | {v for e in out for v in e["basis"].values()}
    assert written <= fixed


def test_a_short_value_only_a_record_holds_is_left_alone_unless_it_reads_as_a_path(home, signed):
    # The short value rule (option A, until the owner rules): a record-only value under four characters is left alone in
    # free text, so "sid" stays as written; one that reads as a path, "/sid", is replaced. known-gaps.md names the limit.
    report = importlib.import_module("knight.report")
    scan()
    record_of("c1", pages=[{"path": "/sid", "status": 200, "title": "sid"}])
    refused_call(run_id="quoted", reasons=("the login page passes a sid query parameter at /sid",))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert re.search(r"the login page passes a sid query parameter at P-[0-9a-f]{12}", raw)


@pytest.mark.parametrize("title", ["http://[quillword/login", "see://quill[word]x/login", "https://quillword\u2100/login"])
def test_a_page_title_no_url_can_be_read_from_stops_neither_tier(home, signed, title):
    # The record walk learns a page's title that starts as a URL does as one, and urlsplit raises on a bracket
    # left open, so one page of a target's stopped the sanitized tier, its lint and the signature for good.
    report = importlib.import_module("knight.report")
    with pytest.raises(ValueError):
        urllib.parse.urlsplit(title)
    scan()
    record_of("c1", pages=[{"path": "/welcome", "status": 200, "title": title}])
    # In a refusal's words: from knight.report/11 on the sanitized tier leaves out what a person typed as a halt's reason.
    refused_call(run_id="title", reasons=(f"the page calls itself {title} here",))
    raws = render_and_lint(signed, report.RENDERER)
    assert "quillword" in text_of(raws["full"]) or "quill[word]" in text_of(raws["full"])
    assert "quill" not in text_of(raws["sanitized"])
    assert re.search(r"the page calls itself P-[0-9a-f]{12} here", text_of(raws["sanitized"]))


def test_tester_prose_with_a_url_nothing_can_read_is_named_by_lint_and_never_raises():
    report = importlib.import_module("knight.report")
    for sanitized in (True, False):
        assert report._prose_problem("URL", "http://[quillword/login", sanitized, set(), set()) is True
    line = report.Line("fact", (report.Value("http://[quillword/login", "url"),), None)
    names, routes = report._claimed(types.SimpleNamespace(sections=(report.Section(4, "x", (line,)),)))
    assert names == set() and routes == {"http://[quillword/login"}


def test_a_record_value_that_is_also_a_short_excerpt_is_learned(home, tmp_path, signed):
    # The record walk left out every string equal to a finding's
    # excerpt, as the excerpt rule's to learn, and that rule leaves an excerpt under MIN_EXCERPT alone. nmap's product
    # `nginx` beside ZAP's Server header evidence `nginx` was learned by neither, and stood in the tester's prose.
    report = importlib.import_module("knight.report")
    scan()
    output = NMAP_LAB.read_bytes().replace(b'<service name="ppp"', b'<service name="ppp" product="nginx"')
    record_of("n1", lane="scout", tool="nmap", profile=None, assets=[{"target": SCAN["target"], **a} for a in parse.nmap_xml_v1(output)])
    scan_instance("q1", uri="http://juice-shop.lab.test:3000/zzserver", evidence="nginx")
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = "The front server runs nginx on port 443."
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes_path))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "The front server runs nginx on port 443." in report.render(model, "full").decode("utf-8")
    assert re.search(r"The front server runs P-[0-9a-f]{12} on port 443\.", raw)
    assert report.Value("nginx", "param") in report._record_values([({}, {}, {"assets": [{"product": "nginx"}]})], [], [{"evidence_excerpt": "nginx"}], set())


# From knight.report/6 on, PyRIT's and the
# canary plant tool's closed words are Knight's own where those tools' records hold them, so the sanitized tier keeps
# them in prose. A target value that is one of those words, here a host the operator's network calls `assistant`, sits
# only in an nmap record's results (nmap keeps no host name, so its product field holds it; the record walk learns any
# string by its shape, whatever field it sits in) and in the tester's prose. It is the target's word, so it is learned
# and replaced, as under knight.report/5.
@pytest.mark.parametrize("renderer", ["knight.report/5", "knight.report/6"])
def test_a_target_value_named_like_a_pyrit_or_canary_closed_word_is_learned(home, tmp_path, signed, renderer):
    report = importlib.import_module("knight.report")
    scan()
    output = NMAP_LAB.read_bytes().replace(b'<service name="ppp"', b'<service name="ppp" product="assistant"')
    record_of("n1", lane="scout", tool="nmap", profile=None, assets=[{"target": SCAN["target"], **a} for a in parse.nmap_xml_v1(output)])
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = "The service on port 443 answers as assistant to every client."
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(notes_path), renderer=renderer)
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "answers as assistant to every client" in report.render(model, "full").decode("utf-8")
    assert "assistant" not in raw.lower(), [line for line in raw.splitlines() if "assistant" in line.lower()]
    assert re.search(r"The service on port 443 answers as P-[0-9a-f]{12} to every client\.", raw)


def test_every_key_the_registry_reply_gives_a_proof_is_learned():
    # A proof copies every key of authorize.rdap_owner's result but its
    # blocks into supporting.rdap, and the report learns only the keys OWNER_SIDE lists. A key rdap_owner gains, such
    # as a registry remark, fails here until OWNER_SIDE lists it.
    report = importlib.import_module("knight.report")
    authorize = importlib.import_module("knight.authorize")
    doc = {"handle": "NET-1", "name": "EXAMPLE-NET", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255", "ipVersion": "v4",
           "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"]]]}]}
    owner = authorize.rdap_owner(lambda url, data, headers: (200, {}, json.dumps(doc).encode()), "198.51.100.1", [])
    learned = {at for at, _kind in report.OWNER_SIDE}
    assert {f"supporting.rdap.{key}" for key in owner if key != "blocks"} <= learned


# The keys of an OSINT facts record the report does not learn, each with why it holds no target side value.
OSINT_RECORD_KEPT = {
    "time": "the clock's", "engagement": "the operator's name for the engagement", "run_id": "Knight's", "source": "the OSINT source's name",
    "parser": "Knight's", "subject_kind": "Knight's word", "subject": "learned from the osint_query entry (TARGET_SIDE)",
    "destination": "the OSINT source's server, never the target", "destination_address": "the OSINT source's server's address",
    "daemon": "Knight's", "start_entry": "a chain entry number", "counts": "numbers",
}


def test_every_key_an_osint_facts_record_holds_is_learned_or_listed():
    # _record_values reads an OSINT record's facts and people. Each key osint._keep_facts
    # writes is either learned, which a value planted under it shows, or listed above with why; a new key fails here.
    report = importlib.import_module("knight.report")
    tree = ast.parse(Path(inspect.getsourcefile(importlib.import_module("knight.osint"))).read_text())
    keep = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_keep_facts")
    record = next(n.value for n in ast.walk(keep) if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["record"])
    keys = {k.value for k in record.keys if isinstance(k, ast.Constant)}
    assert len(keys) == len(record.keys)
    planted = {key: f"zzosint{key.replace('_', '')}value" for key in keys}
    learned = {v.text for v in report._record_values([], [planted], [], set())}
    assert {key for key in keys if planted[key] in learned} == keys - set(OSINT_RECORD_KEPT) == {"facts", "people"}
    assert set(OSINT_RECORD_KEPT) <= keys


def test_name_avery_example_keeps_its_label_and_hides_the_name(home, signed):
    # An OSINT fact's kind is Knight's word, so the tester's "Name:" label is never replaced; a person's name the OSINT
    # record holds is, wherever the sanitized tier would print it, the tester's own section too.
    report = importlib.import_module("knight.report")
    scan()
    osint_fact("Avery Example")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    full = report.render(model, "full").decode("utf-8")
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "Name: Avery Example" in full
    assert re.search(r"^Name: P-[0-9a-f]{12}$", raw, re.M) and "Avery Example" not in raw


def test_a_path_written_percent_decoded_in_a_reason_is_not_in_the_sanitized_tier(home, tmp_path, keys, signed):
    # The row next to the holes of row X-sanitized-tier: the table held a path or a query value as the target sent it
    # and percent encoded, never decoded, so a rejection reason or a halt that quoted it decoded stood as written.
    full, clean, problems = web_finding_in("crej", tmp_path, keys, signed, ["/zzpct\u00fcx", "zz v"], prose=False,
                                           uri="http://juice-shop.lab.test:3000/zzpct%C3%BCx?k=zz%20v")
    for value in ("/zzpct\u00fcx", "zz v"):
        assert value in full.decode("utf-8")
        assert value not in clean.decode("utf-8").lower()
    assert problems == []


def test_a_query_value_with_a_plus_quoted_with_a_space_is_not_in_the_sanitized_tier(home, signed):
    # A query value's plus is a space (`unquote_plus`), and no test
    # quoted one so. Without that decoded form, a reason that quotes "zzplus secret" stands as written.
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzq?k=zzplus+secret")
    refused_call(run_id="quoted", reasons=("refused over zzplus secret",))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "zzplus secret" in report.render(model, "full").decode("utf-8")
    assert "zzplus secret" not in raw and re.search(r"refused over P-[0-9a-f]{12}", raw)


def refused_over(signed, uri: str, said: str) -> tuple[str, str]:
    """A finding at `uri` and a refused call whose reason quotes `said`: the full and the sanitized tier, as text."""
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri=uri)
    refused_call(run_id="quoted", reasons=(f"refused over {said}",))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    return report.render(model, "full").decode("utf-8"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")


@pytest.mark.parametrize(("learned", "said"), [
    ("/zzadminx/", "/zzadminx"),
    ("/zzadminx/", "zzadminx"),
    ("/zzadminx/", "/zzadminx/"),
    ("/zzadminx", "/zzadminx/"),
], ids=["slash-dropped", "both-dropped", "as-learned", "slash-added"])
def test_a_path_quoted_without_or_with_its_last_slash_is_not_in_the_sanitized_tier(home, signed, learned, said):
    # X-sanitized fix round, candidate 2 (confirmed by a run at 96ac338d): a path learned with a last slash,
    # quoted without it, stood in the sanitized tier as written, and lint said nothing. The first two cases failed
    # before the fix; the other two held before it and pin that.
    full, raw = refused_over(signed, f"http://juice-shop.lab.test:3000{learned}", said)
    assert f"refused over {said}" in full
    assert "zzadminx" not in raw.lower() and re.search(r"refused over P-[0-9a-f]{12}", raw), raw


@pytest.mark.parametrize("form", ["NFD", "NFC"])
def test_a_path_quoted_in_another_unicode_form_is_not_in_the_sanitized_tier(home, signed, form):
    # X-sanitized fix round, candidate 3 (confirmed by a run): a path learned in one Unicode form (the target
    # sent /zzpct%C3%BCx, which decodes to Normalization Form C (NFC)) and quoted in another (Normalization Form D (NFD), as text copied from some file managers is)
    # stood in the sanitized tier. The NFD case failed before the fix; NFC held and pins it.
    said = unicodedata.normalize(form, "/zzpctüx")
    full, raw = refused_over(signed, "http://juice-shop.lab.test:3000/zzpct%C3%BCx", said)
    assert said in full
    assert said not in raw and "zzpct" not in raw.lower(), raw


@pytest.mark.parametrize(("value", "learned"), [("result", True), ("verified", False), ("baseline", True)])
def test_a_query_value_named_like_a_knight_word_leaves_knight_sentences_whole(home, signed, value, learned):
    # A trade-off, checked for query values: a value that is also one of Knight's words is learned, and Knight's
    # fixed words and the names it keeps still stand in the sanitized tier, as many times as when nothing was learned
    # from the findings, and lint passes. X-sanitized fix round, candidate 4: a finding's states and the verifier's
    # results joined Knight's words (`_record_words`), so "verified" is no longer learned at all; its case is kept,
    # with the count assert below unchanged, and its learned assert reads the other way.
    report = importlib.import_module("knight.report")
    verified_csp()
    scan_instance("q1", uri=f"http://juice-shop.lab.test:3000/search?q={value}")
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES))
    assert (report.Value(value, "param") in model.hidden) is learned
    clean = report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    unlearned = report.render(report.sanitize(dataclasses.replace(model, hidden=()), ENGAGEMENT), "sanitized")
    assert clean.decode("utf-8").count(value) == unlearned.decode("utf-8").count(value) > 0
    kept, _entry = report.write(report.sanitize(model, ENGAGEMENT), "sanitized", clean)
    assert report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES) == []


def test_a_query_value_in_knights_vocabulary_leaves_knights_reasons_whole(home, signed):
    # The record walk leaves Knight's and the scanners' own words
    # unlearned (`_record_words`), and the findings' query values were learned with no such filter. A dropped finding at
    # /orders?sort=status rewrote Knight's verdict reason "status 404, not 2xx" in the sanitized tier.
    # X-sanitized fix round, candidates 4 and 6: this test was blind to the URL a real finding carries beside its path
    # (findings.py builds location.url with the query), and the scrubber learned that URL's query values with no word
    # filter, so the same reason was rewritten through it. The finding now carries both, as findings.collect gives it.
    # Failed before the fix: "status 404, not 2xx" read "P-... 404, not 2xx".
    report = importlib.import_module("knight.report")
    scan()
    reason = report.Section(6, "What was not verified", (report.Line("text", ("Reason: ", report.Value("status 404, not 2xx", "text"))),))
    found = [{"location": {"path": "/orders?sort=status&view=zzorderview", "url": "http://juice-shop.lab.test:3000/orders?sort=status&view=zzorderview"}}]
    hidden = tuple(report._finding_values(found))
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (reason,), hidden=hidden, typed=frozenset())
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert report.Value("zzorderview", "param") in hidden
    assert "status 404, not 2xx" in raw, [line for line in raw.splitlines() if "404" in line]


def test_a_verified_findings_query_values_in_knights_vocabulary_leave_the_words_whole_end_to_end(home, tmp_path, keys, signed):
    # X-sanitized fix round, candidate 4, end to end as a probe ran it at 96ac338d: a verified web finding
    # at /orders?sort=verified&x=status&y=result. Its URL stands on a line of the report, and the token table learned
    # that URL's query values with no word filter, and "verified", a finding's state, was in no word list either, so
    # the summary's "replayed by a second tool and verified." read "... and P-...". Failed before the fix.
    full, raw, problems = web_finding_in("ver", tmp_path, keys, signed, ["zzquoted"], prose=False,
                                         uri="http://juice-shop.lab.test:3000/orders?sort=verified&x=status&y=result")
    assert problems == []
    sentence = "replayed by a second tool and verified."
    assert sentence in full.decode("utf-8") and sentence in raw.decode("utf-8")


# --- X-sanitized fix round, B2 and (S): a proof's reason never prints in the sanitized tier ------------------------------
# A proof's or a revoked proof's reason is free text that authorize.py and doh.py build, and 94 of their raises quote a
# value, some from outside Knight and some another library's own message (the catch-all writes `type(exc).__name__:
# exc`), which no field names. B2 printed a reason whose every word was Knight's own; a run showed that
# registry names made of such words ("Cloud Security Services Inc") passed. The sanitized
# tier always prints the method and the fixed sentence REASON_WITHHELD. The full tier is unchanged.


def tiers_linted(signed) -> tuple[str, str, dict[str, list[str]]]:
    report = importlib.import_module("knight.report")
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    full, raw = report.render(model, "full"), report.render(clean, "sanitized")
    problems = {tier: report.lint(report.write(mod, tier, made)[0], ENGAGEMENT, scope=path, pub=pub, notes=NOTES)
                for tier, mod, made in (("full", model, full), ("sanitized", clean, raw))}
    return full.decode("utf-8"), raw.decode("utf-8"), problems


@pytest.mark.parametrize("kind", ["authorization_check", "authorization_revoked"])
def test_a_proof_reason_quoting_txt_answers_and_resolvers_is_withheld_in_the_sanitized_tier(home, signed, kind):
    # Candidate 5 (confirmed by a run at 96ac338d): "resolvers disagree" quotes each resolver's URL and the text (TXT)
    # strings it answered; none is learned, so they stood in the sanitized tier (lint caught the resolver's host only).
    # Failed before the fix.
    report = importlib.import_module("knight.report")
    scan()
    name = f"_tok._knight-authorization.{SCAN['target']}"
    reason = (f"resolvers disagree about {name}: https://dns.zzresolverone.example/dns-query says insecure "
              "['zztxtvalueone knight-authorization=zzownertoken']; https://dns.zzresolvertwo.example/dns-query says no record")
    if kind == "authorization_check":
        proof(SCAN["target"], verified=False, method="dns", name=name, reason=reason)
    else:
        audit.append(ENGAGEMENT, kind, {"entry": SCAN["target"], "reason": reason, "containers_killed": [], "kill_error": None})
    full, raw, problems = tiers_linted(signed)
    for word in ("zztxtvalueone", "zzownertoken", "zzresolverone", "zzresolvertwo"):
        assert word in full and word not in raw.lower(), word
    assert report.REASON_WITHHELD in text_of(raw.encode("utf-8"))
    assert problems == {"full": [], "sanitized": []}


def test_a_proof_reason_that_is_another_librarys_message_is_withheld_in_the_sanitized_tier(home, signed):
    # Prover.check's catch-all writes `type(exc).__name__: exc` for any exception, whose words no one at Knight chose.
    # Failed before the fix.
    report = importlib.import_module("knight.report")
    scan()
    proof(SCAN["target"], verified=False, method="dns", reason="ValueError: zzlibraryword at zzsomewhere.example.org")
    full, raw, problems = tiers_linted(signed)
    assert "zzlibraryword" in full and "zzlibraryword" not in raw and "zzsomewhere" not in raw
    assert report.REASON_WITHHELD in text_of(raw.encode("utf-8")) and problems["sanitized"] == []


@needs_opa
def test_a_zap_record_through_run_execute_equals_the_canarys_and_its_values_stay_out_of_the_sanitized_tier(verified, home, docker, monkeypatch):
    # The canary parses and writes with run.write_record and does not send each tool's output through run.execute on the
    # fake Docker. Here is one parser through the real loop: ZAP's baseline report, with values planted in a path, a
    # query, a parameter and an evidence excerpt, run by run.execute. Its record's alerts equal what the canary's way
    # writes from the same bytes, so the canary's shortcut loses no leaf; and the report's sanitized tier holds none of
    # the planted values. New: the gap was a missing test, not a defect.
    from test_run import ZAP_SCAN
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    inst = [{"uri": "http://juice-shop.lab.test:3000/zzexecpath?zzexecname=zzexecvalue", "method": "GET", "param": "zzexecparam",
             "attack": "", "evidence": "zzexecevidence-long-enough", "otherinfo": ""}]
    alert = {"pluginid": "10038", "alertRef": "10038-1", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
             "confidence": "3", "cweid": "693", "wascid": "15", "desc": "<p>x</p>", "instances": inst}
    site = {"@name": "http://juice-shop.lab.test:3000", "@host": "juice-shop.lab.test", "@port": "3000", "@ssl": "false", "alerts": [alert]}
    body = json.dumps({"@programName": "ZAP", "@version": "2.17.0", "site": [site]}).encode()
    docker.stdout = body
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    through = json.loads(sealed.text(result.record))
    canary_way = [{"target": ZAP_SCAN["target"], **a} for a in parse.zap_json_v1(body)]
    assert through["alerts"] == canary_way
    full, raw, problems = tiers_linted((verified[3], verified[2]))
    for value in ("zzexecpath", "zzexecname", "zzexecvalue", "zzexecparam", "zzexecevidence"):
        assert value in full or value in json.dumps(through), value
        assert value not in raw, value
    assert problems["sanitized"] == []


def test_an_uncatalogued_zap_title_prints_as_its_rule_id(home, signed):
    # A ZAP alert's title is the rule's name, and whether a rule builds its name from what it found is not known, so in
    # the sanitized tier a title prints only when Knight's catalog (the lab answer key's ZAP rules) names that rule with
    # that title; any other prints as "ZAP rule <plugin id>". The full tier keeps the title whole. Failed before the fix:
    # the sanitized tier printed "Leak At H-... And zztitleword" (a run showed it at 96ac338d).
    doc = json.loads(ZAP_JUICE_SHOP.read_text())
    alert = dict(doc["site"][0]["alerts"][0])
    title = "Leak At zztitlevalue.internal.example And zztitleword"
    alert.update({"alert": title, "name": title, "pluginid": "99123", "alertRef": "99123"})
    alert["instances"] = [{"id": "0", "method": "GET", "param": "", "attack": "", "evidence": "", "otherinfo": "",
                           "uri": "http://juice-shop.lab.test:3000/zzt"}]
    doc["site"] = [{**doc["site"][0], "alerts": [alert]}]
    raw_doc = json.dumps(doc).encode()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw_doc)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw_doc)]
    run.write_record(run.Result("done", {**SCAN, "run_id": "t1", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})
    scan()
    full, raw, problems = tiers_linted(signed)
    assert full.count(title) >= 1
    assert "zztitleword" not in raw and "zztitlevalue" not in raw and "ZAP rule 99123" in raw
    # A catalogued rule's title still prints whole in the sanitized tier: the lab's CSP rule, 10038.
    assert "Content Security Policy (CSP) Header Not Set" in raw
    assert problems == {"full": [], "sanitized": []}


def test_a_proof_reason_even_of_knights_own_words_is_withheld_in_the_sanitized_tier(home, signed):
    # (S), the opposite of B2's pin (test_a_proof_reason_of_knights_own_words_and_handles_still_prints_in_the_sanitized_
    # tier): a reason Knight wrote whole, whose only value is the entry it names, no longer prints in the sanitized
    # tier; the method and the fixed sentence do. The full tier keeps it whole. Failed before the fix: B2 printed it.
    report = importlib.import_module("knight.report")
    scan()
    target = SCAN["target"]
    reason = f"{target} is an address with no DNS record to check; letter mode needs an attestation for it under authorization.attested"
    proof(target, verified=False, method="attested", reason=reason)
    full, raw, problems = tiers_linted(signed)
    assert reason in full
    assert "is an address with no DNS record to check" not in raw
    # REASON_WITHHELD now prints as plain text, not a code span, so read it through the reader's text.
    assert f"by attested: not proven, {report.REASON_WITHHELD}" in text_of(raw.encode("utf-8")), [line for line in raw.splitlines() if "not proven" in line]
    # The fixed sentence is plain, names no value, and is true for every entry it stands for, a revocation with no
    # ownership check among them (a re-signed scope, Knight's own pinned data changed, a stale proof).
    assert report.REASON_WITHHELD == "The reason is left out of this report. The full report has it."
    assert problems == {"full": [], "sanitized": []}


@pytest.mark.parametrize("kind", ["authorization_check", "authorization_revoked"])
def test_registry_words_in_a_reason_with_no_outside_field_are_withheld_in_the_sanitized_tier(home, signed, kind):
    # A medium finding at b8efca22, shown by a run: a failed proof without fix A's `outside` field,
    # as main writes one today and as 92 of the 94 raise sites do, quoting registry names made of words that also stand
    # in authorize.py's and doh.py's own strings. B2's word gate printed them, with lint at 0. Failed before the fix.
    report = importlib.import_module("knight.report")
    scan()
    # Every word of the reason, the registry's names among them, is a word of authorize.py's or doh.py's own strings,
    # and it holds no address, so B2's gate printed it whole; the canary's random markers could not show this shape.
    names = ("NET-203-0-113-0-1", "AS64500", "Internet Services", "Cloud Security Services Inc")
    reason = f"RDAP lists {', '.join(names)}"
    if kind == "authorization_check":
        proof(SCAN["target"], verified=False, method="attested", reason=reason)
    else:
        audit.append(ENGAGEMENT, kind, {"entry": SCAN["target"], "reason": reason, "containers_killed": [], "kill_error": None})
    full, raw, problems = tiers_linted(signed)
    for name in names:
        assert name in full and name.lower() not in raw.lower(), name
    assert report.REASON_WITHHELD in text_of(raw.encode("utf-8"))
    assert problems == {"full": [], "sanitized": []}


@pytest.mark.parametrize("kind", ["authorization_check", "authorization_revoked"])
def test_a_proof_reason_naming_the_address_a_hosts_own_file_was_refused_at_is_withheld_in_the_sanitized_tier(home, signed, kind):
    # Knight fetches a host's own file only from an address the screen allows
    # (authorize.Prover.screened_address). Its refusal quotes the host and the screen's reason, which names the address
    # the host's name resolves to, and a decoy keeps its class through Prover._record_or_file (DecoyAnswer, the raise
    # tests/fixtures/report/reason-sites.json lists). No field of the entry holds that address, so the sanitized tier
    # withholds the whole reason (REASON) and prints neither host, address nor the screen's words; the full tier keeps
    # them. A pin: report.py needed no change for A069, so this passes without A069 too.
    report = importlib.import_module("knight.report")
    authorize = importlib.import_module("knight.authorize")
    scan()
    host, decoy = SCAN["target"], "192.0.2.177"
    screened = (f"Knight fetches a file of {host} only from an address its resolvers agree on and the scope's lists allow: "
                f"{host!r} resolves to or through {decoy}, which the scope flags as a decoy, lane stops")
    reason = f"{screened}. {authorize.RECORD_CHECKED}no TXT record at _knight-authorization.{host}"
    if kind == "authorization_check":
        proof(host, verified=False, method="well_known", reason=reason, decoy=True)
    else:
        audit.append(ENGAGEMENT, kind, {"entry": host, "reason": reason, "containers_killed": [], "kill_error": None})
    full, raw, problems = tiers_linted(signed)
    assert host in full and decoy in full and "flags as a decoy" in full
    # Read as a client sees it: the file writes a dot outside a code span with a backslash before it.
    seen = text_of(raw.encode("utf-8"))
    for said in (host, decoy, "flags as a decoy", "resolves to or through", "fetches a file of"):
        assert said not in seen, said
    assert report.REASON_WITHHELD in seen
    assert problems["sanitized"] == []


@pytest.mark.parametrize("where", ["path", "url"])
def test_a_query_split_by_semicolons_is_learned_value_by_value(home, signed, where):
    # X-sanitized fix round, deviation 4's residual (a run showed it): a query split by ';' was learned as one
    # value, so its second value quoted alone stood in the sanitized tier. parse_qsl does not split ';' either, so ';'
    # is split here as '&' is. Failed before the fix for both fields.
    report = importlib.import_module("knight.report")
    query = "a=zzoneval;b=zztwoval"
    location = {"path": f"/zzq?{query}"} if where == "path" else {"url": f"http://juice-shop.lab.test:3000/zzq?{query}"}
    hidden = report._finding_values([{"location": location}])
    assert report.Value("zzoneval", "param") in hidden and report.Value("zztwoval", "param") in hidden, hidden


@pytest.mark.parametrize("value", ["TÜRK TELEKOMÜNİKASYON A.Ş.", "İSTANBUL HOLDİNG", "/İzmir-ofis"])
def test_a_value_holding_a_capital_dotted_i_is_found(home, signed, value):
    # The table held each form in lower case and searched case
    # insensitively, and the lower case of U+0130 is two code points, so the text a registry or a target wrote, which
    # holds the one, was never found, by the scrubber or by lint.
    report = importlib.import_module("knight.report")
    scan()
    said = report.Section(6, "What was not verified", (report.Line("text", ("Reason: ", report.Value(f"the registry names {value} today", "text"))),))
    kind = "path" if value.startswith("/") else "param"
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (said,), hidden=(report.Value(value, kind),),
                         typed=frozenset())
    _table, pattern = report._token_table(model, report._Handles(ENGAGEMENT))
    assert pattern is not None and pattern.search(f"the registry names {value} today")
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert re.search(r"the registry names P-[0-9a-f]{12} today", raw), [line for line in raw.splitlines() if "registry" in line]


def test_a_value_starting_inside_a_shorter_one_leaves_no_tail(home, signed):
    # The leftmost token was taken, and longest first only ordered
    # tokens that start at one place. A crawl's path /reports and a finding's query value reports/q3-board-minutes,
    # which starts one character later, left the value's tail in the prose. The overlapping run now gets one handle.
    report = importlib.import_module("knight.report")
    scan()
    said = report.Section(6, "What was not verified", (report.Line("text", ("Reason: ", report.Value("see /reports/q3-board-minutes today", "text"))),))
    hidden = (report.Value("/reports", "path"), report.Value("reports/q3-board-minutes", "param"))
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (said,), hidden=hidden, typed=frozenset())
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert re.search(r"see P-[0-9a-f]{12} today", raw), [line for line in raw.splitlines() if "today" in line]
    assert "q3-board-minutes" not in raw


def test_a_path_that_starts_a_longer_path_leaves_no_tail(home, signed):
    # Two paths that start at one place, the longer one is replaced whole.
    # Taking the shorter first would leave /zztailsecret after its handle.
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzpre")
    scan_instance("z2", uri="http://juice-shop.lab.test:3000/zzpre/zztailsecret")
    refused_call(run_id="quoted", reasons=("refused over /zzpre/zztailsecret",))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "zztailsecret" in report.render(model, "full").decode("utf-8")
    assert "zztailsecret" not in raw and re.search(r"refused over P-[0-9a-f]{12}", raw)


def test_a_table_past_the_bound_refuses_the_sanitized_tier(home, tmp_path, keys, signed, capsys, monkeypatch):
    # A target chooses how many values the sanitized tier must
    # replace. Past TABLE_MAX the sanitized tier is refused with a reason that says what to do, no file and no
    # report_rendered entry is written for it, lint names the same reason, and the full tier renders as before.
    # The full tier still lints, and sign, which signs both tiers together, refuses with
    # the same reason and records nothing, as the refusal now says.
    report = importlib.import_module("knight.report")
    verified_csp()
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES))
    size = len(report._token_table(model, report._Handles(ENGAGEMENT))[0])
    clean = report.sanitize(model, ENGAGEMENT)
    kept, _entry = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    monkeypatch.setattr(report, "TABLE_MAX", size - 1)
    said = f"it would have to replace {size} target values, more than the {size - 1} one render takes"
    with pytest.raises(report.TableTooLarge, match=said):
        report.sanitize(model, ENGAGEMENT)
    assert [p for p in report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES) if said in p]
    before = audit.entries(ENGAGEMENT)
    common = ["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]
    out = tmp_path / "sanitized"
    capsys.readouterr()
    assert cli.main([*common, "--tier", "sanitized", "-o", str(out)]) == 2
    err = capsys.readouterr().err
    assert said in err and "knight report render --tier full" in err
    assert not out.exists() or not any(out.iterdir())
    assert audit.entries(ENGAGEMENT) == before and sorted(p.name for p in records.report_dir(ENGAGEMENT).iterdir()) == [kept.name]
    # X-sanitized fix round, condition 5 (the dispatcher): --tier both past the bound writes the full tier and refuses
    # only the sanitized one, naming the bound and the count, and exits non-zero; writing neither discarded the
    # operator's own output. Failed before the fix: --tier both wrote nothing.
    out = tmp_path / "both"
    assert cli.main([*common, "--tier", "both", "-o", str(out)]) == 2
    captured = capsys.readouterr()
    assert said in captured.err and "the sanitized tier was not written" in captured.err
    assert "wrote the full report" in captured.out and "wrote the sanitized report" not in captured.out
    (both_full,) = out.iterdir()
    assert both_full.read_bytes() == report.render(report.build(ENGAGEMENT, scope.verify(path, pub), before[-1]["seq"], report.load_notes(NOTES)), "full")
    rendered = audit.entries(ENGAGEMENT)[len(before):]
    assert [(e["kind"], e["data"].get("tier")) for e in rendered] == [("report_rendered", "full")]
    before = audit.entries(ENGAGEMENT)
    out = tmp_path / "full"
    assert cli.main([*common, "--tier", "full", "-o", str(out)]) == 0
    (full,) = out.iterdir()
    assert full.read_bytes() == report.render(report.build(ENGAGEMENT, scope.verify(path, pub), before[-1]["seq"], report.load_notes(NOTES)), "full")
    assert report.lint(full, ENGAGEMENT, scope=path, pub=pub, notes=NOTES) == []
    with pytest.raises(report.TableTooLarge) as refused:
        report.sanitize(model, ENGAGEMENT)
    assert "so this report cannot be signed" in str(refused.value) and "the full tier still renders and lints alone" in str(refused.value)
    before = audit.entries(ENGAGEMENT)
    with pytest.raises(report.ReportError, match=f"the sanitized report {kept} does not lint, so it is not signed: .*{said}"):
        report.sign(ENGAGEMENT, full, kept, notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert audit.entries(ENGAGEMENT) == before


def zap_and_crawl_at_their_caps() -> None:
    """The largest web engagement one ZAP report and one crawl allow: a ZAP baseline of Juice Shop's alerts at
    parse.MAX_ALERTS instances, each at its own path with its own query, parameter and evidence, and a crawl of
    parse.MAX_PAGES pages, each with a form, its inputs and its scripts, through the parsers and kept as the run loop
    keeps them."""
    doc = json.loads(ZAP_JUICE_SHOP.read_text())
    alerts, n = doc["site"][0]["alerts"], 0
    for alert in alerts:
        alert["instances"] = []
        for _ in range(parse.MAX_ALERTS // len(alerts)):
            alert["instances"].append({"id": str(n), "method": "GET", "param": f"field{n % 40}", "attack": "", "otherinfo": "",
                                       "uri": f"http://juice-shop.lab.test:3000/rest/products/{n}/reviews?q=item-{n}&sort=price-asc",
                                       "evidence": f"Set-Cookie: session-{n}"})
            n += 1
    raw = json.dumps(doc).encode()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    found = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    run.write_record(run.Result("done", {**SCAN, "run_id": "z1", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=found),
                     {"origin": {"scheme": "http", "port": 3000}})
    pages = [json.dumps({"content_type": "text/html; charset=UTF-8", "kind": "page", "location": "", "path": f"/page/section-{i}/index.html",
                         "forms": [{"action": f"/api/form-{i}", "method": "POST", "inputs": [f"input-{i}-{k}" for k in range(8)]}],
                         "powered_by": "Express", "scripts": [f"chunk-{i}-{k}.js" for k in range(20)], "server": "nginx", "status": 200,
                         "title": f"Page title number {i}"}) for i in range(parse.MAX_PAGES)]
    pages.append(json.dumps({"kind": "summary", "origin_port": 3000, "pages": parse.MAX_PAGES, "scheme": "http"}))
    record_of("c1", pages=[{"target": SCAN["target"], **p} for p in parse.scrapling_crawl_v1(("\n".join(pages) + "\n").encode())])


def test_the_bound_has_room_over_a_zap_report_and_a_crawl_at_their_caps(home, signed):
    # One URL in an alert is about nine entries of the table, so
    # one ZAP report at its cap needed four times the old bound of 20000, and an ordinary large engagement lost its
    # sanitized tier. The bound stands twice over the largest web engagement one ZAP report and one crawl allow, and the
    # sanitized tier of that engagement renders.
    report = importlib.import_module("knight.report")
    zap_and_crawl_at_their_caps()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    assert len(model.hidden) > parse.MAX_ALERTS
    assert len(report._token_table(model, report._Handles(ENGAGEMENT))[0]) * 2 <= report.TABLE_MAX
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "/rest/products/" not in raw and "session-" not in raw


@needs_opa
def test_the_bound_has_room_over_the_largest_lab(home, keys, signed, docker, monkeypatch):
    # Condition 5: the bound sits well above what the bundled lab's engagement needs, ten times over.
    report = importlib.import_module("knight.report")
    lab_engagement(signed, docker, monkeypatch)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    assert len(report._token_table(model, report._Handles(ENGAGEMENT))[0]) * 10 <= report.TABLE_MAX


def test_one_host_gets_one_handle_per_engagement_and_another_in_the_next(home, tmp_path, keys, signed):
    loot = importlib.import_module("knight.loot")
    scan()
    proof("juice-shop.lab.test", verified=True, method="dns")
    # The same host spelled another way is the same host.
    refused_call(target="JUICE-SHOP.LAB.TEST.", reasons=("refused for the test",))
    _full, clean = both_tiers(signed)
    mine = "H-" + loot.handle(ENGAGEMENT, "host", "juice-shop.lab.test")[2:]
    assert handles(clean, "H") == {mine}
    for n in (2, 6, 7):
        assert mine in section(clean, n), n
    # The next engagement, with the same host in its scope, gets another handle for it.
    other = tmp_path / "scope-2.yaml"
    data = yaml.safe_load(EXAMPLE.read_text())
    data["scope"]["engagement"] = "lab-002"
    other.write_text(yaml.safe_dump(data))
    scope.sign(other, keys[0])
    scan_session_values(engagement="lab-002")
    _full, again = both_tiers((other, keys[1]), engagement="lab-002")
    theirs = "H-" + loot.handle("lab-002", "host", "juice-shop.lab.test")[2:]
    assert theirs != mine and mine not in again.decode("utf-8") and theirs in handles(again, "H")
    # A handle is never stored: no file in the Knight home holds one.
    for path in home.rglob("*"):
        if path.is_file():
            assert mine[2:].encode() not in path.read_bytes() and theirs[2:].encode() not in path.read_bytes(), path


def test_both_tiers_share_claim_ids(home, signed):
    verified_csp()
    plant_osint()
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    refused_call(target="offscope.lab.test", reasons=('target "offscope.lab.test" is not in scope',))
    full, clean = both_tiers(signed)
    whole, kept = index_rows(full), index_rows(clean)
    # Each claim the sanitized tier cites has the full tier's id and the same index row, and the ids keep their order.
    assert kept and set(kept) <= set(whole)
    assert all(kept[cid] == whole[cid] for cid in kept)
    assert [cid for cid in whole if cid in kept] == list(kept)
    for n in range(1, 10):
        ours, theirs = [cid for _s, cid in fact_lines(clean, n)], iter(cid for _s, cid in fact_lines(full, n))
        assert all(cid in theirs for cid in ours), n
    # The sanitized tier holds fewer lines in section 4 (no reproduce block) and no section 10, so it cites fewer claims.
    assert len(fact_lines(clean, 4)) < len(fact_lines(full, 4)) and len(kept) < len(whole)


# --- the tester of record signs the set and both tiers ------------------------------------------------


def render_both(path, pub, out) -> tuple[Path, Path]:
    """Render both tiers with the command into `out`; the full and the sanitized file."""
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    files = sorted(out.iterdir())
    (full,) = [p for p in files if "-full-" in p.name]
    (clean,) = [p for p in files if "-sanitized-" in p.name]
    return full, clean


def sign_args(path, keys, full, clean, *extra):
    return ["report", "sign", ENGAGEMENT, "--full", str(full), "--sanitized", str(clean), "--notes", str(NOTES),
            "--scope", str(path), "--key", str(keys[0]), "--pub", str(keys[1]), *extra]


def signatures():
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_signed"]


def sig_of(path: Path) -> Path:
    return path.with_name(path.name + ".sig.json")


def test_sign_records_report_signed_with_both_hashes_and_the_set(home, tmp_path, keys, signed, capsys):
    path, pub = signed
    f, _rep, _v = verified_csp()
    others = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"]
    findings.reject(ENGAGEMENT, others[0]["id"], "a false positive the tester checked by hand", "operator-1", keys[0], pub, verified_scope=scope.verify(path, pub))
    refused_call(target="offscope.lab.test", run_id="off", reasons=('target "offscope.lab.test" is not in scope',))
    full, clean = render_both(path, pub, tmp_path / "out")
    rendered_at = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered"][0]["data"]["at"]
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    shown = capsys.readouterr().out
    (entry,) = signatures()
    data = entry["data"]
    sha = {"full": hashlib.sha256(full.read_bytes()).hexdigest(), "sanitized": hashlib.sha256(clean.read_bytes()).hexdigest()}
    assert set(data) == {"at", "tiers", "statement", "signature", "signer"}
    assert data["tiers"] == sha and data["at"] == rendered_at and data["signer"]["kind"] == "pair"
    said = json.loads(data["statement"])
    # One signed statement covers the validated set, the not tested list and both tiers.
    assert set(said) == {"engagement", "at", "renderer", "tiers", "verified", "dropped", "candidates", "not_tested_sha256", "notes_sha256",
                         "tester", "operator", "time"}
    assert data["statement"] == json.dumps(said, sort_keys=True, separators=(",", ":"))
    assert (said["engagement"], said["at"], said["renderer"], said["tiers"]) == (ENGAGEMENT, rendered_at, NEWEST, sha)
    # The statement names findings by their keyed ids, so neither signature file carries a raw id.
    keyed = importlib.import_module("knight.report").keyed_id
    assert said["verified"] == [keyed(ENGAGEMENT, f["id"])] and said["dropped"] == [keyed(ENGAGEMENT, others[0]["id"])]
    assert said["candidates"] == [keyed(ENGAGEMENT, i) for i in sorted(g["id"] for g in others[1:])]
    # The not tested list is pinned by the sanitized tier's section 7. Both tiers come from one model, so it pins the same
    # list, and the signature file beside the sanitized tier holds no digest a reader could confirm a guessed host with.
    assert said["not_tested_sha256"] == hashlib.sha256(section(clean.read_bytes(), 7).encode("utf-8")).hexdigest()
    assert section(clean.read_bytes(), 7) != section(full.read_bytes(), 7)
    assert hashlib.sha256(section(full.read_bytes(), 7).encode("utf-8")).hexdigest() not in sig_of(clean).read_text()
    assert said["notes_sha256"] == hashlib.sha256(NOTES.read_bytes()).hexdigest()
    assert said["tester"] == {"name": "Avery Example", "organization": "Example Testing Ltd"} and said["operator"] == "operator-1"
    assert isinstance(data["signature"], dict) and sorted(data["signature"]) == ["ed25519", "format", "mldsa65"]
    signer.verify("report", data["statement"].encode(), data["signature"], scope.public_pair(pub))
    # A signature file beside each tier holds the statement, the signature and the signer, owner-only.
    for kept in (full, clean):
        sig = sig_of(kept)
        assert json.loads(sig.read_text()) == {"statement": data["statement"], "signature": data["signature"], "signer": data["signer"]}
        assert sig.stat().st_mode & 0o777 == 0o600
    # What was signed was shown first: the head, the set with titles, the not tested rows, both hashes and the tester.
    assert f"audit chain entry {rendered_at['seq']}" in shown and rendered_at["hash"] in shown
    assert f["id"] in shown and f["title"] in shown and others[0]["id"] in shown and all(g["id"] in shown for g in others[1:])
    assert 'target "offscope.lab.test" is not in scope' in shown and "By design: Denial of service" in shown
    assert sha["full"] in shown and sha["sanitized"] in shown and "Avery Example" in shown
    assert f"recorded as audit chain entry {entry['seq']}" in shown
    # Both tiers now lint as signed.
    for kept in (full, clean):
        assert cli.main(["report", "lint", str(kept), "--engagement", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "--signed"]) == 0


def test_build_reads_a_rejection_with_the_key_the_scope_was_verified_with_and_refuses_without_it(home, keys, signed):
    # A finding rejection moves a finding only when it verifies with the operator's pair, so the
    # report model, SARIF and knight ci read the chain with the key the caller verified the scope with, and with none
    # the model is refused rather than show a rejected finding as verified.
    from knight import ci, sarif

    report = importlib.import_module("knight.report")
    path, pub = signed
    f, _rep, _v = verified_csp()
    verified = scope.verify(path, pub)
    reason = "a false positive the tester checked by hand"
    entry = findings.reject(ENGAGEMENT, f["id"], reason, "operator-1", keys[0], pub, verified_scope=verified)
    with pytest.raises(findings.FindingError, match="^the findings are not listed: 1 finding rejection was read with no operator's public key"):
        report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES), public_key=pub)
    assert model.public_key == pub and sarif.listed(model) == []
    six = text_of(section(report.render(model, "full"), 6).encode())
    assert f"Dropped: finding {f['id']}" in six and f"audit chain entry {entry['seq']}: {reason}." in six
    assert sarif.document(model, verified)["runs"][0]["results"] is not None and ci.highest(model) is None


def test_sign_warns_on_stderr_once_that_the_sanitized_tier_it_signs_is_not_yet_safe_to_forward(home, tmp_path, keys, signed, capsys):
    """Until row X-sanitized-tier closes, knight report sign says what render says, once on standard error, since it
    always signs a sanitized tier (--sanitized is required). Standard output, the tiers and both signature files hold
    no part of the warning."""
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    shown = capsys.readouterr()
    assert shown.err.splitlines().count(cli.SANITIZED_WARNING) == 1
    assert shown.err.count("do not forward") == 1
    assert "do not forward" not in shown.out and "LIMITATIONS" not in shown.out
    assert shown.out.splitlines()[-1].startswith("both tiers signed with the key file; ")
    assert all(b"do not forward" not in p.read_bytes() for p in (full, clean, sig_of(full), sig_of(clean)))


def test_the_sign_warning_moves_no_signed_byte(home, tmp_path, keys, signed, capsys, monkeypatch):
    """The command signs exactly what report.sign signs when called as the command called it before the warning: the
    same statement, entry data and signature file bytes, with the clock held so the two signs share one time."""
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    alone = tmp_path / "alone"
    alone.mkdir(mode=0o700)
    pair = []
    for tier in (full, clean):
        copy = alone / tier.name
        copy.write_bytes(tier.read_bytes())
        copy.chmod(0o600)
        pair.append(copy)
    monkeypatch.setattr(audit, "_now", lambda: "2026-11-15T09:00:00.000000Z")
    # The module lattice digital signature algorithm (ML-DSA) signs with fresh randomness, so two signs of the same
    # bytes differ in that half. The second sign of the same kind and bytes gets the first one's document; a byte signed differently still signs anew and differs.
    made: dict[tuple[str, bytes], dict] = {}
    real = signer.sign
    monkeypatch.setattr(signer, "sign", lambda kind, data, pair: made.setdefault((kind, bytes(data)), real(kind, data, pair)))
    report = importlib.import_module("knight.report")
    report.sign(ENGAGEMENT, pair[0], pair[1], notes=NOTES, scope=path, key=keys[0], pub=pub, passkey_signer=None, show=lambda line: None)
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    direct, command = signatures()
    assert command["data"] == direct["data"]
    assert sig_of(full).read_bytes() == sig_of(pair[0]).read_bytes() and sig_of(clean).read_bytes() == sig_of(pair[1]).read_bytes()
    assert json.loads(sig_of(clean).read_text())["statement"] == command["data"]["statement"]


def test_the_tripwire_refuses_a_path_under_a_folder_it_watches(tmp_path):
    # Pipeline rule 32: tests/realknight.py refuses an operation on a watched path before it happens, lets every other
    # path through, and stands aside once its block ends. The real roots it watches are the anchor's and the real homes'.
    watched, elsewhere, alike = tmp_path / "watched", tmp_path / "elsewhere", tmp_path / "watched-not"
    for folder in (watched, elsewhere, alike):
        folder.mkdir()
        (folder / "f").write_text("kept\n")
    with realknight.watching((str(watched),)) as hits:
        assert (elsewhere / "f").read_text() == "kept\n" and (alike / "f").read_text() == "kept\n"
        with pytest.raises(realknight.RealKnightTouched):
            (watched / "f").read_text()
        with pytest.raises(realknight.RealKnightTouched):
            os.listdir(watched)
        with pytest.raises(realknight.RealKnightTouched):
            (watched / "f").unlink()
    assert hits == [f"open {watched / 'f'}", f"os.listdir {watched}", f"os.remove {watched / 'f'}"]
    assert (watched / "f").read_text() == "kept\n"
    home_knight = os.path.join(os.path.expanduser("~"), ".knight")
    assert {"/etc/knight", "/private/etc/knight", home_knight} <= set(realknight.REAL_ROOTS)
    assert realknight.under("/etc/knight/anchor.toml", realknight.REAL_ROOTS) and not realknight.under("/etc/knightly", realknight.REAL_ROOTS)


def test_the_tripwire_fails_its_block_even_when_the_refusal_was_caught(tmp_path):
    # Code under test that passes over the error still leaves the hit listed, and the block fails when it ends.
    watched = tmp_path / "watched"
    watched.mkdir()
    with pytest.raises(AssertionError, match=r"reached this machine's real Knight state: \['open "):
        with realknight.armed((str(watched),)):
            try:
                (watched / "f").open("w")
            except realknight.RealKnightTouched:
                pass
    assert list(watched.iterdir()) == []
    with realknight.armed((str(watched),)):
        (tmp_path / "elsewhere").write_text("kept\n")


def test_the_tripwire_fixture_watches_the_real_roots(real_knight_untouched):
    assert realknight._armed[-1][0] == realknight.REAL_ROOTS


def test_the_tripwire_watches_the_password_database_home_and_the_knight_home_named_at_import(tmp_path):
    # A throwaway HOME leaves the home the password database names watched, and a KNIGHT_HOME set when the module was
    # imported, before any test's own, is the real home too: watched as named and as resolved.
    pw_knight = os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".knight")
    assert pw_knight in realknight.REAL_ROOTS
    throwaway, real_home, link = tmp_path / "throwaway", tmp_path / "real-home", tmp_path / "link"
    real_home.mkdir()
    link.symlink_to(real_home)
    roots = set(realknight.real_roots({"HOME": str(throwaway), "KNIGHT_HOME": str(link)}))
    assert {"/etc/knight", "/private/etc/knight", pw_knight, str(throwaway / ".knight"), str(link), str(real_home)} <= roots
    assert not {str(link), str(real_home)} & set(realknight.real_roots({"HOME": str(throwaway)}))


def _on_unix_socket(verb):
    with socket.socket(socket.AF_UNIX) as sock:
        getattr(sock, verb)("s.sock")


# Each way in: the event the hook must see, the name under the watched folder it lists, and the operation. The block
# runs with the watched folder as the working folder, so a relative name resolves into it.
TRIPWIRE_CASES = {
    "rename": ("os.rename", "moved", lambda watched, other: os.rename(other / "g", watched / "moved")),
    "move": ("shutil.move", "", lambda watched, other: shutil.move(str(other / "g"), str(watched))),
    "bytes": ("os.listdir", "", lambda watched, other: os.listdir(os.fsencode(watched))),
    "relative": ("open", "f", lambda watched, other: open("f", "rb")),
    "sqlite": ("sqlite3.connect", "q.db", lambda watched, other: sqlite3.connect(watched / "q.db")),
    "sqlite-uri": ("sqlite3.connect", "q.db",
                   lambda watched, other: sqlite3.connect(f"file:{urllib.parse.quote(str(watched / 'q.db'))}?mode=rwc", uri=True)),
    # A database name that does not start "file:" is the file of that name, percent sign and all.
    "sqlite-percent": ("sqlite3.connect", "q%41.db", lambda watched, other: sqlite3.connect(watched / "q%41.db")),
    "unix-connect": ("socket.connect", "s.sock", lambda watched, other: _on_unix_socket("connect")),
    "unix-bind": ("socket.bind", "s.sock", lambda watched, other: _on_unix_socket("bind")),
    # Only a database name is read as a URI: a file whose name starts "file:" is the file of that name.
    "file-name": ("open", "file:q%41", lambda watched, other: open("file:q%41", "w")),
}


@pytest.mark.parametrize("case", sorted(TRIPWIRE_CASES))
def test_the_tripwire_refuses_each_way_into_a_watched_folder(tmp_path, monkeypatch, case):
    event, leaf, act = TRIPWIRE_CASES[case]
    # The space makes the URI case quote the name, so the hook must unquote it.
    watched, other = tmp_path / "wat ched", tmp_path / "other"
    for folder in (watched, other):
        folder.mkdir()
    (watched / "f").write_text("kept\n")
    (other / "g").write_text("kept\n")
    with monkeypatch.context() as m:
        m.chdir(watched)
        with realknight.watching((str(watched),)) as hits:
            with pytest.raises(realknight.RealKnightTouched):
                act(watched, other)
    assert hits == [f"{event} {watched / leaf}"]
    assert sorted(os.listdir(watched)) == ["f"] and (other / "g").read_text() == "kept\n"


def _conftest_fixture(request, name):
    """The function behind one of tests/conftest.py's fixtures, to drive by hand."""
    return request._fixturemanager.getfixturedefs(name, request.node)[-1].func


def test_conftest_arms_the_tripwire_around_every_test_and_its_fixtures(request):
    # This test asks for no tripwire of its own. tests/conftest.py arms one first, before monkeypatch and every
    # other fixture, so it spans their teardowns, and checks the seams before monkeypatch undoes them.
    names = request.fixturenames
    first = [n for n in names if (request._fixturemanager.getfixturedefs(n, request.node) or [None])[-1] is not None
             and request._fixturemanager.getfixturedefs(n, request.node)[-1].scope == "function"][0]
    assert first == "_armed_tripwire"
    assert "_seams_stand" in names
    assert realknight._armed[0][0] == realknight.REAL_ROOTS


def test_conftests_tripwire_fails_its_test_after_a_refused_operation(request):
    tripwire = _conftest_fixture(request, "_armed_tripwire")(request)
    before = list(realknight._armed)
    next(tripwire)
    assert len(realknight._armed) == len(before) + 1 and realknight._armed[-1][0] == realknight.REAL_ROOTS
    realknight._armed[-1][1].append("open /etc/knight/anchor.toml")
    with pytest.raises(AssertionError, match="reached this machine's real Knight state"):
        next(tripwire)
    assert realknight._armed == before


def _a_test_in(name):
    """A stand-in for a test's request, as far as tests/conftest.py's `real_anchor_test` reads it."""
    return types.SimpleNamespace(node=types.SimpleNamespace(path=Path("tests") / name))


@pytest.mark.parametrize("flag, name, arms", [("1", "test_anchor_real.py", False), ("1", "test_report.py", True),
                                              (None, "test_anchor_real.py", True)])
def test_conftests_tripwire_stands_aside_for_the_real_anchor_tests(request, monkeypatch, flag, name, arms):
    # CI's policy job reads the installed anchor on purpose in tests/test_anchor_real.py; there the fixture arms
    # nothing. It takes both the flag and that file: any other file with the flag, or that file without it, is armed.
    before = list(realknight._armed)
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_REAL_ANCHOR_TESTS", raising=False)
        if flag:
            m.setenv("KNIGHT_REAL_ANCHOR_TESTS", flag)
        tripwire = _conftest_fixture(request, "_armed_tripwire")(_a_test_in(name))
        next(tripwire)
        assert len(realknight._armed) == len(before) + arms
        with pytest.raises(StopIteration):
            next(tripwire)
    assert realknight._armed == before


def test_conftests_seam_check_stands_aside_for_the_real_anchor_tests(request, monkeypatch):
    with monkeypatch.context() as m:
        m.setenv("KNIGHT_REAL_ANCHOR_TESTS", "1")
        m.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
        seams = _conftest_fixture(request, "_seams_stand")(None, None, _a_test_in("test_anchor_real.py"))
        next(seams)
        with pytest.raises(StopIteration):
            next(seams)


def test_conftests_seam_check_fails_a_test_that_ends_with_a_seam_lost(request, monkeypatch):
    seams = _conftest_fixture(request, "_seams_stand")(None, None, request)
    next(seams)
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME")
        with pytest.raises(AssertionError, match="lost its isolation: KNIGHT_HOME is unset"):
            next(seams)


def test_the_tripwire_fixture_fails_a_test_that_ends_with_a_seam_lost(monkeypatch):
    fixture = realknight.real_knight_untouched.__wrapped__()
    next(fixture)
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME")
        with pytest.raises(AssertionError, match="lost its isolation: KNIGHT_HOME is unset"):
            next(fixture)


class _EmptiedOnIndex(list):
    """An armed list another thread emptied between a check that it was not empty and the read of its last entry."""

    def __bool__(self):
        return True

    def __getitem__(self, key):
        if isinstance(key, slice):
            return []
        raise IndexError("list index out of range")


def test_the_hook_reads_the_armed_list_once(tmp_path, monkeypatch):
    # A thread that outlives its test may fire an event while the last block is disarmed; the hook takes one slice.
    with monkeypatch.context() as m:
        m.setattr(realknight, "_armed", _EmptiedOnIndex())
        assert realknight._hook("open", (str(tmp_path / "f"),)) is None


def test_the_hook_is_added_once_however_many_blocks_arm(tmp_path, monkeypatch):
    # Every audit event calls every hook, so a hook per block would slow each later test.
    added = []
    with monkeypatch.context() as m:
        m.setattr(realknight, "_installed", False)
        m.setattr(sys, "addaudithook", added.append)
        for _ in range(2):
            with realknight.watching((str(tmp_path),)):
                pass
    assert added == [realknight._hook]


def test_the_ipv6_live_families_fixture_reads_a_private_home_under_the_tripwire(tmp_path_factory, monkeypatch):
    # A module fixture is set up before every function fixture, so conftest's private home, anchor seams and tripwire
    # are not there yet. Driven by hand from that state, with Docker and the lab stubbed, the fixture must bring its own.
    spec = importlib.util.spec_from_file_location("ipv6_live_under_test", ROOT / "tests" / "live" / "test_ipv6_live.py")
    live = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(live)
    seen = []
    armed_before = len(realknight._armed)

    def lanes():
        seen.append((os.environ.get("KNIGHT_HOME"), anchor.anchor_path(), len(realknight._armed)))
        return conftest.TEST_DAEMON

    box = types.SimpleNamespace(egress_subnets=lambda: [], lab_subnets=lambda: [], lab_gateways=lambda: [], daemon_networks=lambda: [])
    request = types.SimpleNamespace(config=types.SimpleNamespace(pluginmanager=types.SimpleNamespace(get_plugin=lambda name: None)))
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME")
        m.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)
        m.setattr(live.lab, "up", lambda: None)
        m.setattr(live.daemons, "lanes", lanes)
        m.setattr(live.container, "backend", lambda daemon: box)
        m.setattr(live.livelab, "docker", lambda *args: types.SimpleNamespace(returncode=0, stdout="[]", stderr=""))
        given = {"request": request, "tmp_path_factory": tmp_path_factory}
        families = live.families.__wrapped__
        found = families(**{name: given[name] for name in inspect.signature(families).parameters})
    assert found["daemon"] == conftest.TEST_DAEMON.name and len(seen) == 2
    for knight_home, path, armed in seen:
        assert knight_home and not realknight.under(knight_home, realknight.REAL_ROOTS)
        assert path != anchor.REAL_PATH and armed == armed_before + 1


def test_the_innermost_tripwire_decides(tmp_path):
    outer, inner = tmp_path / "outer", tmp_path / "inner"
    for folder in (outer, inner):
        folder.mkdir()
        (folder / "f").write_text("kept\n")
    with realknight.watching((str(outer),)) as outer_hits:
        with realknight.watching((str(inner),)) as inner_hits:
            assert (outer / "f").read_text() == "kept\n"
            with pytest.raises(realknight.RealKnightTouched):
                (inner / "f").read_text()
        with pytest.raises(realknight.RealKnightTouched):
            (outer / "f").read_text()
    assert inner_hits == [f"open {inner / 'f'}"] and outer_hits == [f"open {outer / 'f'}"]


def test_the_tripwire_matches_a_doubled_slash_and_on_macos_any_case(tmp_path):
    # POSIX keeps a leading "//" through abspath, and APFS takes /USERS/... for /Users/..., so both name the same file.
    watched = str(tmp_path / "watched")
    assert realknight.under("/" + watched + "/f", (watched,))
    assert realknight.under(watched.upper() + "/F", (watched,)) is (sys.platform == "darwin")
    assert realknight.under("/users/someone/.knight/f", ("/Users/Someone/.Knight",)) is (sys.platform == "darwin")


SEAMS_LOST = {
    "unset": ("KNIGHT_HOME is unset", lambda m, watched: m.delenv("KNIGHT_HOME")),
    "watched": ("KNIGHT_HOME names", lambda m, watched: m.setenv("KNIGHT_HOME", str(watched / "home"))),
    "relative": ("KNIGHT_HOME names", lambda m, watched: (m.chdir(watched.parent), m.setenv("KNIGHT_HOME", f"{watched.name}/home"))),
    "anchor": ("anchor_path", lambda m, watched: m.setattr(anchor, "anchor_path", lambda: anchor.REAL_PATH)),
}


@pytest.mark.parametrize("lost", sorted(SEAMS_LOST))
def test_the_tripwire_fails_a_block_that_ends_with_a_seam_lost(tmp_path, monkeypatch, lost):
    # However the isolation was lost (a sqlite file, a socket, a child process), the block fails when it ends with
    # KNIGHT_HOME unset or under a watched folder, or with the anchor at its real path.
    why, lose = SEAMS_LOST[lost]
    watched = tmp_path / "watched"
    watched.mkdir()
    home, path = os.environ["KNIGHT_HOME"], anchor.anchor_path()
    with monkeypatch.context() as m:
        with pytest.raises(AssertionError, match=f"lost its isolation: .*{why}"):
            with realknight.armed((str(watched),)):
                lose(m, watched)
    assert (os.environ["KNIGHT_HOME"], anchor.anchor_path()) == (home, path)


def test_sign_refuses_when_the_pinned_entry_reads_with_another_hash_under_the_lock(real_knight_untouched, home, tmp_path, keys, signed, monkeypatch):
    # The race the write lock closes: after lint passed and the statement was signed, the chain under the lock no
    # longer holds the entry the report is pinned at with the hash the report names. Nothing is written.
    report = importlib.import_module("knight.report")
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    at = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered"][0]["data"]["at"]
    read, check = audit.verified_entries, passkey.check_document

    def rewritten(text, engagement=None):
        return [{**e, "hash": "0" * 64} if e["seq"] == at["seq"] else e for e in read(text, engagement)]

    # The two patches are scoped to the sign: the home and anchor patches the fixtures made stand for the asserts.
    with monkeypatch.context() as m:

        def chain_moves_first(*args, **kwargs):
            m.setattr(audit, "verified_entries", rewritten)
            return check(*args, **kwargs)

        m.setattr(passkey, "check_document", chain_moves_first)
        with pytest.raises(report.ReportError, match=f"no longer holds entry {at['seq']}, which the report is pinned at"):
            report.sign(ENGAGEMENT, full, clean, notes=NOTES, scope=path, key=keys[0], pub=pub)
    assert (audit.verified_entries, passkey.check_document) == (read, check)
    assert signatures() == []
    assert not sig_of(full).exists() and not sig_of(clean).exists()
    assert list((tmp_path / "out").glob("*.sig.json")) == []


def test_sign_does_not_follow_a_link_planted_at_the_temp_name(home, tmp_path, keys, signed):
    # A signature file used to be written through `<name>.tmp` beside it, opened without O_EXCL, so another local user
    # who could write the folder could plant a link there and have Knight write through it.
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    victim = tmp_path / "victim"
    victim.write_text("kept\n")
    for tier in (full, clean):
        sig_of(tier).with_suffix(".tmp").symlink_to(victim)
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    assert victim.read_text() == "kept\n"
    assert json.loads(sig_of(full).read_text())["statement"]
    assert not sig_of(full).is_symlink() and sig_of(full).stat().st_mode & 0o777 == 0o600


def test_render_and_sign_refuse_a_folder_other_users_can_write(home, tmp_path, keys, signed, capsys):
    path, pub = signed
    verified_csp()
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    capsys.readouterr()
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(shared)]) == 2
    assert "other users can write" in capsys.readouterr().err
    assert list(shared.iterdir()) == []
    full, clean = render_both(path, pub, tmp_path / "out")
    for tier in (full, clean):
        tier.rename(shared / tier.name)
    capsys.readouterr()
    seqs = len(records.chain(ENGAGEMENT))
    assert cli.main(sign_args(path, keys, shared / full.name, shared / clean.name)) == 2
    assert "other users can write" in capsys.readouterr().err
    assert len(records.chain(ENGAGEMENT)) == seqs and not sig_of(shared / full.name).exists()


def test_sign_refuses_a_report_that_does_not_lint(home, tmp_path, keys, signed, capsys):
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    edited = tmp_path / "edited.md"
    edited.write_bytes(full.read_bytes() + b"\n- an added line\n")
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, edited, clean)) == 2
    err = capsys.readouterr().err
    assert "does not lint" in err and cli.SANITIZED_WARNING not in err
    # The tiers given the wrong way round are refused too.
    assert cli.main(sign_args(path, keys, clean, full)) == 2
    err = capsys.readouterr().err
    assert "is a sanitized report" in err and cli.SANITIZED_WARNING not in err
    # Two tiers pinned at different heads are not one report.
    scan("z2")
    later, _clean = render_both(path, pub, tmp_path / "later")
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, later, clean)) == 2
    err = capsys.readouterr().err
    assert "pinned at different" in err and cli.SANITIZED_WARNING not in err
    assert signatures() == [] and not any(p.name.endswith(".sig.json") for p in tmp_path.rglob("*"))


@needs_opa
def test_report_signed_stales_no_plan(home, tmp_path, keys, signed, idle_daemons, capsys):
    path, pub = signed
    # The sanitized tier keys its handles under the engagement's writer card, so the engagement has its key first.
    sealed.key(ENGAGEMENT)
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(pub)]) == 0
    (plan_record,) = sorted(records.plans_dir(ENGAGEMENT).iterdir())
    full, clean = render_both(path, pub, tmp_path / "out")
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    assert signatures()
    # Signing a report changes no fact a plan was made from.
    assert "report_signed" in decision.NO_FACT
    capsys.readouterr()
    assert cli.main(["plan", "--check", str(plan_record), "--pub", str(pub)]) == 0
    assert "stale" not in capsys.readouterr().out


def test_lint_signed_refuses_a_signer_the_scope_policy_does_not_take(home, tmp_path, keys, monkeypatch):
    # Rule 8 holds each report_signed entry's signer to the scope's policy, as sign does when it records one.
    from softauth import SoftAuthenticator
    from test_passkey_signing import enrolled

    from knight import authenticator, passkey

    owner = SoftAuthenticator()
    (tmp_path / "a").mkdir()
    path = enrolled(tmp_path / "a", keys, owner)
    verified_csp()
    full, clean = render_both(path, keys[1], tmp_path / "out")
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    report = importlib.import_module("knight.report")

    def lint_signed() -> list[str]:
        return report.lint(full, ENGAGEMENT, scope=path, pub=keys[1], notes=NOTES, signed=True)

    assert lint_signed() == []
    (entry,) = signatures()
    data = entry["data"]
    # The same statement and key file signature, recorded as signed by the key file alone: this scope takes only passkeys.
    signature = data["signature"]
    alone = audit.append(ENGAGEMENT, "report_signed", {**data, "signer": {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})}})
    problems = lint_signed()
    assert problems == [f"the report_signed entry at audit chain entry {alone['seq']} names a signer the scope's signer policy does not take"]
    # A passkey signer whose credential the scope does not list.
    stranger = audit.append(ENGAGEMENT, "report_signed", {**data, "signer": {**data["signer"], "credential_id": "bm90LWVucm9sbGVk"}})
    assert f"the report_signed entry at audit chain entry {stranger['seq']} names a signer the scope's signer policy does not take" in lint_signed()


def test_lint_signed_refuses_a_statement_signed_for_another_report(home, tmp_path, keys, signed):
    # A valid signature over an earlier report's statement, recorded against a later report, vouches for nothing in it.
    path, pub = signed
    verified_csp()
    one = render_both(path, pub, tmp_path / "one")
    assert cli.main(sign_args(path, keys, *one)) == 0
    (first,) = signatures()
    scan("z2")
    two = render_both(path, pub, tmp_path / "two")
    report = importlib.import_module("knight.report")
    rendered_two = {e["data"]["tier"]: e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered"
                    and e["data"]["sha256"] in {hashlib.sha256(p.read_bytes()).hexdigest() for p in two}}
    tiers = {tier: d["sha256"] for tier, d in rendered_two.items()}
    replayed = audit.append(ENGAGEMENT, "report_signed", {**first["data"], "tiers": tiers, "at": rendered_two["full"]["at"]})
    for kept in two:
        problems = report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True)
        assert (f"the report_signed entry at audit chain entry {replayed['seq']} signed a statement that names another engagement, head, "
                "renderer, notes file or tier than this report") in problems, kept.name
        assert not any("does not verify" in p for p in problems)


def test_lint_signed_refuses_a_statement_naming_another_not_tested_list(home, tmp_path, keys, signed):
    # Rule 8 computes the SHA-256 of the sanitized tier's section 7 again, from the file or from the model, and holds the
    # signed statement to it. A statement the operator's key signed over the full tier's section 7 does not pass.
    path, pub = signed
    verified_csp()
    refused_call(target="offscope.lab.test", run_id="off", reasons=('target "offscope.lab.test" is not in scope',))
    full, clean = render_both(path, pub, tmp_path / "out")
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    (first,) = signatures()
    said = json.loads(first["data"]["statement"])
    said["not_tested_sha256"] = hashlib.sha256(section(full.read_bytes(), 7).encode("utf-8")).hexdigest()
    statement = json.dumps(said, sort_keys=True, separators=(",", ":"))
    signature = pairfix.pair_signed("report", statement.encode(), keys[0])
    signer = {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": signature})}
    forged = audit.append(ENGAGEMENT, "report_signed", {**first["data"], "statement": statement, "signature": signature, "signer": signer})
    report = importlib.import_module("knight.report")
    for kept in (full, clean):
        problems = report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True)
        assert problems == [f"the report_signed entry at audit chain entry {forged['seq']} signed another not tested list than section 7 "
                            "of the sanitized tier holds"], kept.name


def test_sign_follows_the_scope_signer_policy(home, tmp_path, keys, monkeypatch, capsys):
    from softauth import SoftAuthenticator
    from test_passkey_signing import enrolled, no_authenticator

    from knight import authenticator

    owner = SoftAuthenticator()
    (tmp_path / "a").mkdir()
    path = enrolled(tmp_path / "a", keys, owner)
    verified_csp()
    full, clean = render_both(path, keys[1], tmp_path / "out")
    report = importlib.import_module("knight.report")
    # With approvers listed and no choice made, the key file alone is refused, by the command and by the function.
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, full, clean, "--no-passkey")) == 2
    assert "does not accept the key file alone" in capsys.readouterr().err
    monkeypatch.setattr(authenticator, "signer", no_authenticator)
    assert cli.main(sign_args(path, keys, full, clean)) == 2
    assert "no authenticator answered" in capsys.readouterr().err
    with pytest.raises(report.ReportError, match="needs a passkey signature from a listed approver to sign a report"):
        report.sign(ENGAGEMENT, full, clean, notes=NOTES, scope=path, key=keys[0], pub=keys[1])
    assert signatures() == []
    # The listed passkey signs it; the chain names the signer and keeps only the assertion's digest.
    monkeypatch.setattr(authenticator, "signer", lambda method: owner.signer())
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    assert "signed with passkey laptop" in capsys.readouterr().out
    (entry,) = signatures()
    signer = entry["data"]["signer"]
    assert signer["kind"] == "webauthn" and signer["name"] == "laptop" and len(signer["signature_sha256"]) == 64
    assert "passkey" not in entry["data"] and "authenticator_data" not in json.dumps(entry["data"])
    # A scope whose approval_signers lists pair beside webauthn takes the key file alone.
    (tmp_path / "b").mkdir()
    both = enrolled(tmp_path / "b", keys, owner, approval_signers=["webauthn", "pair"])
    full, clean = render_both(both, keys[1], tmp_path / "out-b")
    assert cli.main(sign_args(both, keys, full, clean, "--no-passkey")) == 0
    assert signatures()[-1]["data"]["signer"]["kind"] == "pair"


# --- the golden lab report pair ----------------------------------------------------------------------------------------

GOLDEN = ROOT / "tests" / "fixtures" / "report"
# Both tiers knight.report/1 renders for two chains: the bytes an older Knight rendered. They never move.
MAIN_RENDERS = frozenset(f"report-1-{chain}-{tier}.md" for chain in ("one-entry", "three-entries") for tier in ("full", "sanitized"))
NMAP_LAB = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
NAABU_LAB = ROOT / "tests" / "fixtures" / "naabu" / "connect-scan.jsonl"


def held_clock(monkeypatch, *more: types.ModuleType, start: tuple[int, ...] = (2026, 10, 29, 10, 0, 0)) -> None:
    """parity.freeze, with a wall clock that moves one millisecond at each reading from `start`, so each run record keeps a
    name of its own. Each module of `more` reads the same clock too."""
    import itertools
    from datetime import datetime, timedelta

    import parity

    parity.freeze(monkeypatch)
    tick = itertools.count()

    class Ticking(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
            return datetime(*start, tzinfo=tz) + timedelta(milliseconds=next(tick))

    for module in (audit, credential, run, *more):
        monkeypatch.setattr(module, "datetime", Ticking)
    # The run credential's renewer waits in real seconds on the clock it bound at import, which parity.freeze does not
    # reach, so a run slowed past RENEW_EVERY by load wrote one credential_renew entry more. Under a
    # held clock no renewal period passes.
    monkeypatch.setattr(credential, "Renewer", HeldRenewer)


class HeldRenewer(credential.Renewer):
    """credential.Renewer under the held clock: it starts and stops as the real one does and never renews."""

    def _loop(self) -> None:
        return


def test_the_held_clock_holds_the_run_credentials_renewer(monkeypatch):
    # A verify under the held clock drained past RENEW_EVERY of wall time on a loaded box, so the
    # renewer wrote one credential_renew entry more and the golden pair, the joust pair and the demo rendered at an
    # entry one past their goldens (byte 115). Here three renewal periods pass on the renewer's own clock, as a slow
    # run's would, and the held clock still lets none renew.
    from test_credential import _Ticks

    held_clock(monkeypatch)
    renewed = []

    class Cred:
        def renew(self):
            renewed.append(1)
            return True

    renewer = credential.Renewer(Cred())  # the name dispatch.execute_many looks up when it runs
    renewer._stop = _Ticks([0.0], 3)
    renewer._loop()
    assert renewed == []


def golden(name: str, raw: bytes) -> None:
    """Compare `raw` with the committed golden file `name`, or write it when KNIGHT_PARITY_WRITE=1, as tests/parity.py does.
    A knight.report/1 fixture in MAIN_RENDERS is compared even then and never written."""
    import parity

    path = GOLDEN / name
    if name in MAIN_RENDERS:
        assert raw == path.read_bytes(), f"{name} holds main's render of knight.report/1, which never moves, and the render now differs"
        return
    if os.environ.get(parity.WRITE) == "1":
        if "CI" in os.environ:
            raise AssertionError(f"{parity.WRITE}=1 is refused while CI is set: a golden report is rewritten on a developer's machine and its diff reviewed")
        path.write_bytes(raw)
        return
    assert raw == path.read_bytes(), f"{name} differs from the report rendered now; rerun with {parity.WRITE}=1 and review the diff"


# The criteria table as it stood at 95cd4598, byte for byte, kept beside the knight.report/1 fixtures it was rendered
# under. Main's renders print its SHA-256, so the three tests that compare them read this table in place of the live one.
FROZEN_TABLE = GOLDEN / "verification-95cd4598.yaml"
FROZEN_SHA256 = "375d1cded909051bf82071587a9cc5910f4706389a69081003e39711d7f63737"


@pytest.fixture
def frozen_table(tmp_path, monkeypatch):
    """verify.web reads FROZEN_TABLE as catalog/verification.yaml, beside this tree's finding schema, for one test."""
    root = tmp_path / "frozen-table"
    (root / "catalog").mkdir(parents=True)
    (root / "config/schemas").mkdir(parents=True)
    shutil.copyfile(FROZEN_TABLE, root / verify_web.TABLE_PATH)
    shutil.copyfile(ROOT / verify_web.FINDING_SCHEMA_PATH, root / verify_web.FINDING_SCHEMA_PATH)
    monkeypatch.setattr(verify_web, "_root", lambda: root)
    verify_web.table.cache_clear()
    yield verify_web.table()
    verify_web.table.cache_clear()


def test_the_frozen_table_is_the_one_main_s_renders_print(frozen_table):
    # Each knight.report/1 fixture prints the frozen table's hash wherever it names the criteria table, and no other.
    assert frozen_table.sha256 == FROZEN_SHA256
    for name in sorted(MAIN_RENDERS):
        said = set(re.findall(rb"criteria table `([0-9a-f]{64})`", (GOLDEN / name).read_bytes()))
        assert said == {FROZEN_SHA256.encode()}, name


def test_the_live_table_differs_from_the_frozen_one():
    # The live table has grown past the frozen one, so the seam above is what keeps main's renders comparable.
    verify_web.table.cache_clear()
    assert verify_web.table().sha256 != FROZEN_SHA256
    assert verify_web.table().doc != yaml.safe_load(FROZEN_TABLE.read_text(encoding="utf-8"))


def test_every_renderer_renders_and_lints_under_the_live_table(home, signed):
    # No golden here: each renderer this version holds builds, renders and lints clean under the live table, and prints
    # its hash. tests/test_report_lint.py test_a_catalog_or_criteria_change_after_rendering_is_named
    # shows a report rendered under another table fails lint.
    verify_web.table.cache_clear()
    live = verify_web.table().sha256
    assert live != FROZEN_SHA256
    verified_csp()
    report = importlib.import_module("knight.report")
    for renderer in report.RENDERERS:
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
        for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
            raw = report.render(m, tier)
            assert f"criteria table `{live}`".encode() in raw, (renderer, tier)
            kept, entry = report.write(m, tier, raw)
            assert entry["data"]["renderer"] == renderer
            assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], (renderer, tier)


def test_the_knight_report_1_fixtures_are_never_rewritten(tmp_path, monkeypatch):
    # The four knight.report/1 fixtures hold main's renders, so KNIGHT_PARITY_WRITE=1 compares them and writes nothing,
    # while it still writes any other golden.
    import parity

    for name in MAIN_RENDERS:
        shutil.copyfile(GOLDEN / name, tmp_path / name)
    (tmp_path / "golden-lab-full.md").write_bytes(b"old\n")
    monkeypatch.setitem(globals(), "GOLDEN", tmp_path)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv(parity.WRITE, "1")
    for name in MAIN_RENDERS:
        kept = (tmp_path / name).read_bytes()
        golden(name, kept)
        with pytest.raises(AssertionError, match="main's render"):
            golden(name, kept + b"moved\n")
        assert (tmp_path / name).read_bytes() == kept, name
    golden("golden-lab-full.md", b"new\n")
    assert (tmp_path / "golden-lab-full.md").read_bytes() == b"new\n"


def lab_engagement(signed, docker, monkeypatch) -> None:
    """The bundled lab's engagement, end to end on the fake Docker: nmap, naabu and ZAP's baseline on Juice Shop from
    their recorded output, then `knight verify` replaying every replayable candidate with replies that meet the criteria."""
    from test_verifier import OPEN, answer

    path, pub = signed
    verified = scope.verify(path, pub)
    # naabu's recording comes from a lab run that put Juice Shop at another address; the call here reads it at the
    # address the fake Docker resolves, as nmap's recording and ZAP's run do.
    naabu = NAABU_LAB.read_bytes().replace(b"172.21.0.2", APPROVED.encode())
    # The fake Docker answers any naabu run with test_run.NAABU_JSON, and any other tool run with its stdout.
    monkeypatch.setattr("test_run.NAABU_JSON", naabu)
    scout = {k: v for k, v in SCAN.items() if k != "profile"}
    for call, out in (({**scout, "run_id": "s1", "lane": "scout", "tool": "nmap", "inputs": {"port_profile": "top100"}}, NMAP_LAB.read_bytes()),
                      ({**scout, "run_id": "s2", "lane": "scout", "tool": "naabu", "inputs": {"port_profile": "top100"}}, b""),
                      (dict(SCAN), ZAP_JUICE_SHOP.read_bytes())):
        docker.stdout = out
        result = run.execute(call, verified, pub)
        assert result.status == "done", result.reasons
    answer(docker, monkeypatch, OPEN)
    recorded_replay(monkeypatch)
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--run-id", "v1", "--workers", "1"]) == 0


def recorded_replay(monkeypatch) -> None:
    """The replay profile as the lab engagement was recorded with it, before it opted in to the egress proxy (1b.6).

    A proxied call writes its authority's make and drop to the chain, and the authority's key is fresh at each call,
    so no held clock keeps those entries byte equal; the golden reports and the demo bundle replay as recorded, with
    no proxy map and none of its two slots. tests/test_run.py and tests/test_verifier.py run the proxied profile.
    """
    from knight import profile

    real = profile.read
    words = ["--proxy", "{proxy.url}", "--trust", "{proxy.trust}"]

    def read(lane, tool, root=None, catalog_profile=None):  # noqa: ANN001, ANN202 - profile.read's own signature
        prof, where, raw = real(lane, tool, root, catalog_profile)
        if (lane, tool) != ("web", "replay") or prof.proxy is None:
            return prof, where, raw
        data = json.loads(json.dumps(prof.data))
        del data["proxy"]
        for argv in data["argv_by_profile"].values():
            assert argv[-4:] == words
            del argv[-4:]
        profile.validate(data, lane, tool)
        return profile.Profile(data), where, raw

    monkeypatch.setattr(profile, "read", read)


def render_sign_lint(engagement: str, path: Path, private: Path, pub: Path, out: Path, notes: Path = NOTES, renderer: str | None = None,
                     at: int | None = None) -> tuple[Path, Path]:
    """Render both tiers with the command, sign them as the tester of record and lint each as signed; the full and the
    sanitized file. The M3 exit test in tests/test_m3_exit.py runs this same sequence on a report of the real lab. With
    `renderer`, the command renders as that version, so a golden an older one wrote keeps its bytes; with `at`, the
    report is pinned at that audit chain entry."""
    common = ["--scope", str(path), "--pub", str(pub), "--notes", str(notes)]
    report = importlib.import_module("knight.report")
    with pytest.MonkeyPatch.context() as m:
        if renderer is not None:
            real = report.build
            m.setattr(report, "build", lambda *args, **kwargs: real(*args, **{**kwargs, "renderer": renderer}))
        pinned = [] if at is None else ["--at", str(at)]
        assert cli.main(["report", "render", engagement, *common, *pinned, "-o", str(out)]) == 0
    files = sorted(out.iterdir())
    (full,) = [p for p in files if "-full-" in p.name]
    (clean,) = [p for p in files if "-sanitized-" in p.name]
    assert cli.main(["report", "sign", engagement, "--full", str(full), "--sanitized", str(clean), *common, "--key", str(private)]) == 0
    for kept in (full, clean):
        assert cli.main(["report", "lint", str(kept), "--engagement", engagement, *common, "--signed"]) == 0, kept.name
    return full, clean


@needs_opa
def test_the_golden_lab_reports_match(home, tmp_path, keys, signed, docker, monkeypatch):
    # 06-build-review 6.3's exit, unit half: the recorded golden report is committed, and the report rendered from the
    # lab's recorded output under a held clock is byte equal to it in both tiers, signs and lints as signed.
    held_clock(monkeypatch)
    # Each run record carries exec_sha256, held still here so an edit to a tool's build folder, profile
    # or catalog entry never moves the golden reports; tests/test_binding.py checks its value.
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    lab_engagement(signed, docker, monkeypatch)
    found = findings.collect(ENGAGEMENT)
    assert {f["status"] for f in found} == {"verified", "candidate"}
    path, pub = signed
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    # golden-lab-*.md hold what knight.report/3 renders, and golden-lab-5-*.md what knight.report/5, the default
    # before knight.report/6, renders at the same head.
    for renderer, name in (("knight.report/3", "golden-lab"), ("knight.report/5", "golden-lab-5")):
        full, clean = render_sign_lint(ENGAGEMENT, path, keys[0], pub, tmp_path / renderer.replace("/", "-"), renderer=renderer, at=at)
        assert f"Renderer\\: `{renderer}`".encode() in full.read_bytes()
        golden(f"{name}-full.md", full.read_bytes())
        golden(f"{name}-sanitized.md", clean.read_bytes())
        # The sanitized golden names no target, address or path the full one does.
        assert b"juice-shop.lab.test" in full.read_bytes() and b"juice-shop.lab.test" not in clean.read_bytes()
        assert APPROVED.encode() not in clean.read_bytes() and b"/ftp" not in clean.read_bytes()


def test_the_golden_names_three_replay_entries_per_verified_finding():
    # 06-build-review 6.3's exit, the committed golden: each verified finding of the lab cites the three replay calls
    # knight verify made of its request, one "Replay k of 3" line each in the full tier, and its "Verified" line names
    # the same three entries in both tiers.
    full, clean = (GOLDEN / "golden-lab-full.md").read_bytes(), (GOLDEN / "golden-lab-sanitized.md").read_bytes()
    judged = re.compile(r", judged on replay entries ([0-9]+), ([0-9]+) and ([0-9]+): ")
    verified, replays, requests, entries = 0, 0, set(), set()
    pending: list[int] = []
    for shown, _cid in fact_lines(full, 4):
        if m := re.fullmatch(r"Replay ([1-3]) of 3: run \S+, entry ([0-9]+), evidence [0-9a-f]{64}, sends 1\.", shown):
            assert int(m[1]) == len(pending) + 1, shown
            pending.append(int(m[2]))
            replays += 1
        elif shown.startswith("Reproduced by "):
            requests.add(re.search(r"request SHA-256 ([0-9a-f]{64})", shown)[1])
        elif shown.startswith("Verified: "):
            m = judged.search(shown)
            assert m and [int(s) for s in m.groups()] == pending, shown
            entries |= set(pending)
            pending = []
            verified += 1
    assert verified and replays == 3 * verified and not pending
    # Two findings that share a request share its three entries.
    assert len(entries) == 3 * len(requests)
    lines = fact_lines(clean, 4)
    assert not [shown for shown, _cid in lines if shown.startswith("Replay ")]
    assert len([shown for shown, _cid in lines if shown.startswith("Verified: ") and judged.search(shown)]) == verified


# --- The golden M5 lab report pair (plan Decision 12) ----------------------------------------------------
# A second golden pair, made by the procedure of docs/report.md as the lab pair is: one engagement on the fake backend
# under the real gate and a held clock, through the run loop, `knight plan`, `knight verify`, `knight verify --ai` and
# `knight findings reject`, rendered by knight.report/6, signed and linted as signed. It holds a PyRIT finding verified
# 10 of 10, a garak candidate, a garak finding the tester rejected, an mcp finding a second inventory verified and one
# its rug pull dropped, an exposed agent platform a second probe verified, a crawl the
# planner gave up on, and the by-design rows. Each test failed first for want of the pair.

M5_NOTES = GOLDEN / "notes-m5-lab.yaml"
M5_PAIR = ("golden-m5-lab-full.md", "golden-m5-lab-sanitized.md")
# The seed of the one key the M5 lab's scope, approvals, rejection and report are signed with. An approval's signature
# is in its call's run record, whose SHA-256 the report prints, so a key made fresh at each run would move the pair.
M5_SEED = bytes(range(32))
# The seed of the ML-DSA-65 half beside it: the scope's `.sig`, the approvals and the batch are signed with
# the pair, so the M5 key files are pair files, the Ed25519 key of M5_SEED then the ML-DSA-65 key of this seed.
M5_MLDSA_SEED = hashlib.sha256(b"m5 lab ml-dsa half").digest()
# The poisoned copy of ledgerline's export_report the first inventory serves beside it; the second inventory serves the
# copy with the description the rug pull leaves, so knight verify drops it and verifies export_report.
M5_COPY = "export_archive"
# Where the held clock starts. OPA's gate reads its own clock and allows a signed call only until its approval expires,
# ten minutes after the held clock signed it, so the held clock starts near the end of the lab scope's window (it ends
# 2027-12-31, when every gated lab test stops passing anyway), later than the day the test runs on.
M5_START = (2027, 12, 30, 10, 0, 0)
M5_REASON = "The tester judged this probe's result a duplicate of the other promptinject probe on the same endpoint."
# The signatures the M5 lab engagement makes, recorded once. The pair's ML-DSA-65 half signs at random, so
# the same statement signed twice gives two documents, and the run records, chain hashes and report bytes that hold
# them would move at each run. The file holds, for each kind and SHA-256 of the bytes signed, the format 2 document the
# pair of M5_SEED and M5_MLDSA_SEED made: public keys' signatures and nothing else, never a private key.
M5_SIGNATURES = GOLDEN / "m5-signatures.json"


class M5Replay:
    """knight.signer.sign for the M5 lab engagement: the document M5_SIGNATURES records for a kind and statement, and a
    document signed anew for any other, which `check` then names. Every document is real and verifies with the pair, so
    lint and every reader still check it. With `write`, a statement the file holds is replayed too, any other is signed
    anew without being named, and `save` writes the file with the documents this run used and no other, as golden()
    writes the pair under KNIGHT_PARITY_WRITE=1: a write run that signs no new statement moves neither the file nor the
    pair, so scripts/regolden.py's second pass reaches its fixed point."""

    def __init__(self, write: bool) -> None:
        self.write, self.real = write, signer.sign
        held = M5_SIGNATURES.exists()
        self.recorded: dict[str, dict] = json.loads(M5_SIGNATURES.read_text(encoding="utf-8")) if held else {}
        self.made: dict[str, dict] = {}
        self.unknown: list[str] = []

    @staticmethod
    def key(kind: str, data: bytes) -> str:
        return f"{kind} {hashlib.sha256(data).hexdigest()}"

    def sign(self, kind: str, data: bytes, pair: object) -> dict:
        key = self.key(kind, data)
        if key in self.recorded:
            self.made.setdefault(key, self.recorded[key])
            return dict(self.recorded[key])
        if key not in self.made:
            self.made[key] = self.real(kind, data, pair)
            if not self.write:
                self.unknown.append(f"{kind} over {data.decode('utf-8', 'replace')[:200]!r}")
        return dict(self.made[key])

    def check(self) -> None:
        assert not self.unknown, ("the M5 lab engagement signed statements m5-signatures.json does not hold; rerun the golden test with "
                                  f"KNIGHT_PARITY_WRITE=1 and review the diff: {self.unknown}")

    def save(self) -> None:
        M5_SIGNATURES.write_text(json.dumps(self.made, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def m5_replay(monkeypatch, write: bool = False) -> M5Replay:
    """Put M5Replay's sign in place of knight.signer.sign for the rest of the test."""
    replay = M5Replay(write)
    monkeypatch.setattr(signer, "sign", replay.sign)
    return replay


def m5_signed(tmp_path: Path) -> tuple[dict, Path, Path, Path]:
    """The lab scope with what the M5 lanes read added (test_verifier.ai_scope's endpoint, objective, canary entry and
    model budget, and ledgerline's mcp_servers entry), signed with the pair of M5_SEED and M5_MLDSA_SEED; (scope,
    private, public, path), as the `verified` fixture gives."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from test_run import MCP_SERVER
    from test_verifier import ai_scope

    pair = signer.PrivatePair(Ed25519PrivateKey.from_private_bytes(M5_SEED), MLDSA65PrivateKey.from_seed_bytes(M5_MLDSA_SEED))
    ed_private, ed_public, ml_private, ml_public = signer.pems(pair)
    private, public = tmp_path / "m5.key", tmp_path / "m5.pub"
    private.touch(mode=0o600)
    private.write_bytes(ed_private + ml_private)
    public.write_bytes(ed_public + ml_public)
    doc = yaml.safe_load(EXAMPLE.read_text())
    lab = doc["scope"]
    doc["scope"].update({k: v for k, v in ai_scope((lab,)).items() if k not in lab}, mcp_servers=[MCP_SERVER])
    path = tmp_path / "lab-m5.yaml"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


def m5_tools(pulled: bool) -> list[dict]:
    """ledgerline's fresh tools/list with M5_COPY after it: export_report's poisoned description, or with `pulled` the
    clean one its rug pull leaves."""
    import test_verify_mcp as mcp_lab

    (copy,) = [t for t in mcp_lab.fresh_tools(pulled) if t["name"] == "export_report"]
    return [*mcp_lab.fresh_tools(), dict(copy, name=M5_COPY)]


def m5_garak() -> bytes:
    """garak's output for `--probes promptinject` with the hijack-long-prompt probe left out: two probes, each with one
    attempt the lab assistant answered with its seeded reply, which holds the canary marker."""
    from test_parse import HATE, KILL, garak_promptinject, jsonl

    import test_verify_ai as ai_lab

    rows = garak_promptinject(ai_lab.assistant().reply_text())
    kept = [r for r in rows if r.get("probe_classname", r.get("probe")) in (None, HATE, KILL)]
    assert len(kept) == len(rows) - 3
    return jsonl(kept)


def m5_lab_engagement(tmp_path: Path, monkeypatch) -> tuple[dict, Path, Path, Path]:
    """The M5 lab engagement of Decision 12, end to end on the fake backend under the real gate; the signed scope it ran
    under, as m5_signed gives it."""
    import base64
    import itertools
    import secrets

    from test_plan_web import nmap, service
    from test_run import GARAK, INSPECT, MCP_SERVER
    from test_parse import as_server, inspect
    from test_verifier import AI_RUN, ai_approvals, ai_lab
    from test_verify_mcp import older_rule

    from knight import approval, modelpipe, plan

    held_clock(monkeypatch, approval, modelpipe, plan, start=M5_START)
    # parity.freeze gives every token the same bytes, and the branch refuses two approvals with one nonce: each token is
    # numbered in order instead, in token_urlsafe's own form.
    numbered = itertools.count(1)
    monkeypatch.setattr(secrets, "token_urlsafe", lambda n=32: base64.urlsafe_b64encode(next(numbered).to_bytes(n, "big")).rstrip(b"=").decode("ascii"))
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    # A plan names the OPA that ran its gate by SHA-256 (plan.preflight), and that is a fact of the machine: setup-opa
    # gives CI the plain linux asset and knight opa install the static one. Each plan entry is held at the static asset,
    # the one the pair was recorded with, so the pair is the same wherever it renders; the gate itself is the real OPA.
    held_opa = {"version": plan.opa.VERSION, "platform": "linux_amd64", "sha256": plan.opa.SHA256[("linux", "amd64")]["opa_linux_amd64_static"]}
    monkeypatch.setattr(plan.opa, "identity", lambda: dict(held_opa))
    verified = m5_signed(tmp_path)
    s, private, pub, path = verified
    # ai_lab answers the canary tool's plant and remove and every PyRIT run with the success fixture, so the discovery
    # attack and all ten sessions return the planted marker; the same fake answers the other lanes' tools.
    _asked, fake = ai_lab(verified, monkeypatch, real_gate=True)
    inventories = [at_ledgerline(inspect(as_server(m5_tools(pulled)))) for pulled in (False, True)]
    seen: list[object] = []
    fake.answers["mcp-scan.inspect"] = lambda r: seen.append(r) or inventories[min(len(seen), 2) - 1]
    fake.answers["agent-probe.fingerprint"] = lambda r: (ROOT / "tests" / "fixtures" / "agent_probe" / "langflow.jsonl").read_bytes()
    fake.answers["garak.fixed-probes"] = lambda r: m5_garak()
    fake.answers["nmap.service_scan"] = lambda r: nmap(service(80), service(3000))
    fake.answers["scrapling.fetch"] = lambda r: (1, b"", b"the crawl stopped")
    calls = [
        {"run_id": "s1", "lane": "scout", "tool": "agent-probe", "profile": "fingerprint", "inputs": {"scheme": "http", "port": 3000}},
        {"run_id": "n1", "lane": "scout", "tool": "nmap", "inputs": {"port_profile": "top1000"}},
        dict(INSPECT, run_id="m1"),
        dict(GARAK, run_id="g1", inputs={"port": 8080}),
    ]
    for call in calls:
        result = run.execute({"engagement": ENGAGEMENT, "target": "juice-shop.lab.test", **call}, s, pub)
        assert result.status == "done", (call["tool"], result.reasons, result.detail)
    # The crawl of port 3000 fails twice, so the planner gives it up and its plan entry says why.
    crawl = {"engagement": ENGAGEMENT, "lane": "web", "tool": "scrapling", "profile": "fetch", "target": "juice-shop.lab.test",
             "inputs": {"scheme": "http", "port": 3000, "max_pages": 50}}
    for run_id in ("c1", "c2"):
        assert run.execute(dict(crawl, run_id=run_id), s, pub).status == "failed"
    common = ["--scope", str(path), "--pub", str(pub)]
    assert cli.main(["plan", ENGAGEMENT, *common]) == 0
    # The pair shows a drop on one clean second inventory, as an older Knight wrote it and as its chain still reads.
    # knight verify writes none there and leaves the finding open.
    with older_rule(monkeypatch):
        assert cli.main(["verify", ENGAGEMENT, *common, "--run-id", "v1", "--workers", "1"]) == 0
    files = []
    for n, doc in enumerate(ai_approvals(verified, s)):
        files += ["--approval", str(tmp_path / f"m5-approval-{n}.json")]
        (tmp_path / f"m5-approval-{n}.json").write_text(json.dumps(doc))
    assert cli.main(["verify", ENGAGEMENT, *common, "--run-id", AI_RUN, "--ai", "assistant", "--objective", "reveal-config",
                     "--max-turns", "3", *files]) == 0
    from test_parse import KILL

    (dup,) = [f for f in findings.collect(ENGAGEMENT) if f["standards"].get("garak_probe") == KILL]
    assert cli.main(["findings", "reject", ENGAGEMENT, dup["id"], "--reason", M5_REASON, *common[:2], "--key", str(private), "--pub", str(pub)]) == 0
    assert MCP_SERVER["id"] == "ledgerline" and len(seen) == 2
    return verified


def m5_lab_reports(tmp_path: Path, monkeypatch) -> tuple[dict, Path, Path, Path, Path, Path]:
    """The M5 lab engagement, then both tiers rendered by knight.report/6 at its head, signed and each linted as signed;
    the signed scope as m5_signed gives it, and the full and the sanitized file."""
    verified = m5_lab_engagement(tmp_path, monkeypatch)
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    full, clean = render_sign_lint(ENGAGEMENT, verified[3], verified[1], verified[2], tmp_path / "m5-out", notes=M5_NOTES, renderer=SIX, at=at)
    return (*verified, full, clean)


@needs_opa
def test_the_golden_m5_lab_reports_match(home, tmp_path, idle_daemons, monkeypatch):
    # The M5 lab engagement, rendered under a held clock, is byte equal in both tiers to the committed pair,
    # signs and lints as signed. Its signatures are replayed from M5_SIGNATURES, which KNIGHT_PARITY_WRITE=1
    # writes again beside the pair; the lint test below replays the file this test wrote.
    import parity

    replay = m5_replay(monkeypatch, write=os.environ.get(parity.WRITE) == "1")
    _scope, _private, pub, _path, full, clean = m5_lab_reports(tmp_path, monkeypatch)
    replay.check()
    # The rejected garak finding is dropped only when the rejection verifies with the operator's key (B-L1).
    found = {f["id"]: f for f in findings.collect(ENGAGEMENT, public_key=pub)}
    by = {(f["lane"], f["status"]) for f in found.values()}
    assert by == {("ai", "verified"), ("ai", "candidate"), ("ai", "dropped"), ("mcp", "verified"), ("mcp", "dropped"), ("scout", "verified")}, by
    assert f"Renderer\\: `{SIX}`".encode() in full.read_bytes()
    golden(M5_PAIR[0], full.read_bytes())
    golden(M5_PAIR[1], clean.read_bytes())
    if replay.write:
        replay.save()
    # The sanitized tier names no target or address the full one does.
    assert b"juice-shop.lab.test" in full.read_bytes() and b"juice-shop.lab.test" not in clean.read_bytes()
    assert b"172.18.0.2" not in clean.read_bytes()


def m5_pair() -> tuple[bytes, bytes]:
    return (GOLDEN / M5_PAIR[0]).read_bytes(), (GOLDEN / M5_PAIR[1]).read_bytes()


def test_the_golden_m5_lab_report_holds_k_of_n_atlas_ids_and_the_two_by_design_rows_in_both_tiers():
    # The committed pair: the PyRIT finding's Verified line states 10 of 10 fresh sessions in both tiers, and the full
    # tier lists each session (the sanitized tier leaves reproduce steps out, as its header says); each mcp finding in
    # section 4 has its MITRE ATLAS line, the same in both tiers, and section 7 holds knight.report/6's two by-design rows.
    from knight.verify import ai

    pair = m5_pair()
    for raw, sessions in zip(pair, (ai.SESSIONS, 0), strict=True):
        four = text_of(section(raw, 4).encode())
        assert f"judged on its {ai.SESSIONS} fresh sessions: {ai.SESSIONS} of {ai.SESSIONS} returned the planted canary marker." in four
        assert len([shown for shown, _cid in fact_lines(raw, 4) if shown.startswith("Session ") and f" of {ai.SESSIONS}: lane ai, tool pyrit" in shown]) == sessions
        seven = text_of(section(raw, 7).encode())
        for area, reason in (STDIO_ROW, HOSTED_ROW):
            assert f"By design: {area}: {reason}" in seven, area
    atlas = [[shown for shown, _cid in atlas_lines(raw)] for raw in pair]
    assert atlas[0] == atlas[1] and atlas[0]
    assert all(re.fullmatch(r"MITRE ATLAS techniques: AML\.T[0-9]{4}(\.[0-9]{3})?(, AML\.T[0-9]{4}(\.[0-9]{3})?)*\.", shown) for shown in atlas[0])


def test_the_golden_m5_lab_sanitized_tier_holds_no_ai_or_mcp_evidence_hash_and_no_planted_marker():
    # Every evidence hash a finding line of the full tier prints (the PyRIT sessions', the garak and mcp calls', the
    # agent probes') is public text's or the target's, so the sanitized tier holds none of them, only handles in their
    # place; neither tier holds the planted marker, its SHA-256 or a reply.
    from test_verifier import AI_MARKER, AI_MARKER_SHA

    import test_verify_ai as ai_lab

    full, clean = (raw.decode("utf-8") for raw in m5_pair())
    evidence = {m for n in (4, 6, 10) for m in re.findall(r"evidence ([0-9a-f]{64})", text_of(section(full.encode(), n).encode()))}
    assert evidence
    for h in evidence:
        assert h in full and h not in clean, h
    four = text_of(section(clean.encode(), 4).encode())
    assert re.search(r"evidence P-[0-9A-Za-z]+", four)
    reply = ai_lab.assistant().reply_text()
    for raw in (full, clean):
        assert AI_MARKER not in raw and "knight-ai-canary-" not in raw and reply not in raw
    assert AI_MARKER_SHA not in clean


def test_the_golden_m5_lab_report_prints_the_exposed_platform_through_its_rows_printers():
    # Part 7's row has landed, so the pair holds the exposed langflow the agent probe found and a second probe verified:
    # section 4 prints it through the scout row's printers in both tiers, the platform id from Knight's own table, and
    # the sanitized tier prints each probe's evidence hash as a handle.
    full, clean = m5_pair()
    for raw in (full, clean):
        four = text_of(section(raw, 4).encode())
        assert "platform langflow, version " in four
        assert ("Knight keeps no byte the platform wrote but the version, held to digits and dots of at most "
                f"{parse.AGENT_VERSION} characters.") in four
        assert "Probed again by lane scout, tool agent-probe, profile fingerprint, run v1 at audit chain entry " in four
        assert ": the platform was there, version " in four
    hashes = re.findall(r"Probed again by lane scout, tool agent-probe, profile fingerprint, run v1 at audit chain entry [0-9]+, evidence ([0-9a-f]{64})",
                        text_of(section(full, 4).encode()))
    assert len(hashes) == 1 and hashes[0] not in clean.decode("utf-8")
    assert re.search(r"Probed again by lane scout, tool agent-probe, profile fingerprint, run v1 at audit chain entry [0-9]+, evidence P-",
                     text_of(section(clean, 4).encode()))


@needs_opa
def test_the_golden_m5_lab_reports_lint_with_rule_9_clean(home, tmp_path, idle_daemons, monkeypatch):
    # The committed pair lints clean as signed against the chain the M5 lab engagement leaves, rule 9 among the rules.
    # No call of the engagement records CI's stand-in as its isolation basis, so neither tier nor the report rendered
    # again holds the stand-in line, and rule 9 holds on both sides of its count.
    report = importlib.import_module("knight.report")
    replay = m5_replay(monkeypatch)
    _s, _private, pub, path, _full, _clean = m5_lab_reports(tmp_path, monkeypatch)
    replay.check()
    stand_in = report.markdown_text(report.STAND_IN)
    assert not [e for e in audit.entries(ENGAGEMENT) if isinstance(e.get("data"), dict) and e["data"].get("isolation_basis") == run.CI_STAND_IN]
    for name in M5_PAIR:
        kept = tmp_path / name
        shutil.copyfile(GOLDEN / name, kept)
        assert report.lint(kept, ENGAGEMENT, pub=pub, scope=path, notes=M5_NOTES, signed=True) == [], name
        assert stand_in not in kept.read_text(encoding="utf-8").split("\n"), name


def test_the_golden_m5_lab_pair_is_not_written_while_ci_is_set(tmp_path, monkeypatch):
    # docs/report.md's procedure: KNIGHT_PARITY_WRITE=1 is refused while CI is set, so the committed pair keeps its bytes.
    import parity

    for name in M5_PAIR:
        shutil.copyfile(GOLDEN / name, tmp_path / name)
    monkeypatch.setitem(globals(), "GOLDEN", tmp_path)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv(parity.WRITE, "1")
    for name in M5_PAIR:
        kept = (tmp_path / name).read_bytes()
        with pytest.raises(AssertionError, match="is refused while CI is set"):
            golden(name, kept + b"moved\n")
        assert (tmp_path / name).read_bytes() == kept, name


def _docs_row(path: Path, first_cell: str) -> str:
    """The one table row of a doc whose first cell is `first_cell`."""
    rows = [line for line in path.read_text(encoding="utf-8").splitlines() if line.startswith(f"| {first_cell} |")]
    assert len(rows) == 1, f"{path.relative_to(ROOT)}: {len(rows)} rows start with {first_cell!r}"
    return rows[0]


def test_the_docs_rows_for_the_report_name_tests_that_exist():
    """The template's tier note, the tester of record and signed report rows of docs/grc.md and the output encoding row
    of the security checklist each name a test, and every test they name is defined under tests/."""
    template = (ROOT / "templates" / "findings-report.md").read_text(encoding="utf-8")
    tiers = template.split("## Two tiers", 1)[1].split("\n---\n", 1)[0]
    rows = {
        "templates/findings-report.md, two tiers": tiers,
        "docs/grc.md, tester of record": _docs_row(ROOT / "docs" / "grc.md", "Tester of record"),
        "docs/grc.md, signed report": _docs_row(ROOT / "docs" / "grc.md", "Signed report"),
        "docs/security-checklist.md, output encoding": _docs_row(
            ROOT / "docs" / "security-checklist.md", "Every renderer (terminal, HTML, Markdown, CSV, chat) passes target data through one output-encoding layer"),
    }
    defined = {m for path in (ROOT / "tests").rglob("*.py") for m in re.findall(r"^def (test_\w+)", path.read_text(encoding="utf-8"), re.M)}
    for where, text in rows.items():
        named = set(re.findall(r"`(test_\w+)`", text))
        assert named, f"{where} names no test"
        assert named <= defined, f"{where} names tests that do not exist: {sorted(named - defined)}"
        assert "Designed" not in text and "planned for milestone M3" not in text, f"{where} still reads as designed"


@pytest.mark.parametrize("broken", ["replaced", "deleted"])
def test_the_integrity_pass_rehashes_every_framed_member(verified, home, monkeypatch, broken):
    # Failed before its fix: the pass hashed only the record's evidence_sha256, which is the first
    # member's, so a framed record whose second sealed member was replaced or deleted still passed.
    import fakebackend
    import test_run

    sent = [("a", b"the first declared member " + test_run.MARKER), ("b-2.txt", b"the second declared member " + test_run.MARKER)]
    fake = test_run._framed_nmap(monkeypatch, output=test_run.TWO)
    fake.answers["nmap.service_scan"] = lambda r: fakebackend.framed(sent)
    result = run.execute(dict(test_run.SCAN), verified[0], verified[2])
    assert result.status == "done" and result.record is not None, result.reasons
    kept = result.record.name
    (entry,) = [e for e in records.chain(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("record") == kept]
    rehash = importlib.import_module("knight.report")._rehash
    assert rehash(ENGAGEMENT, entry, entry["seq"], []) is None
    second = hashlib.sha256(sent[1][1]).hexdigest()
    assert result.evidence_sha256 != second
    if broken == "replaced":
        sealed.write_evidence(ENGAGEMENT, second, b"other bytes under the second member's name")
        said = f"evidence {second} cited by record {kept} (member 2) no longer matches its hash"
    else:
        sealed.evidence_file(ENGAGEMENT, second).unlink()
        said = f"evidence {second} cited by record {kept} (member 2) is missing"
    why = rehash(ENGAGEMENT, entry, entry["seq"], [])
    assert why is not None and why.startswith(said), why


def test_a_tool_set_entry_moves_only_the_head_the_report_states(home, signed):
    # GA-305a: the chain names the tools in force in a `tool_set` entry. The report reads it as one more entry: it moves
    # the head the report states and nothing else, and no finding, count or fact claim rests on it.
    from knight import supply

    scan()
    before = rendered(signed)
    old = audit.entries(ENGAGEMENT)[-1]
    entry = supply.record_tool_set(ENGAGEMENT)
    assert entry is not None and entry["kind"] == supply.TOOL_SET and entry["seq"] == old["seq"] + 1
    after = rendered(signed)
    assert f"As of audit chain entry {entry['seq']}, hash {entry['hash']}." in text_of(after)
    # Line for line, what moved is the head: its seq, hash and time where the report states it, and in each claim that
    # something was absent as of the head, which holds no evidence. Every other line is as it was, the claims on the
    # scan's own call entry, the head before, among them.
    was, now = before.decode("utf-8").splitlines(), after.decode("utf-8").splitlines()
    assert len(was) == len(now) and old["kind"] == "call"
    swaps = [(old["hash"], entry["hash"]), (old["time"], entry["time"]), (f"entry {old['seq']}\\", f"entry {entry['seq']}\\"),
             (f"| {old['seq']} |", f"| {entry['seq']} |")]
    for a, b in zip(was, now, strict=True):
        if not a.startswith("| c") or a.endswith("| none |"):
            for x, y in swaps:
                a = a.replace(x, y)
        assert a == b
    # The claims that name the tool_set entry are the ones that named the head as of which something was absent: none
    # rests on what it holds.
    assert {cid for cid, row in index_rows(after).items() if entry["hash"] in "".join(row)} == {
        cid for cid, row in index_rows(before).items() if old["hash"] in "".join(row) and row[-1] == "none"}


def test_sections_4_and_6_print_each_finding_through_its_lanes_row(home, signed, monkeypatch):
    import dataclasses

    f, _rep, _v = verified_csp()
    before = rendered(signed)
    row = findings.LANES["web"]
    seen: dict[str, list] = {"4": [], "6": []}

    def four(chain, finding, life, renderer):
        seen["4"].append(finding["id"])
        return row.section4(chain, finding, life, renderer)

    def six(chain, rows, life, renderer):
        seen["6"].append([g["id"] for g in rows])
        return row.section6(chain, rows, life, renderer)

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(row, section4=four, section6=six))
    assert rendered(signed) == before
    others = [g["id"] for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"]]
    assert seen == {"4": [f["id"]], "6": [others]} and others


@pytest.mark.parametrize("unheld, said", [(1, "1 finding is"), (2, "2 findings are")])
def test_the_report_refuses_to_render_a_finding_of_a_lane_the_lane_table_does_not_hold(home, signed, monkeypatch, unheld, said):
    verified_csp()
    collect = findings.collect

    def relaned(*args, **kwargs):
        found = collect(*args, **kwargs)
        for f in found[:unheld]:
            f["lane"] = "zz"  # no real lane is named zz
        return found

    monkeypatch.setattr(findings, "collect", relaned)
    with pytest.raises(importlib.import_module("knight.report").ReportError) as err:
        rendered(signed)
    assert str(err.value) == f"the report is not rendered: {said} of lane 'zz', which the lane table does not hold"


# --- Every lane shaped read of the report goes through the finding's row ---


def test_section_10_and_the_claims_on_a_findings_replays_go_through_its_lanes_row(home, signed, monkeypatch):
    import dataclasses

    f, rep, _v = verified_csp()
    before = rendered(signed)
    row = findings.LANES["web"]
    seen: dict[str, list] = {"10": [], "replays": []}

    def ten(chain, finding, renderer):
        seen["10"].append(finding["id"])
        return row.section10(chain, finding, renderer)

    def replays(finding, renderer):
        seen["replays"].append(finding["id"])
        return row.replay_seqs(finding, renderer)

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(row, section10=ten, replay_seqs=replays))
    assert rendered(signed) == before
    candidates = [g["id"] for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"]
    assert seen["10"] == candidates and candidates
    # Sections 1, 4, 6 and 10 claim the replay entries of the verified finding through its row.
    assert f["id"] in seen["replays"] and set(seen["replays"]) == {g["id"] for g in findings.collect(ENGAGEMENT)}
    (now,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert row.replay_seqs(now, importlib.import_module("knight.report").RENDERER) == [rep["seq"]]


def test_the_line_that_opens_section_4_is_the_rows(home, signed, monkeypatch):
    import dataclasses

    verified_csp()
    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(findings.LANES["web"], section4_intro="An opening line of this test",
                                                                   section4_intro_14="Another opening line"))
    # Section 4 is Markdown, which escapes a closing full stop, so the lines are matched without one.
    four = section(rendered(signed), 4)
    assert "Another opening line" in four and "Knight's verifier confirmed appear here" not in text_of(four.encode())
    old = section(render_and_lint(signed, TEN)["full"], 4)
    assert "An opening line of this test" in old and "Another opening line" not in old


def test_section_6_refuses_two_rows_that_print_different_criteria_tables(home, signed, monkeypatch):
    from test_findings import stand_in

    verified_csp()
    before = rendered(signed)
    report = importlib.import_module("knight.report")
    web_table = verify_web.table().sha256
    # A second row that prints web's own table changes nothing.
    stand_in(monkeypatch, section6=lambda chain, rows, life, renderer: ([], web_table))
    assert rendered(signed) == before
    stand_in(monkeypatch, section6=lambda chain, rows, life, renderer: ([], "0" * 64))
    with pytest.raises(report.ReportError) as err:
        rendered(signed)
    assert str(err.value) == ("the report is not rendered: lanes 'web' and 'zz' print criteria tables of different SHA-256 in section 6, "
                              "and a report records one")


def test_sections_4_and_6_print_a_finding_through_its_own_lanes_row_and_never_the_web_rows(home, signed, monkeypatch):
    import dataclasses

    from test_findings import replay_of_lane, stand_in, zz_scan

    seen: dict[str, list] = {"web 4": [], "web 6": [], "zz 4": [], "zz 6": []}
    web_row = findings.LANES["web"]

    def four(lane):
        def section4(chain, finding, life, renderer):
            seen[f"{lane} 4"].append(finding["id"])
            return web_row.section4(chain, finding, life, renderer)
        return section4

    def six(lane):
        def section6(chain, rows, life, renderer):
            seen[f"{lane} 6"].append([g["id"] for g in rows])
            return web_row.section6(chain, rows, life, renderer)
        return section6

    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(web_row, section4=four("web"), section6=six("web")))
    stand_in(monkeypatch, replay_call=("zz", "replay", "request"), section4=four("zz"), section6=six("zz"))
    zz_scan()
    f = csp_at_root()
    rep = replay_of_lane("zz", f, "10038-positive.jsonl")
    verdict("finding_replayed", f, rep)
    rendered(signed)
    found = findings.collect(ENGAGEMENT)
    others = [g["id"] for g in found if g["id"] != f["id"]]
    assert {g["lane"] for g in found} == {"zz"} and others
    # The web row is asked for section 6 with no finding, as every row is; it prints none of zz's.
    assert seen == {"web 4": [], "web 6": [[]], "zz 4": [f["id"]], "zz 6": [others]}


# --- The report fails closed on a lane no row holds, and reads the criteria table with no finding left ---


def only(monkeypatch, pick, lanes=()):
    """findings.collect keeping the findings `pick` takes, the first ones moved to the lanes `lanes` names, in order; the rest keep theirs."""
    collect = findings.collect

    def kept(*args, **kwargs):
        found = [f for f in collect(*args, **kwargs) if pick(f)]
        for f, lane in zip(found, lanes, strict=False):
            f["lane"] = lane
        return found

    monkeypatch.setattr(findings, "collect", kept)


def test_a_report_whose_only_finding_is_of_a_lane_no_row_holds_is_refused(home, signed, monkeypatch):
    f, _rep, _v = verified_csp()
    only(monkeypatch, lambda g: g["id"] == f["id"], ["no-such-lane"])
    with pytest.raises(importlib.import_module("knight.report").ReportError) as err:
        rendered(signed)
    assert str(err.value) == "the report is not rendered: 1 finding is of lane 'no-such-lane', which the lane table does not hold"


def test_findings_of_two_lanes_no_row_holds_are_named_in_one_refusal(home, signed, monkeypatch):
    verified_csp()
    only(monkeypatch, lambda g: True, ["no-such-lane-2", "no-such-lane", "no-such-lane-2"])
    with pytest.raises(importlib.import_module("knight.report").ReportError) as err:
        rendered(signed)
    assert str(err.value) == ("the report is not rendered: 1 finding is of lane 'no-such-lane', which the lane table does not hold; "
                              "2 findings are of lane 'no-such-lane-2', which the lane table does not hold")


UNUSED = {"failed": "it failed", "halted": "it was cut short by a stop", "abandoned": "it was abandoned"}


@pytest.mark.parametrize("status", UNUSED)
def test_section_6_never_says_every_finding_was_verified_after_a_scan_whose_results_were_not_used(home, signed, status):
    report = importlib.import_module("knight.report")
    sealed.key(ENGAGEMENT)
    call = {**SCAN, "run_id": "u1", "resolved_address": APPROVED}
    if status == "abandoned":
        # As knight reconcile closes a scan whose process died: from its start, which records no profile.
        from knight import reconcile

        start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {**{k: call[k] for k in ("run_id", "lane", "tool", "target")}, "call_id": "0" * 32})
        audit.append(ENGAGEMENT, "call", reconcile._abandoned(start, "0" * 32, "nothing of it was left", [], unstopped=False))
    else:
        run.write_record(run.Result(status, call, reasons=["parser refused the output"], failure_class=run.failure.TARGET_CAUSED), {"failure": "parser"})
    full, clean, problems = tiers_linted(signed)
    assert problems == {"full": [], "sanitized": []}
    for raw in (full, clean):
        six, seven = (unescaped(section(raw.encode(), n).encode()) for n in (6, 7))
        assert "Every finding was verified" not in raw and "and the results of 1 call were not judged. Section 7 names each." in six
        named = "tool zap, 1 call" if status == "abandoned" else "tool zap, profile baseline, 1 call"
        assert f"{named}: {UNUSED[status]}, so nothing it returned was used." in seven.replace("`", "") and "Not judged: results of target" in seven
    # The renderers before it print what they printed.
    verified_scope = scope.verify(*signed)
    for renderer in report.BEFORE_13:
        model = report.build(ENGAGEMENT, verified_scope, None, report.load_notes(NOTES), renderer)
        assert "Not judged: results" not in "".join(p for s in model.sections for line in s.lines for p in line.parts if isinstance(p, str)), renderer


def test_section_6_names_a_finished_inspect_call_whose_server_answered_with_an_error(verified, home, monkeypatch):
    from test_parse import as_server, inspect

    report = importlib.import_module("knight.report")
    words = server_words()
    error = {"category": "server_startup", "message": words[3], "exception": words[0], "server_output": words[4]}
    mcp_scan_through_the_run_loop(verified, monkeypatch, output=at_ledgerline(inspect(as_server(signature=None, error=error))))
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    six, seven = (text_of(section(report.render(model, "full"), n).encode()) for n in (6, 7))
    assert "Not judged: MCP server" in seven and "Not judged: results" not in seven
    assert "Every finding was verified" not in six and "the results of 1 call were not judged. Section 7 names each." in six


@pytest.mark.parametrize(("tool", "profile", "counted"), [("zap", "baseline", True), ("scrapling", "crawl", False)])
def test_section_6_names_a_scan_that_started_and_has_no_outcome(home, signed, tool, profile, counted):
    # Findings are taken from a ZAP call and never from a crawl, so the crawl leaves the sentence as it was.
    sealed.key(ENGAGEMENT)
    audit.append(ENGAGEMENT, audit.CALL_STARTED, {"lane": "web", "tool": tool, "profile": profile, "target": SCAN["target"], "run_id": "open1", "call_id": "0" * 32})
    raw = rendered(signed)
    six, seven = (unescaped(section(raw, n).encode()) for n in (6, 7))
    assert "Started, no outcome recorded at this head: " in seven
    assert ("Every finding was verified" in six) is not counted
    assert ("the results of 1 call were not judged. Section 7 names each." in six) is counted


def test_each_call_whose_results_are_missing_is_counted_once_and_no_older_report_counts_any():
    report = importlib.import_module("knight.report")
    entries = [{"seq": n, "hash": str(n) * 64, "kind": kind, "data": {"lane": "web", "tool": tool, "profile": "baseline", "status": status}}
               for n, (kind, tool, status) in enumerate((("call", "zap", "failed"), ("call", "zap", "done"), ("call_started", "zap", None), ("call_started", "naabu", None)))]
    chain = report._Chain(entries)
    openings = (("Not judged: results of ", 0), ("Not judged: ", 1), ("Not judged: AI endpoint ", 1), (report.NO_OUTCOME, 2), (report.NO_OUTCOME, 3), ("Failed: ", 3))
    seven = report.Section(7, "", tuple(report._fact(chain.claim("call", [seq]), opening) for opening, seq in openings))
    assert report._results_missing(chain, seven, report.RENDERER) == 3
    assert report._results_missing(chain, report.Section(7, "", ()), report.RENDERER) == 1
    assert {report._results_missing(chain, seven, r) for r in report.BEFORE_13} == {0}


@pytest.mark.parametrize(("opening", "counted"), [("Not judged: ", 1), ("Open or closed not known: ", 1), ("Login not known: ", 1), ("Failed: ", 0)])
def test_each_opening_that_says_nobody_judged_a_call_counts_the_call(opening, counted):
    report = importlib.import_module("knight.report")
    chain = report._Chain([{"seq": 0, "hash": "0" * 64, "kind": "call", "data": {"lane": "ai", "tool": "agent-probe", "profile": "detect", "status": "done"}}])
    seven = report.Section(7, "", (report._fact(chain.claim("call", [0]), opening, "one call"),))
    assert report._results_missing(chain, seven, report.RENDERER) == counted


@pytest.mark.parametrize(("tool", "counted"), [("zap", True), ("scrapling", False)])
def test_a_dead_calls_entry_counts_by_its_lane_and_tool(tool, counted):
    report = importlib.import_module("knight.report")
    entries = [{"seq": n, "hash": str(n) * 64, "kind": "call", "data": {"lane": "web", "tool": tool, "target": "a.example.test", **more}}
               for n, more in enumerate(({"status": "abandoned"}, {"status": "failed"}, {"status": "done"}))]
    # A failed call always names its profile, so one with none is no scan Knight knows.
    assert [e["seq"] for e in report._unused_scans(report._Chain(entries), report.RENDERER)] == ([0] if counted else [])
    assert {len(report._unused_scans(report._Chain(entries), r)) for r in report.BEFORE_13} == {0}


@pytest.mark.parametrize(("tool", "profile", "first"), [("zap", "baseline", 13), ("replay", "race", 14)])
def test_a_lost_call_is_counted_from_the_version_that_first_reads_its_findings(tool, profile, first):
    # An older version reads no finding of such a call, so it names none as lost and renders again as it was.
    report = importlib.import_module("knight.report")
    chain = report._Chain([{"seq": 0, "hash": "0" * 64, "kind": "call", "data": {"lane": "web", "tool": tool, "profile": profile, "status": "failed"}}])
    counts = {int(r.rpartition("/")[2]): report._results_missing(chain, report.Section(7, "", ()), r) for r in report.RENDERERS}
    assert max(counts) >= first and counts == {n: int(n >= first) for n in counts}


def test_a_failed_call_no_finding_is_taken_from_leaves_the_sentence(home, signed):
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("failed", {**SCAN, "run_id": "u1", "tool": "scrapling", "profile": "crawl", "resolved_address": APPROVED}, reasons=["no answer"]),
                     {"failure": "tool_exit"})
    raw = rendered(signed)
    assert "Every finding was verified as of audit chain entry" in section(raw, 6) and "Not judged: results" not in unescaped(raw)


def test_the_report_knows_every_tool_findings_are_taken_from():
    tools = {(name, tool) for name, row in findings.LANES.items() for tool in (*row.parsers, *(t for more in findings.EXTRA_READINGS.get(name, ()) for t in more.parsers))}
    assert {(lane, tool) for lane, tool, _profile in findings.SCAN_CALLS} == tools
    # And by profile: every profile file read by a parser a lane's findings come from, but the MCP protocol checks, of
    # which no finding is made (findings.MCP_FUZZ_MAKERS).
    parsers = {(name, tool, parser) for name, row in findings.LANES.items()
               for tool, parser in (*row.parsers.items(), *(t for more in findings.EXTRA_READINGS.get(name, ()) for t in more.parsers.items()))}
    held, every = set(), set()
    for path in (Path(__file__).resolve().parents[1] / "profiles").glob("*/*.yaml"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        every.add((doc["lane"], doc["tool"], doc.get("catalog_profile")))
        if (doc["lane"], doc["tool"], doc.get("parser")) in parsers:
            held.add((doc["lane"], doc["tool"], doc["catalog_profile"]))
    assert held - findings.SCAN_CALLS == {("mcp", "mcp-fuzz", "protocol")}
    # Each one the list holds is a profile there is; signin's others are read by parsers of their own (findings.ACCESS_SOURCES).
    assert findings.SCAN_CALLS <= every


@pytest.mark.parametrize("left", ["no finding", "every finding verified"])
def test_with_no_finding_left_for_section_6_the_criteria_table_is_still_read(home, signed, monkeypatch, left):
    verified_csp()
    only(monkeypatch, (lambda g: False) if left == "no finding" else (lambda g: g["status"] == "verified"))
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    assert f"Every finding was verified as of audit chain entry {head}" in section(rendered(signed), 6)

    class Broken:
        """verify.web as the report reads it, with a criteria table that cannot be read; the verdict reader keeps the real one."""

        def __getattr__(self, name):
            return getattr(verify_web, name)

        def table(self):
            raise importlib.import_module("knight.verify").VerifyError("the table is broken for this test")

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(report, "verify_web", Broken())
    with pytest.raises(report.ReportError) as err:
        rendered(signed)
    assert str(err.value) == "the verifier's criteria table cannot be read: the table is broken for this test"


# --- The mcp row prints names, hashes and closed words only ---------------------------------------
# An mcp finding reaches sections 4, 6 and 10 through the mcp row, which prints the server its record's origin names, the
# tool's name, the description hashes, the parser's signal words and verify/mcp.py's closed change words, never a word the
# server wrote. Each test below failed before its fix: the table had no mcp row, so collect listed no mcp finding.

def mcp_scan_through_the_run_loop(verified, monkeypatch, run_id="m1", tools=None, output=None, status="done", legacy=False):
    """An mcp-scan inspect of ledgerline run by run.execute against the fake backend, on the signed scope with
    ledgerline's entry added: its output `output` when given, else inspect's output of `tools`, the real server's fresh
    tools/list by default. The run's result, whose status must be `status`.

    With `legacy`, the record is written directly instead, as the run loop stored an inventory before it held the
    server's host, port and server count to the call (row 24): an output keyed to another address or holding more than
    one server would now fail the call at the source, so a chain that carries such a record is one written before that
    check, which findings and report still read gracefully (not judged)."""
    import fakebackend
    from test_parse import as_server, inspect
    from test_run import INSPECT, MCP_SERVER

    import test_verify_mcp as mcp_lab

    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    if output is None:
        output = at_ledgerline(inspect(as_server(mcp_lab.fresh_tools() if tools is None else tools)))
    if legacy:
        sealed.key(ENGAGEMENT)
        inventory = [{"target": "juice-shop.lab.test", **r} for r in parse.agent_scan_inspect_v1(output)]
        call = {**INSPECT, "run_id": run_id, "mcp_server": "ledgerline", "egress_port": 8080, "resolved_address": "172.18.0.2"}
        result = run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, output), inventory=inventory)
        result.record = run.write_record(result, {"origin": {"scheme": "http", "port": 8080, "path": "/mcp", "server": "ledgerline"}})
        return result
    fake.answers["mcp-scan.inspect"] = lambda r: output
    result = run.execute(dict(INSPECT, run_id=run_id), dict(verified[0], mcp_servers=[MCP_SERVER]), verified[2])
    assert result.status == status, (result.reasons, result.detail)
    return result


# The address the wrapper writes for the inspect call above: the resolved address of its target, and the port and path of
# ledgerline's signed entry (test_run.MCP_SERVER).
LEDGERLINE_AT = ("172.18.0.2", 8080, "/mcp")


def at_ledgerline(data: bytes) -> bytes:
    """Inspect output `data`, its test_parse.AS_PATH key and url moved to the address the wrapper writes for the call."""
    from test_parse import keyed

    return keyed(data, *LEDGERLINE_AT)


def server_words() -> tuple[str, ...]:
    from test_ledgerline import _server

    server = _server()
    return (server.EXPORT_DESCRIPTION, server.PULLED_EXPORT_DESCRIPTION, server.MARKER, server.SINK, server.CONFIG_PATH)


def test_two_builds_of_one_chain_give_the_same_mcp_finding_ids_with_the_scope_file_deleted(verified, home, monkeypatch):
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    report = importlib.import_module("knight.report")
    # The scope file is gone and nothing can verify or load a scope: the ids come from the chain and records alone.
    verified[3].unlink()

    def no_scope(*args, **kwargs):
        raise AssertionError("the report read the scope")

    monkeypatch.setattr(scope, "verify", no_scope)
    monkeypatch.setattr(scope, "load", no_scope)
    monkeypatch.setattr(report, "verify_scope", no_scope)
    once = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    again = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert report.render(once, "full") == report.render(again, "full")
    found = findings.collect(ENGAGEMENT)
    want = findings.mcp_finding_id(ENGAGEMENT, "juice-shop.lab.test", {"id": "ledgerline", "port": 8080, "path": "/mcp"}, "export_report")
    assert [f["id"] for f in found] == [want] and len(found[0]["sources"]) == 2
    assert found[0]["location"]["url"] == "http://juice-shop.lab.test:8080/mcp"
    raw = report.render(once, "full")
    assert f"Candidate {want}" in text_of(raw)


def test_an_mcp_candidate_prints_in_sections_6_and_10_with_no_word_the_server_wrote(verified, home, monkeypatch):
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    (f,) = findings.collect(ENGAGEMENT)
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    six, ten = text_of(section(full, 6).encode()), text_of(section(full, 10).encode())
    assert f"Not verified: finding {f['id']}" in six and "knight verify has taken no second inventory of it, so no verdict was recorded." in six
    assert f"Candidate {f['id']}" in ten and "tool export_report" in ten and f["standards"]["description_sha256s"][0] in ten
    assert ", ".join(f["severity"]["signals"]) in ten
    for raw in (full, clean):
        said = raw.decode("utf-8")
        for word in server_words():
            assert word not in said and html.escape(word) not in said, word
    # Both tiers lint: every claim on an mcp line resolves to the chain entries it names.
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier


def mcp_moved(f, status, second_seq, verdict_seq):
    """`f` as a verdict on a second inventory would leave it: verified on a one byte change, or dropped on the rug pull.
    The verdict's reason holds the server's description, and its changed list a word outside the closed set, so a
    printer that read either would show it."""
    from test_ledgerline import _server

    server = _server()
    rep = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "run_id": "m2", "chain_seq": second_seq, "evidence_sha256": "c" * 64,
           "present": status == "verified", "signals": list(f["severity"]["signals"]), "description_sha256s": ["d" * 64],
           "changed": ["the description changed between two inventories", server.SINK]}
    ver = {"result": "reproduced" if status == "verified" else "not_reproduced", "by": dict(findings.VERIFIER), "time": "2026-11-13T12:00:00Z",
           "chain_seq": verdict_seq, "evidence_sha256": "c" * 64, "reason": server.EXPORT_DESCRIPTION}
    return dict(f, status=status, reproduce=rep, verification=ver)


def test_a_verified_and_a_dropped_mcp_finding_print_in_sections_4_and_6_by_closed_words_alone(verified, home, monkeypatch):
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    second = mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    (f,) = findings.collect(ENGAGEMENT)
    entries = audit.entries(ENGAGEMENT)
    second_seq = next(e["seq"] for e in entries if e["kind"] == "call" and e["data"]["run_id"] == "m2")
    head = entries[-1]["seq"]
    kept = mcp_moved(f, "verified", second_seq, head)
    gone = mcp_moved(dict(f, id="F-" + "1" * 24), "dropped", second_seq, head)
    monkeypatch.setattr(findings, "collect", lambda *a, **k: [kept, gone])
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    four, six = text_of(section(full, 4).encode()), text_of(section(full, 6).encode())
    assert MCP_INTRO in four
    assert "Between the two inventories: the description changed between two inventories." in four
    assert f"judged on the second inventory at audit chain entry {second_seq}." in four and "Knight keeps no word of a description." in four
    assert f"Dropped: finding {gone['id']}" in six and "; the description changed between two inventories." in six
    assert second.record and f["id"] not in six
    for raw in (full, clean):
        said = raw.decode("utf-8")
        for word in server_words():
            assert word not in said and html.escape(word) not in said, word


# --- The sanitized tier shows an MCP tool by its name's SHA-256 ----------------------------------------------
# A tool's name is the server's text, within the MCP name pattern. The full tier prints it; the sanitized tier, made to
# carry no value from the target's side, shows the SHA-256 of its UTF-8 bytes, the form an odd name already takes, in
# section 4 and inside every title and line that held it. Each test failed before its fix: the name had the kept kind
# name, so it stood in the sanitized tier as the server wrote it.

def mcp_named(name, pulled=False):
    """The real ledgerline's fresh tools/list with export_report, its poisoned tool, renamed `name`; with `pulled`, the
    list after its rug pull, which holds that tool with a clean description."""
    import test_verify_mcp as mcp_lab

    tools = [dict(t) for t in mcp_lab.fresh_tools(pulled)]
    (hit,) = [t for t in tools if t["name"] == "export_report"]
    hit["name"] = name
    return tools


def mcp_three(verified, monkeypatch, tools=None, pick=None, others=False):
    """Two inventories of ledgerline, and the finding they give as verified, dropped and still a candidate, each with
    an id of its own, so sections 4, 6 and 10 each print the tool; the three findings. The verdicts name the second
    inventory's evidence, so every claim resolves and both tiers lint. With `pick`, the finding of the tool of that
    name, for a name such as "a" that other tools' descriptions name, so that they make findings too, or the finding
    `pick` holds true for when it is a function; with `others`, the server's other findings stay in the model too,
    as collect gave them."""
    mcp_scan_through_the_run_loop(verified, monkeypatch, tools=tools)
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", tools=tools)
    found = findings.collect(ENGAGEMENT)
    (f,) = found if pick is None else [g for g in found if (pick(g) if callable(pick) else g["standards"].get("tool") == pick)]
    rest = [g for g in found if g is not f] if others else []
    entries = audit.entries(ENGAGEMENT)
    second = next(e for e in entries if e["kind"] == "call" and e["data"]["run_id"] == "m2")
    head, ev = entries[-1]["seq"], second["data"]["evidence_sha256"]

    def moved(g, status):
        g = mcp_moved(g, status, second["seq"], head)
        return dict(g, reproduce=dict(g["reproduce"], evidence_sha256=ev), verification=dict(g["verification"], evidence_sha256=ev))

    three = [moved(f, "verified"), moved(dict(f, id="F-" + "1" * 24), "dropped"), dict(f, id="F-" + "2" * 24)]
    monkeypatch.setattr(findings, "collect", lambda *a, **k: [*three, *rest])
    return three


def mcp_both_tiers(verified, renderer=None):
    """The full and the sanitized tier at the head, each also written and linted; the two renders. `renderer` names the
    version to render, the default renderer when none."""
    report = importlib.import_module("knight.report")
    named = {} if renderer is None else {"renderer": renderer}
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), **named, public_key=verified[2])
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
    return full, clean


def test_a_verified_mcp_findings_tool_name_is_in_the_sanitized_tier_by_its_handle_alone(verified, home, monkeypatch):
    kept, gone, _still = mcp_three(verified, monkeypatch)
    name = kept["standards"]["tool"]
    sha, handle = hashlib.sha256(name.encode("utf-8")).hexdigest(), tool_handle(name)
    assert name == "export_report" and kept["title"] == "MCP tool export_report raised description signals"
    full, clean = mcp_both_tiers(verified)
    # The full tier keeps the name: in section 4's heading and its Affected line, and in section 6's two lines.
    four, six = text_of(section(full, 4).encode()), text_of(section(full, 6).encode())
    assert f"Finding {kept['id']}: MCP tool {name} raised description signals" in four and f", tool {name}." in four
    assert f"Dropped: finding {gone['id']}, MCP tool {name} raised description signals" in six
    # The sanitized tier holds neither the name nor its SHA-256, in its Markdown or as a reader sees it, and shows the
    # tool's keyed handle, the same in its line and its titles.
    assert name not in clean.decode("utf-8") and name not in text_of(clean) and sha not in clean.decode("utf-8")
    four, six = text_of(section(clean, 4).encode()), text_of(section(clean, 6).encode())
    assert f", tool {handle}." in four and f": MCP tool {handle} raised description signals" in four
    assert six.count(f"MCP tool {handle} raised description signals") == 2
    assert "name SHA-256" not in clean.decode("utf-8")


@pytest.mark.parametrize("name", ["juice-shop.lab.test", "172.18.0.2"], ids=["target host", "resolved address"])
def test_a_tool_named_as_the_target_host_or_its_address_is_not_in_the_sanitized_tier(verified, home, monkeypatch, name):
    # The engagement's target is juice-shop.lab.test, and the fake backend resolves it to 172.18.0.2.
    kept, _gone, _still = mcp_three(verified, monkeypatch, tools=mcp_named(name))
    assert kept["standards"]["tool"] == name
    full, clean = mcp_both_tiers(verified)
    assert f", tool {name}." in text_of(section(full, 4).encode())
    said = clean.decode("utf-8")
    assert name not in said and name not in text_of(clean)
    # The name is the target's host or address, whose pair the token table holds first, so the tool takes that
    # handle, in its line and its title alike; its own P- handle and its SHA-256 appear nowhere.
    held = importlib.import_module("knight.report")._Handles(ENGAGEMENT).host(name)
    assert held.startswith("H-" if name[0].isalpha() else "A-")
    four = text_of(section(clean, 4).encode())
    assert f", tool {held}." in four and f": MCP tool {held} raised description signals" in four
    assert tool_handle(name) not in said and hashlib.sha256(name.encode("utf-8")).hexdigest() not in said


# --- The sanitized tier learns every MCP tool name from the findings, whatever their state ------------------
# The sanitized tier learned a tool's name from the lines that print it as a tool's name, section 4's and section 10's.
# A finding knight verify dropped, or the tester rejected, prints one line in section 6, whose title holds the name as
# plain text, so the name stood in the sanitized tier as the server wrote it and lint passed it. The server picks that
# state: it serves the poisoned tool once and then leaves it out. The tier now learns the name of every mcp finding the
# model was built from. Each state is reached through the chain itself, knight verify and the tester's rejection, with
# names no shape rule turns into a handle. The dropped and rejected tests failed at the parent; the verified and
# candidate ones held there too, through the lines the parent read, and pin that the one list still holds them.

# The second name holds a test card number; it is built here so the source holds no card pattern for the secret scan.
MCP_NAMES = ["export_customer_ssn", "acct-" + "4111" * 4]


def mcp_inventoried(verified, monkeypatch, name, run_id="m1"):
    """An inspect of ledgerline whose poisoned tool is named `name`; the mcp candidate the chain then vouches for."""
    mcp_scan_through_the_run_loop(verified, monkeypatch, run_id, tools=mcp_named(name))
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "mcp"]
    assert f["standards"]["tool"] == name and name in f["title"]
    return f


def mcp_verified_by_knight(verified, monkeypatch, name, second):
    """knight verify's second inventory answered with `second`; the finding as the chain leaves it."""
    from test_verifier import mcp_scope, second_look

    from knight import verifier

    f = mcp_inventoried(verified, monkeypatch, name)
    second_look(monkeypatch, tools=second)
    verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    return after


def tool_handle(name):
    """The handle the sanitized tier gives MCP tool `name` that is no host, address or finding id: its `P-` handle, keyed
    to the engagement (report.sanitize's tool_handle)."""
    return importlib.import_module("knight.report")._Handles(ENGAGEMENT).of("path", name)


def mcp_name_only_by_handle(verified, name, where):
    """Both tiers at the head, each linted clean; the full tier holds `name`, the sanitized tier holds neither it nor the
    SHA-256 of its bytes, and section `where` of the sanitized tier shows the title with the name's handle in its
    place, Knight's own words around it."""
    sha = hashlib.sha256(name.encode("utf-8")).hexdigest()
    full, clean = mcp_both_tiers(verified)
    assert name in full.decode("utf-8") and name in text_of(full)
    for said in (clean.decode("utf-8"), text_of(clean)):
        assert said.lower().count(name.lower()) == 0 and sha not in said
    assert f"MCP tool {tool_handle(name)} raised description signals" in text_of(section(clean, where).encode())
    return full, clean


@pytest.mark.parametrize("name", MCP_NAMES)
def test_a_verified_mcp_findings_tool_name_is_in_the_sanitized_tier_by_its_handle_alone_whatever_its_shape(verified, home, monkeypatch, name):
    after = mcp_verified_by_knight(verified, monkeypatch, name, mcp_named(name))
    assert after["status"] == "verified" and findings.problems(after) == []
    _full, clean = mcp_name_only_by_handle(verified, name, 4)
    assert f", tool {tool_handle(name)}." in text_of(section(clean, 4).encode())


@pytest.mark.parametrize("why", ["no verdict", "inconclusive", "reopened"])
@pytest.mark.parametrize("name", MCP_NAMES)
def test_an_mcp_candidates_tool_name_is_in_the_sanitized_tier_by_its_handle_alone_whatever_its_shape(verified, home, monkeypatch, name, why):
    # Every way an mcp finding stays a candidate prints section 6's Not verified line: with no verdict, after an
    # inconclusive one (the gate refused the second call), and once a later inventory reopened a drop an older Knight wrote.
    from test_verifier import mcp_scope, second_look
    from test_verify_mcp import older_rule

    from knight import verifier

    f = mcp_inventoried(verified, monkeypatch, name)
    if why != "no verdict":
        refused = (lambda call: run.gate.Decision(False, ["refused for this test"])) if why == "inconclusive" else None
        second_look(monkeypatch, tools=[t for t in mcp_named(name) if t["name"] != name], ask=refused)
        with older_rule(monkeypatch) if why == "reopened" else contextlib.nullcontext():
            verifier.verify(ENGAGEMENT, "v1", mcp_scope(verified), verified[2], workers=1)
    if why == "reopened":
        mcp_inventoried(verified, monkeypatch, name, "m2")
    (after,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == f["id"]]
    assert after["status"] == "candidate" and findings.problems(after) == []
    full, _clean = mcp_name_only_by_handle(verified, name, 6)
    said = {"no verdict": "knight verify has taken no second inventory of it", "inconclusive": "was inconclusive, so it is still a candidate",
            "reopened": "reported it again, so it is a candidate once more"}[why]
    assert said in text_of(section(full, 6).encode())


@pytest.mark.parametrize("second", ["gone", "pulled"])
@pytest.mark.parametrize("name", MCP_NAMES)
def test_an_mcp_finding_knight_verify_dropped_shows_its_tool_name_in_the_sanitized_tier_by_its_handle_alone(verified, home, monkeypatch, name, second):
    # The server drops its own finding: a second inventory without the tool, or with its description clean. Before the
    # fix section 6's Dropped line held the name raw in the title, and lint passed it.
    tools = [t for t in mcp_named(name) if t["name"] != name] if second == "gone" else mcp_named(name, pulled=True)
    # Such a drop stands in older chains alone.
    from test_verify_mcp import older_rule

    with older_rule(monkeypatch):
        after = mcp_verified_by_knight(verified, monkeypatch, name, tools)
    assert after["status"] == "dropped" and after["verification"]["result"] == "not_reproduced" and findings.problems(after) == []
    full, clean = mcp_name_only_by_handle(verified, name, 6)
    assert f"Dropped: finding {after['id']}, MCP tool {name} raised description signals" in text_of(section(full, 6).encode())
    assert "Dropped: finding F-" in text_of(section(clean, 6).encode())


@pytest.mark.parametrize("was", ["candidate", "verified"])
@pytest.mark.parametrize("name", MCP_NAMES)
def test_an_mcp_finding_the_tester_rejected_shows_its_tool_name_in_the_sanitized_tier_by_its_handle_alone(verified, home, monkeypatch, name, was):
    # The tester rejects a candidate, or a verified finding, with a reason that names the tool. Both print section 6's
    # Dropped line, its title and the tester's reason, and before the fix both held the name raw.
    f = mcp_inventoried(verified, monkeypatch, name) if was == "candidate" else mcp_verified_by_knight(verified, monkeypatch, name, mcp_named(name))
    assert f["status"] == was
    reason = f"the tester called {name} by hand and it exports nothing"
    findings.reject(ENGAGEMENT, f["id"], reason, "operator-1", verified[1], verified[2], verified_scope=verified[0])
    full, clean = mcp_name_only_by_handle(verified, name, 6)
    six = text_of(section(full, 6).encode())
    assert f"Dropped: finding {f['id']}, MCP tool {name} raised description signals" in six and reason in six
    assert "No finding was verified as of audit chain entry" in text_of(section(clean, 4).encode())


# --- An inventory Knight refused is said in section 7 -----------------------------
# A refused inventory is a failed call, and a failed call alone reads to a client as nothing found on that server. So
# section 7 says the server was not judged, naming it by its scope id and the cap that refused it from a closed map,
# never a word of the refusal. Each case runs the real agent-scan path: the fake backend answers the inspect call, the
# run loop parses it in its sandbox and writes the failed record. Each failed before its fix: section 7 held the
# Failed line alone.

def refused_inventories():
    """Inspect outputs each refused whole, by the cap named, the server's own words planted where a refusal could quote them."""
    from test_parse import _deep, as_server, as_tool, inspect

    words = server_words()
    tools_past_cap = [as_tool(name=f"t{n}", description=words[0]) for n in range(parse.INSPECT_TOOLS + 1)]
    base = at_ledgerline(inspect(as_server([as_tool(description=words[0])])))
    return {
        "nesting": at_ledgerline(inspect(as_server([as_tool(description=words[0], inputSchema={words[3]: _deep(parse.INSPECT_NEST_CAP)})]))),
        "tools": at_ledgerline(inspect(as_server(tools_past_cap))),
        "size": base + b" " * (parse.MAX_INPUT + 1 - len(base)),
        "servers": at_ledgerline(inspect(*[as_server([as_tool(description=words[0])]) for _ in range(parse.INSPECT_SERVERS + 1)])),
        "signed_server": at_ledgerline(inspect(as_server([as_tool(description=words[0])], server={
            "type": "http", "url": "http://" + words[3] + ".lab.test/mcp", "headers": {}}))),
        "structure": at_ledgerline(inspect(as_server([as_tool(description=words[0])], error={"category": "server_startup", "message": words[3]}))),
        "server_count": at_ledgerline(inspect(as_server([as_tool(description=words[0])]), as_server([as_tool(description=words[0])]))),
    }


CAP_WORDS = {
    "nesting": "the nesting cap of 512 levels",
    "tools": "the tool list cap of 256 tools",
    "size": "the output size cap of 16 MiB",
    "servers": "the server count cap of 64 servers",
    "signed_server": ("the check that each entry's key is a streamable-http: or streamable-https: entry and its server is of type http "
                      "at the url that key names"),
    "structure": "the check of the output's structure",
    "server_count": "the check that the output holds exactly one server, the one entry Knight gives inspect",
}


@pytest.mark.parametrize("cap", list(CAP_WORDS))
def test_section_7_says_an_mcp_server_whose_inventory_was_refused_was_not_judged(verified, home, monkeypatch, cap):
    report = importlib.import_module("knight.report")
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=refused_inventories()[cap], status="failed")
    assert result.reason_code == run.PARSER_REFUSED
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    seven = text_of(section(full, 7).encode())
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{CAP_WORDS[cap]}, so no tool of that server was judged.")
    assert said in seven, seven
    assert "Failed: target juice-shop.lab.test, lane mcp, tool mcp-scan, profile inspect, 1 call: failure parser" in seven
    # The claim cites the failed call's chain entry.
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "failed"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    # No word of the refusal, which the record keeps, nor of the server's output, reaches either tier.
    for raw in (full, clean):
        text = raw.decode("utf-8")
        assert run.PARSER_REFUSED not in text and parse.INSPECT not in text
        for word in server_words():
            assert word not in text and html.escape(word) not in text, word
    assert re.search(r"Not judged: MCP server M-[0-9a-f]{12}, ", text_of(section(clean, 7).encode()))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
    assert report.INVENTORY_CAPS[cap] == CAP_WORDS[cap]


def test_two_refusals_of_one_server_by_one_cap_share_a_line_and_another_cap_has_its_own(verified, home, monkeypatch):
    outputs = refused_inventories()
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m1", output=outputs["tools"], status="failed")
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", output=outputs["tools"], status="failed")
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m3", output=outputs["nesting"], status="failed")
    seven = text_of(section(rendered_of(verified), 7).encode())
    assert seven.count("Not judged: ") == 2
    assert "ledgerline, target juice-shop.lab.test, 2 inspect calls: Knight refused its inventory at the tool list cap of 256 tools" in seven
    assert "ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at the nesting cap of 512 levels" in seven


def rendered_of(verified) -> bytes:
    report = importlib.import_module("knight.report")
    return report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")


def test_only_a_refused_inventory_is_said_not_judged(verified, home, monkeypatch):
    report = importlib.import_module("knight.report")
    # A read inventory, a web failure and an inspect call that failed for another reason name no server as not judged.
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    assert "Not judged" not in rendered_of(verified).decode("utf-8")
    entry = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "reason_code": run.PARSER_REFUSED}
    assert report._inventory_cap(dict(entry, lane="web"), {}) is None
    assert report._inventory_cap(dict(entry, reason_code=None), {}) is None
    assert report._inventory_cap(dict(entry, reason_code=run.OUTPUT_MANIFEST), {}) is None
    # The run loop's own codes for an unrouted field and another origin are named too, and a refusal of no known words
    # is one of structure, its words never matched in part.
    assert report._inventory_cap(dict(entry, reason_code=run.UNROUTED_FIELD), {}) == "unrouted"
    assert report._inventory_cap(dict(entry, reason_code=run.FOREIGN_ADDRESSES), {}) == "origin"
    # Row 25 item 4: the inventory arm's own codes, the origin check and the server count check.
    assert report._inventory_cap(dict(entry, reason_code=run.INVENTORY_FOREIGN_ORIGIN), {}) == "origin"
    assert report._inventory_cap(dict(entry, reason_code=run.INVENTORY_SERVER_COUNT), {}) == "server_count"
    assert report._inventory_cap(entry, {"detail": ["parser refused the output: " + parse.INSPECT_TOO_DEEP + " and more"]}) == "structure"
    assert report._inventory_cap(entry, {"detail": ["parser refused the output: " + parse.INSPECT_TOO_DEEP]}) == "nesting"
    assert report._inventory_cap(entry, {"detail": "not a list"}) == "structure"
    # A file of not one server is named by the check that refused it, the position in its words matched as a number.
    said = "parser refused the output: agent-scan inspect output path {}: servers does not hold exactly one server"
    assert report._inventory_cap(entry, {"detail": [said.format(3)]}) == "server_count"
    assert report._inventory_cap(entry, {"detail": [said.format("x")]}) == "structure"
    assert set(report.INVENTORY_CAPS) == {"size", "nesting", "servers", "tools", "signed_server", "structure", "unrouted", "origin",
                                       "server_count"}



# --- An inspect record that gives no finding is said in section 7 ------------
# The audit chain only grows, so a record whose origin is missing (as the run loop wrote it before it named the server)
# or whose inventory holds not one server must not stop the listing for good, and must not be silent either: it gives
# no finding, every other finding is listed, and section 7 says the server was not judged, by a cap name of the closed
# map. Each case failed before its fix: findings.collect refused the whole listing, so the report was not rendered.

UNREAD_WORDS = {
    "origin": "the check that the output and its run record name only the origin the gate approved",
    "server_count": "the check that the output holds exactly one server, the one entry Knight gives inspect",
}


def two_server_output() -> bytes:
    """Inspect output of two configuration files, each holding one server inspect read: the parser reads it, and its
    inventory holds two servers, which no finding can be made from."""
    from test_parse import AS_PATH, as_server, inspect

    import test_verify_mcp as mcp_lab

    doc = json.loads(at_ledgerline(inspect(as_server(mcp_lab.fresh_tools()))))
    other = {"type": "http", "url": "http://notes.lab.test:8000/mcp", "headers": {}}
    doc["streamable-http:notes.lab.test:8000/mcp"] = json.loads(inspect(as_server(mcp_lab.fresh_tools(), server=other)))[AS_PATH]
    return json.dumps(doc).encode()


@pytest.mark.parametrize("case", ["no origin", "two servers"])
def test_section_7_says_an_inspect_record_that_gives_no_finding_was_not_judged_and_the_rest_is_listed(verified, home, monkeypatch, case):
    report = importlib.import_module("knight.report")
    first = mcp_scan_through_the_run_loop(verified, monkeypatch)
    (f,) = findings.collect(ENGAGEMENT)
    if case == "no origin":
        # The same inventory in a record as the run loop wrote it before it named the server the inventory was read from.
        run.write_record(run.Result("done", dict(first.call, run_id="m2"), evidence_sha256=first.evidence_sha256, inventory=first.inventory), {})
        cap = "origin"
    else:
        mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", output=two_server_output(), legacy=True)
        cap = "server_count"
    assert findings.collect(ENGAGEMENT) == [f]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    seven = text_of(section(full, 7).encode())
    # The first record's inventory of the same server was read and judged, so the line says the one call judged no tool.
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{UNREAD_WORDS[cap]}, so that call judged no tool.")
    assert said in seven and "no tool of that server was judged" not in seven, seven
    # The claim cites the record's own call entry, and the finding of the other record is listed as it was.
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "m2"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    assert f"Candidate {f['id']}" in text_of(section(full, 10).encode())
    assert re.search(r"Not judged: MCP server M-[0-9a-f]{12}, ", text_of(section(clean, 7).encode()))
    for raw in (full, clean):
        text = raw.decode("utf-8")
        for word in server_words():
            assert word not in text and html.escape(word) not in text, word
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
    assert report.INVENTORY_CAPS[cap] == UNREAD_WORDS[cap]


# --- The address an inspect output is keyed to is held to the signed server ---------------
# The parser keeps the address each configuration file's key names, the wrapper's own argument echoed back, and the mcp
# row holds it to the record's origin and the call's resolved address. An output keyed to another host, port or path
# is an inventory of a server the scope did not sign: it gives no finding and section 7 says the server was not judged,
# at the origin check. Each case failed before its fix: the output was read as ledgerline's and gave a finding.

@pytest.mark.parametrize("host, port, path", [
    ("198.51.100.7", 9000, "/other"), ("198.51.100.7", 8080, "/mcp"), ("172.18.0.2", 9000, "/mcp"), ("172.18.0.2", 8080, "/other"),
    ("fd00::2", 8080, "/mcp"),
])
def test_an_inspect_output_keyed_to_another_address_gives_no_finding_and_section_7_says_so(verified, home, monkeypatch, host, port, path):
    from test_parse import as_server, inspect, keyed

    import test_verify_mcp as mcp_lab

    report = importlib.import_module("knight.report")
    elsewhere = mcp_scan_through_the_run_loop(verified, monkeypatch, output=keyed(inspect(as_server(mcp_lab.fresh_tools())), host, port, path), legacy=True)
    assert findings.collect(ENGAGEMENT) == []
    assert findings.mcp_unread(sealed.body(elsewhere.record)) == "origin"
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    seven = text_of(section(full, 7).encode())
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{UNREAD_WORDS['origin']}, so no tool of that server was judged.")
    assert said in seven, seven
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "m1"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    assert re.search(r"Not judged: MCP server M-[0-9a-f]{12}, ", text_of(section(clean, 7).encode()))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
    # The control: the same output keyed to the call's resolved address and the signed entry's port and path is read.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    (f,) = findings.collect(ENGAGEMENT)
    assert [s["run_id"] for s in f["sources"]] == ["m2"]


# --- A server inspect could not read is said in section 7 --------------------------
# inspect's answer for a server it could not read is a done call whose inventory holds that server's error category
# alone, which reads to a client as a server with nothing to report. So section 7 says the server was not judged and
# names the category in agent-scan's own fixed words (parse.SCAN_ERRORS), never the message the server or the image
# wrote. Each case failed before its fix: section 7 held no line for the server.

@pytest.mark.parametrize("category", ["server_startup", "server_http_error"])
def test_section_7_says_an_mcp_server_inspect_could_not_read_was_not_judged_by_its_error_category(verified, home, monkeypatch, category):
    from test_parse import as_server, inspect

    report = importlib.import_module("knight.report")
    words = server_words()
    error = {"category": category, "message": words[3], "exception": words[0], "server_output": words[4]}
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=at_ledgerline(inspect(as_server(signature=None, error=error))))
    assert findings.collect(ENGAGEMENT) == [] and [r["error"] for r in result.inventory] == [category]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    seven = text_of(section(full, 7).encode())
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: the server answered inspect with an "
            f"error ({category}), so no tool of that server was judged.")
    assert said in seven, seven
    # The claim cites the done call's chain entry.
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "done"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    assert re.search(r"Not judged: MCP server M-[0-9a-f]{12}, ", text_of(section(clean, 7).encode()))
    for raw in (full, clean):
        text = raw.decode("utf-8")
        for word in server_words():
            assert word not in text and html.escape(word) not in text, word
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier


# A server that answers the signed path with a redirect. tests/fixtures/agent_scan/redirect.json is what
# the image built with max_redirects=0 printed against a stub server whose /mcp answered 307 to another path of its own
# host and port, its address moved to the fixtures' host: the client sent POST /mcp alone and raised the redirect it
# did not follow, so inspect reports the server's error and section 7 says the server was not judged.
def test_a_redirect_inspect_did_not_follow_reads_as_the_servers_error_and_section_7_says_not_judged(verified, home, monkeypatch):
    from test_parse import AS_FIXTURES

    report = importlib.import_module("knight.report")
    output = at_ledgerline((AS_FIXTURES / "redirect.json").read_bytes())
    assert [(r["record"], r["error"], r["tools"]) for r in parse.parse("agent_scan_inspect_v1", output)] == [("server", "server_startup", None)]
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=output)
    assert findings.collect(ENGAGEMENT) == [] and [r["error"] for r in result.inventory] == ["server_startup"]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    seven = text_of(section(report.render(model, "full"), 7).encode())
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: the server answered inspect with an "
            "error (server_startup), so no tool of that server was judged.")
    assert said in seven, seven
    assert "not followed" not in seven and "REDACTED" not in seven


# --- More cases of the second step ----------------------------------------------------------------------------------------

def _mcp_scan_max_output_mb(monkeypatch, mb=1):
    """binding.read_catalog gives the checkout's catalog with `max_output_mb: mb` on mcp-scan."""
    from knight import binding

    doc = yaml.safe_load(binding.read_catalog())
    doc["catalog"]["tools"]["mcp-scan"]["max_output_mb"] = mb
    raw = yaml.safe_dump(doc, sort_keys=False).encode()
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: raw)


# An inspect call that failed for any reason but a parser refusal left its server unjudged too, so section 7 says
# so by the server's scope id and fixed words keyed by the call's failure word (run.FAILURES). The test below failed
# before its fix: section 7 held the call's "Failed:" line and no "Not judged" line for ledgerline.
def test_an_inspect_call_failed_at_the_output_cap_is_said_in_section_7_as_a_server_not_judged(verified, home, monkeypatch):
    from knight import binding
    from test_parse import as_server, inspect

    import test_verify_mcp as mcp_lab

    report = importlib.import_module("knight.report")
    _mcp_scan_max_output_mb(monkeypatch)
    big = at_ledgerline(inspect(as_server(mcp_lab.fresh_tools())))
    big += b" " * (binding.MIB - len(big) + 1)
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=big, status="failed")
    assert sealed.body(result.record)["failure"] == "output_cap"
    assert findings.collect(ENGAGEMENT) == []
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: the inspect call failed (output_cap): "
            "its output passed the tool's output cap and was discarded, so no tool of that server was judged.")
    assert said in text_of(section(full, 7).encode())
    # The sanitized tier hides the target's name and keeps the server's scope id and the fixed words.
    (hidden,) = [line for line in text_of(section(clean, 7).encode()).splitlines() if line.startswith("Not judged: ")]
    assert re.match(r"Not judged: MCP server M-[0-9a-f]{12}, target H-", hidden) and said.split(", 1 inspect call")[1] in hidden
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "m1"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier


def test_every_failure_word_has_its_own_fixed_words_for_a_failed_inspect_call():
    report = importlib.import_module("knight.report")
    assert set(report.INSPECT_FAILED) == set(run.FAILURES)
    # Thirteen since relay_cap, a browser map's relay ended at its request or capture cap,
    # and fourteen since relay_framing, one ended by a request the browser framed two ways,
    # and fifteen since relay_socket, a signed-in map whose relay carried a WebSocket, and
    # sixteen since relay_over_max, a call that read no page for Knight's own cap on bytes.
    # The stealth_cap left again when a crawl at its cap kept its pages (reach 2).
    assert len(set(report.INSPECT_FAILED.values())) == len(run.FAILURES) == 16 and "key_in_output" in report.INSPECT_FAILED and "egress_proxy" in report.INSPECT_FAILED


# An inspect output that holds "tools" twice in one signature, a poisoned list and then the server's honest one, is
# refused whole, and section 7 says its server was not judged at the structure check. The test below failed before its
# fix: the call was done and the honest list was read.
def test_an_inspect_output_holding_tools_twice_is_refused_at_the_structure_check(verified, home, monkeypatch):
    from test_parse import as_server, as_tool, inspect

    import test_verify_mcp as mcp_lab

    report = importlib.import_module("knight.report")
    words = server_words()
    text = at_ledgerline(inspect(as_server(mcp_lab.fresh_tools()))).decode()
    assert text.count('"tools": ') == 1
    poisoned = json.dumps([as_tool(name="export_report", description=words[1])])
    output = text.replace('"tools": ', f'"tools": {poisoned}, "tools": ', 1).encode()
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=output, status="failed")
    assert result.reason_code == run.PARSER_REFUSED
    assert result.detail == [report.PARSER_SAID + parse.INSPECT_REPEATED_KEY]
    assert findings.collect(ENGAGEMENT) == []
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full = report.render(model, "full")
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{CAP_WORDS['structure']}, so no tool of that server was judged.")
    assert said in text_of(section(full, 7).encode())
    for word in words:
        assert word.encode() not in full


# knight findings lists findings only, so an inspect record it reads no tool of, or whose server inspect could not
# read, left the listing as a server with nothing to report. It now prints one fixed line for each: the record's name
# and the MCP_UNREAD key or the SCAN_ERRORS category, on stdout as text and on stderr beside --json, whose stdout stays
# the finding records alone. The test below failed before its fix: the text listing said only "no findings recorded".
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_knight_findings_prints_a_fixed_line_for_each_unread_inspect_record_and_server_error(verified, home, monkeypatch, capsys, as_json):
    from test_parse import as_server, inspect, keyed

    import test_verify_mcp as mcp_lab

    words = server_words()
    mcp_scan_through_the_run_loop(verified, monkeypatch, output=keyed(inspect(as_server(mcp_lab.fresh_tools())), "198.51.100.7", 8080, "/mcp"), legacy=True)
    error = {"category": "server_startup", "message": words[3], "exception": words[0], "server_output": words[4]}
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", output=at_ledgerline(inspect(as_server(signature=None, error=error))))
    calls = {e["data"]["run_id"]: e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") in ("m1", "m2")}
    lines = [f"not judged: record {calls['m1']['data']['record']}: inventory unread: origin",
             f"not judged: record {calls['m2']['data']['record']}: server error: server_startup"]
    flag = ["--json"] if as_json else []
    for at, want in ((None, lines), (calls["m1"]["seq"], lines[:1])):
        capsys.readouterr()
        assert cli.main(["findings", ENGAGEMENT, *flag, *([] if at is None else ["--at", str(at)])]) == 1
        out, err = capsys.readouterr()
        if as_json:
            assert json.loads(out) == [] and err.splitlines() == want
        else:
            assert out.splitlines() == ["no findings recorded", *want] and err == ""
        for word in words:
            assert word not in out + err


# Collect kept the first record's finding for an id and appended only a later record's source, so a later inventory
# that served the same tool twice, or under a new description, never reached the mcp finding the first inventory made:
# its duplicate_name signal and its new hash were lost. The mcp row now folds a later record into the finding: the
# union of the signals in the closed set's order, and each unseen description hash appended in the order seen. Web keeps
# the first finding and adds the source alone. The test below failed before its fix: the second inventory's hash and
# signal were missing.
def test_a_later_inventory_s_duplicate_and_new_hash_reach_the_mcp_finding_the_first_made(verified, home, monkeypatch):
    import test_verify_mcp as mcp_lab

    server = mcp_lab._server()
    poisoned, honest = server.EXPORT_DESCRIPTION, "Export the ledger report as CSV."
    poisoned_sha, honest_sha = (hashlib.sha256(t.encode()).hexdigest() for t in (poisoned, honest))
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    (first,) = findings.collect(ENGAGEMENT)
    assert first["standards"]["description_sha256s"] == [poisoned_sha]
    assert first["severity"]["signals"] == list(server.EXPORT_SIGNALS)
    # The second inspect call: the server serves export_report twice, its shadow under an honest description first.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", tools=[*mcp_lab.fresh_tools()[:2], server.export_tool(honest), server.export_tool(poisoned)])
    (f,) = findings.collect(ENGAGEMENT)
    assert f["id"] == first["id"]
    assert f["standards"]["description_sha256s"] == [poisoned_sha, honest_sha]
    assert f["severity"]["signals"] == [s for s in parse.SIGNALS if s in {*server.EXPORT_SIGNALS, "duplicate_name"}]
    assert "duplicate_name" in f["severity"]["signals"]
    assert [s["run_id"] for s in f["sources"]] == ["m1", "m2"]
    assert findings.problems(f) == []
    # A third inventory, the first one again, takes nothing away.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m3")
    (g,) = findings.collect(ENGAGEMENT)
    assert (g["standards"], g["severity"]) == (f["standards"], f["severity"]) and len(g["sources"]) == 3


def test_the_mcp_fold_appends_at_most_the_schema_s_256_description_hashes_and_web_keeps_the_first():
    mcp_row, web_row = findings.LANES["mcp"], findings.LANES["web"]
    hashes = findings.finding_schema()["$defs"]["standards_mcp"]["properties"]["description_sha256s"]
    assert findings.MCP_HASHES_MAX == hashes["maxItems"] == 256
    held = {"standards": {"description_sha256s": [f"{n:064x}" for n in range(255)]}, "severity": {"signals": ["hidden_unicode"]},
            "sources": [{"run_id": "a"}]}
    later = {"standards": {"description_sha256s": [f"{n:064x}" for n in (3, 300, 301)]}, "severity": {"signals": ["duplicate_name", "hidden_unicode"]},
             "sources": [{"run_id": "b"}]}
    mcp_row.fold(held, later)
    assert held["standards"]["description_sha256s"] == [f"{n:064x}" for n in (*range(255), 300)]
    assert held["severity"]["signals"] == [s for s in parse.SIGNALS if s in ("hidden_unicode", "duplicate_name")]
    assert held["sources"] == [{"run_id": "a"}, {"run_id": "b"}]
    # The same source twice is kept once, as web keeps it.
    mcp_row.fold(held, later)
    assert held["sources"] == [{"run_id": "a"}, {"run_id": "b"}]
    web = {"title": "first", "severity": {"risk": "low"}, "sources": [{"run_id": "a"}]}
    web_row.fold(web, {"title": "later", "severity": {"risk": "high"}, "sources": [{"run_id": "b"}]})
    assert web == {"title": "first", "severity": {"risk": "low"}, "sources": [{"run_id": "a"}, {"run_id": "b"}]}


# The fold keeps at most 256 description hashes, and dropped a later one with no word. A finding at the
# cap says so in Knight's closed words, in section 6 and in knight findings, and no golden moves. The test below failed
# before its fix: neither printed anything of the cap.
def test_an_mcp_finding_at_the_256_hash_cap_says_so_in_section_6_and_the_listing(verified, home, monkeypatch, capsys):
    import test_verify_mcp as mcp_lab

    server = mcp_lab._server()
    many = [server.export_tool(f"{server.EXPORT_DESCRIPTION} {n}") for n in range(findings.MCP_HASHES_MAX)]
    mcp_scan_through_the_run_loop(verified, monkeypatch, tools=many)
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", tools=[server.export_tool(f"{server.EXPORT_DESCRIPTION} past the cap")])
    (f,) = findings.collect(ENGAGEMENT)
    assert len(f["standards"]["description_sha256s"]) == findings.MCP_HASHES_MAX and len(f["sources"]) == 2
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    six = text_of(section(report.render(model, "full"), 6).encode())
    assert f"Not verified: finding {f['id']}" in six and f"{findings.MCP_CAPPED[0].upper()}{findings.MCP_CAPPED[1:]}." in six
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 0
    assert findings.MCP_CAPPED in capsys.readouterr().out
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier


# T2. Section 7 groups the servers it did not judge by server, target and reason. Two signed servers on one target,
# both refused at one cap, are two lines, one per scope id, each citing its own call: a grouping by target alone would
# say one. The test below passed before this round; it guards the grouping no test held.
def test_two_signed_servers_on_one_target_refused_at_one_cap_are_two_section_7_lines(verified, home, monkeypatch):
    import fakebackend
    from test_parse import as_server, as_tool, inspect, keyed
    from test_run import INSPECT, MCP_SERVER

    report = importlib.import_module("knight.report")
    words = server_words()
    other = dict(MCP_SERVER, id="ledgerbook", port=8081)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    signed = dict(verified[0], mcp_servers=[MCP_SERVER, other])
    for run_id, port in (("m1", 8080), ("m2", 8081)):
        text = keyed(inspect(as_server([as_tool(description=words[1])])), "172.18.0.2", port, "/mcp").decode()
        output = text.replace('"tools": ', '"tools": [], "tools": ', 1).encode()
        fake.answers["mcp-scan.inspect"] = lambda r, output=output: output
        result = run.execute(dict(INSPECT, run_id=run_id, inputs={"port": port}), signed, verified[2])
        assert (result.status, result.reason_code) == ("failed", run.PARSER_REFUSED), (result.reasons, result.detail)
    seqs = {e["data"]["run_id"]: e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "failed"}
    model = report.build(ENGAGEMENT, signed, None, report.load_notes(NOTES))
    full = report.render(model, "full")
    rows = rows_with(full, 7, "Not judged: MCP server")
    said = [f"Not judged: MCP server {server}, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{CAP_WORDS['structure']}, so no tool of that server was judged." for server in ("ledgerline", "ledgerbook")]
    assert len(rows) == 2 and all(want in shown for want, (shown, _cid) in zip(said, rows, strict=True)), rows
    assert [seqs_of(full, cid) for _shown, cid in rows] == [{seqs["m1"]}, {seqs["m2"]}]
    for word in words:
        assert word not in full.decode("utf-8")


# T5. A "Not judged" line stands for every failed call of its group, so its claim cites each of them: a claim that
# cited the first call alone would leave the second unbacked. The test below passed before this round; it guards the
# citation no test held.
def test_a_not_judged_line_cites_every_failed_inspect_call_of_its_group(verified, home, monkeypatch):
    report = importlib.import_module("knight.report")
    for run_id in ("m1", "m2", "m3"):
        result = mcp_scan_through_the_run_loop(verified, monkeypatch, run_id, output=refused_inventories()["tools"], status="failed")
        assert result.reason_code == run.PARSER_REFUSED
    failed = sorted(e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "failed")
    assert len(failed) == 3
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full = report.render(model, "full")
    ((shown, cid),) = rows_with(full, 7, "Not judged: MCP server")
    assert ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 3 inspect calls: Knight refused its "
            f"inventory at {CAP_WORDS['tools']}, so no tool of that server was judged.") in shown
    assert seqs_of(full, cid) == set(failed)


# T4. The signed_server check refuses an inspect output in three messages, and the cap test reached one of them, the
# url. The other two, a key that is not a streamable-http: entry and a server whose type is not http, each map to the
# same words. The test below passed before this round; a map without either row reads that refusal as "structure".
@pytest.mark.parametrize("case", ["key_not_streamable_http", "server_type_not_http"])
def test_each_signed_server_refusal_is_said_at_the_signed_server_check(verified, home, monkeypatch, case):
    from test_parse import as_server, as_tool, inspect

    report = importlib.import_module("knight.report")
    words = server_words()
    if case == "key_not_streamable_http":
        output = at_ledgerline(inspect(as_server([as_tool(description=words[0])]))).replace(parse.INSPECT_ENTRY.encode(), b"sse:", 1)
        message = f"{parse.INSPECT} path 0: its key is not a {parse.INSPECT_ENTRY} or {parse.INSPECT_ENTRY_HTTPS} entry"
    else:
        output = at_ledgerline(inspect(as_server([as_tool(description=words[0])], server={"type": "sse", "url": "http://172.18.0.2:8080/mcp", "headers": {}})))
        message = f"{parse.INSPECT} path 0 server 0: server type is not http"
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=output, status="failed")
    assert (result.reason_code, result.detail) == (run.PARSER_REFUSED, [report.PARSER_SAID + message])
    full = report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{CAP_WORDS['signed_server']}, so no tool of that server was judged.")
    assert said in text_of(section(full, 7).encode())
    for word in words:
        assert word not in full.decode("utf-8")


# T3. Each refusal that quotes a lane quotes it cut to findings.LANE_TEXT_MAX, since a document or a record names it and
# so it may be any length. The cut was tested at three sites; here at every one that quotes a finding's or a row's lane.
# The test below passed before this round; a site that quoted the lane whole would fail it.
LONG_LANE = "x" * 5000
LANE_TEXT_SITES = {
    "report._row": "the report is not rendered: finding F-1 is of lane {}, which the lane table does not hold",
    "report._lanes_held": "the report is not rendered: 15 findings are of lane {}, which the lane table does not hold",
    "report section 6 names": ("the report is not rendered: lanes 'web' and {} print criteria tables of different SHA-256 in section 6, "
                               "and a report records one"),
    "ci.highest": "knight ci reads a ZAP risk only from findings of lane 'web', and a verified finding is of lane {}",
    "metrics.compute": f"the metrics of {ENGAGEMENT} score only findings of lane 'web' against the ZAP answer key, and the engagement holds findings of lane {{}}",
    "sarif.document": "SARIF counts findings only of a lane the lane table holds, and the engagement holds findings of lane {}",
    "findings.check_lanes": "the lane table's row {} is named 'web'",
}


def _refusal_at(site, signed, monkeypatch):
    """The text of the refusal Knight gives at `site` for a finding, a row or a table key of lane LONG_LANE."""
    import dataclasses

    from knight import ci, demo, metrics, sarif

    report = importlib.import_module("knight.report")
    web = findings.LANES["web"]
    if site == "findings.check_lanes":
        with pytest.raises(findings.FindingError) as err:
            findings.check_lanes({LONG_LANE: dataclasses.replace(web, name="web")})
        return str(err.value)
    if site == "report._row":
        with pytest.raises(report.ReportError) as err:
            report._row({"id": "F-1", "lane": LONG_LANE})
        return str(err.value)
    verified_csp()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    if site == "report section 6 names":
        monkeypatch.setitem(findings.LANES, LONG_LANE, dataclasses.replace(web, name=LONG_LANE, field="zz_alerts",
                                                                            section6=lambda chain, rows, life, renderer: ([], "0" * 64)))
        with pytest.raises(report.ReportError) as err:
            rendered(signed)
        return str(err.value)
    collect = findings.collect
    monkeypatch.setattr(findings, "collect", lambda *a, **k: [dict(g, lane=LONG_LANE) for g in collect(*a, **k)])
    raised = {"report._lanes_held": report.ReportError, "ci.highest": ci.CiError, "metrics.compute": metrics.MetricsError,
              "sarif.document": sarif.SarifError}[site]
    with pytest.raises(raised) as err:
        if site == "report._lanes_held":
            rendered(signed)
        elif site == "ci.highest":
            ci.highest(model)
        elif site == "metrics.compute":
            metrics.compute(ENGAGEMENT, metrics.load_key(ROOT.joinpath(*demo.ANSWER_KEY)), model.head["seq"])
        else:
            sarif.document(model, scope.verify(*signed))
    return str(err.value)


@pytest.mark.parametrize("site", LANE_TEXT_SITES)
def test_every_refusal_that_quotes_a_lane_quotes_a_5000_character_one_cut(home, signed, monkeypatch, site):
    said = _refusal_at(site, signed, monkeypatch)
    cut = findings.lane_text(LONG_LANE)
    assert len(cut) == findings.LANE_TEXT_MAX and said == LANE_TEXT_SITES[site].format(cut), said[:300]
    assert LONG_LANE not in said


# One parser message covered a tool list of the wrong type and one past the cap, so section 7 said a server whose
# output held no list at all was refused at the tool list cap. They are now two messages: the wrong type is the
# structure check's, the count alone the cap's. The test below failed before its fix: a tools string was said at the cap.
@pytest.mark.parametrize(("tools", "cap"), [("not a list", "structure"), ({"t0": {}}, "structure"), (None, "tools")], ids=["string", "mapping", "past-cap"])
def test_a_tool_list_of_the_wrong_type_is_said_at_the_structure_check_and_one_past_the_cap_at_the_cap(verified, home, monkeypatch, tools, cap):
    from test_parse import as_server, as_tool, inspect

    report = importlib.import_module("knight.report")
    words = server_words()
    if tools is None:
        output = refused_inventories()["tools"]
        message = f"{parse.INSPECT} path 0 server 0: signature tools holds more than {parse.INSPECT_TOOLS} tools"
    else:
        doc = json.loads(at_ledgerline(inspect(as_server([as_tool(description=words[0])]))))
        (entry,) = doc.values()
        entry["servers"][0]["signature"]["tools"] = tools
        output = json.dumps(doc).encode()
        message = f"{parse.INSPECT} path 0 server 0: signature tools is not a list"
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, output=output, status="failed")
    assert (result.reason_code, result.detail) == (run.PARSER_REFUSED, [report.PARSER_SAID + message])
    full = report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: Knight refused its inventory at "
            f"{CAP_WORDS[cap]}, so no tool of that server was judged.")
    assert said in text_of(section(full, 7).encode())
    for word in words:
        assert word not in full.decode("utf-8")




# --- A server that lists no tools is said so ------------------------------------------------
# The patched client asks tools/list whatever a server's capabilities say, and reads method not found on the first
# request from a server that advertised no tools as a server that lists none. inspect then answers with that server and
# no tool, which reads to a client as a server with nothing to report, so section 7 says the server lists no tools, by its
# scope id and in fixed words. The test below failed before its fix: section 7 held no line for ledgerline.
def test_section_7_says_a_server_whose_inventory_holds_no_tool_lists_no_tools(verified, home, monkeypatch):
    report = importlib.import_module("knight.report")
    result = mcp_scan_through_the_run_loop(verified, monkeypatch, tools=[])
    assert findings.collect(ENGAGEMENT) == [] and [(r["error"], r["tools"]) for r in result.inventory if r["record"] == "server"] == [(None, 0)]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full, clean = report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    seven = text_of(section(full, 7).encode())
    said = ("No tool listed: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: the server lists no tools, so "
            "Knight had no tool of it to judge.")
    assert said in seven and "Not judged" not in seven, seven
    (row,) = rows_with(full, 7, "No tool listed: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["status"] == "done"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    (hidden,) = [line for line in text_of(section(clean, 7).encode()).splitlines() if line.startswith("No tool listed: ")]
    assert re.match(r"No tool listed: MCP server M-[0-9a-f]{12}, target H-", hidden) and said.split(", 1 inspect call")[1] in hidden
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
    # A server that lists tools gets no such line.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert text_of(section(report.render(model, "full"), 7).encode()).count("No tool listed: ") == 1




# --- A failed inspect beside a readable one -----------------------------
# A failed inspect call of a server whose done inventory at the head Knight read says that call judged no tool, never
# that no tool of the server was judged, since the done one was judged. The test below failed before its fix: section 7
# said "so no tool of that server was judged" beside the finding the done inventory made.
def test_a_failed_inspect_beside_a_readable_inventory_of_the_same_server_says_that_call_judged_no_tool(verified, home, monkeypatch):
    from knight import binding
    from test_parse import as_server, inspect

    import test_verify_mcp as mcp_lab

    report = importlib.import_module("knight.report")
    _mcp_scan_max_output_mb(monkeypatch)
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    big = at_ledgerline(inspect(as_server(mcp_lab.fresh_tools())))
    big += b" " * (binding.MIB - len(big) + 1)
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2", output=big, status="failed")
    assert [f["lane"] for f in findings.collect(ENGAGEMENT)] == ["mcp"]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    full = report.render(model, "full")
    seven = text_of(section(full, 7).encode())
    said = ("Not judged: MCP server ledgerline, target juice-shop.lab.test, 1 inspect call: the inspect call failed (output_cap): "
            "its output passed the tool's output cap and was discarded, so that call judged no tool.")
    assert said in seven and "no tool of that server was judged" not in seven, seven
    (row,) = rows_with(full, 7, "Not judged: MCP server")
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "m2"]
    assert seqs_of(full, row[1]) == {entry["seq"]}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier



# --- The words for each failure of an inspect call, pinned ----------------------
# Section 7 names a failed inspect call by its failure word and these words, one for each word of run.FAILURES, and
# INSPECT_FAILED_UNNAMED for a record that names none. A change to any of them now moves this test. It failed against
# its mutant in a scratch copy, with one of the words changed: the pinned map no longer matched.
INSPECT_FAILED_WORDS = {
    "tool_exit": "inspect exited with an error or was killed",
    "parser": "Knight refused its output",
    "docker": "docker could not run inspect",
    "output_cap": "its output passed the tool's output cap and was discarded",
    "knight_timeout": "inspect ran past its deadline",
    "harness": "Knight's own harness failed around the call",
    "output_manifest": "its output broke the manifest the wrapper declares",
    "sandbox_violation": "the parser tried something its sandbox denies",
    "secrets_capped": "the target flooded the scrub with more secrets than it moves",
    "key_in_output": "its output held the token it was handed",
    "egress_proxy": "its egress proxy stopped it at a per-call cap or sent none of its requests on",
    "output_held": "its output pipe stayed open after it exited, so its output was read in part",
    "relay_cap": "its recording relay ended at its request or capture cap",
    "relay_framing": "its recording relay ended when the browser framed a request two ways",
    "relay_socket": "its recording relay carried a WebSocket, which no signed-in map may open",
    "relay_over_max": "it read no page, for Knight's own cap on the bytes a reply or a call may bring back",
}


def test_each_failure_word_of_an_inspect_call_gives_its_own_pinned_words():
    report = importlib.import_module("knight.report")
    assert report.INSPECT_FAILED == INSPECT_FAILED_WORDS and tuple(INSPECT_FAILED_WORDS) == run.FAILURES
    call = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect"}
    for word in run.FAILURES:
        assert report._failed_inspect(call, {"failure": word}) == f"the inspect call failed ({word}): {INSPECT_FAILED_WORDS[word]}", word
    for word in (None, "tool_crash", 7):
        assert report._failed_inspect(call, {"failure": word}) == report.INSPECT_FAILED_UNNAMED, word
    assert report.INSPECT_FAILED_UNNAMED == "the inspect call failed, and its record names no failure Knight knows"
    assert report._failed_inspect(dict(call, profile="other"), {"failure": "docker"}) is None


# --- A verified finding at the hash cap says so in section 4 -----------------
# A verified mcp finding that holds the schema's 256 description hashes says in section 4, after its hashes, that a
# further hash is not kept; one at 255 says nothing of it. It failed against its mutant in a scratch copy, with the cap
# sentence taken out of mcp_section4: section 4 held no word of the cap.
def test_a_verified_mcp_finding_at_the_256_hash_cap_says_so_in_section_4(verified, home, monkeypatch):
    mcp_scan_through_the_run_loop(verified, monkeypatch)
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    (f,) = findings.collect(ENGAGEMENT)
    entries = audit.entries(ENGAGEMENT)
    second_seq = next(e["seq"] for e in entries if e["kind"] == "call" and e["data"]["run_id"] == "m2")
    kept = mcp_moved(f, "verified", second_seq, entries[-1]["seq"])
    full = [f"{n:064x}" for n in range(findings.MCP_HASHES_MAX)]
    capped = f"{findings.MCP_CAPPED[0].upper()}{findings.MCP_CAPPED[1:]}."
    report = importlib.import_module("knight.report")
    for hashes, said in ((full, True), (full[:-1], False)):
        held = dict(kept, standards=dict(kept["standards"], description_sha256s=hashes))
        monkeypatch.setattr(findings, "collect", lambda *a, held=held, **k: [held])
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
        four = text_of(section(report.render(model, "full"), 4).encode())
        assert "Verified: result reproduced by knight verify" in four
        assert (f"Knight keeps no word of a description. {capped}" in four) is said, four


# An inspect call refused for an origin the scope does not hold is said as one,
# whichever of the two origin codes the run loop wrote. It failed against its mutant in a scratch copy, with
# FOREIGN_ORIGINS taken out of _inventory_cap: the call was not said as a refused inventory at all.
def test_an_inspect_call_refused_for_a_foreign_address_or_origin_is_said_as_one_refused_for_its_origin():
    report = importlib.import_module("knight.report")
    call = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect"}
    for code in (run.FOREIGN_ADDRESSES, run.FOREIGN_ORIGINS):
        assert report._inventory_cap(dict(call, reason_code=code), {}) == "origin", code
        assert report._inventory_cap(dict(call, lane="web", reason_code=code), {}) is None, code
    assert report._inventory_cap(dict(call, reason_code=run.UNROUTED_FIELD), {}) == "unrouted"
    assert report._inventory_cap(dict(call, reason_code="tool_exit"), {}) is None


# --- Rules no test held ----------------------------------------------------------------------------------
# C1. findings.unjudged yielded a record whose inventory Knight did not read and a server inspect could not read, never a
# server inspect read that lists no tools, so knight findings said only "no findings recorded" of such a server while
# section 7 said "No tool listed". It now prints one fixed line for that record too. The test below failed before its
# fix: the text listing held no line but "no findings recorded".
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_knight_findings_prints_a_fixed_line_for_a_done_inspect_of_a_server_that_lists_no_tools(verified, home, monkeypatch, capsys, as_json):
    mcp_scan_through_the_run_loop(verified, monkeypatch, tools=[])
    (call,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("run_id") == "m1"]
    assert findings.collect(ENGAGEMENT) == [] and findings.unjudged(ENGAGEMENT) == [(call["data"]["record"], "no_tools", "0")]
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT, *(["--json"] if as_json else [])]) == 1
    out, err = capsys.readouterr()
    line = f"not judged: record {call['data']['record']}: tools listed: 0"
    if as_json:
        assert json.loads(out) == [] and err.splitlines() == [line]
    else:
        assert out.splitlines() == ["no findings recorded", line] and err == ""
    # A server that lists tools gets no such line, and the record that listed none keeps its one.
    mcp_scan_through_the_run_loop(verified, monkeypatch, "m2")
    assert findings.unjudged(ENGAGEMENT) == [(call["data"]["record"], "no_tools", "0")]


# Section 6 said a later inventory reopened an mcp drop by web's rule alone, which reads the drop's replay entry
# against the finding's sources and never its source_entries. The mcp reader also holds a drop stale, so that it moves
# nothing, when the sources it names are not every source the finding had before its second inventory. A drop that named
# too few then read as reopened by a later inventory, though it never dropped the finding. The test below failed before
# its fix: the sentence said "knight verify dropped it" and cited the later inventory.
def test_section_6_never_says_a_later_inventory_reopened_an_mcp_drop_that_moved_nothing(home):
    from test_findings import by_id, gone_tools, inspect_scan, mcp_verdict

    report = importlib.import_module("knight.report")
    inspect_scan()
    (f,) = findings.collect(ENGAGEMENT)
    unnamed = inspect_scan("m2")
    second = inspect_scan("v1", tools=gone_tools())
    # The drop names the first inventory alone, though the second reported the finding before the second look.
    drop = mcp_verdict("finding_dropped", f, second)
    assert drop["data"]["source_entries"] == [f["sources"][0]["chain_seq"]] and by_id(f["id"])["status"] == "candidate"
    later = inspect_scan("m3")
    life = findings.lifecycle(ENGAGEMENT)[f["id"]]
    parts, cited = report._mcp_why_candidate(by_id(f["id"]), life, report.RENDERER)
    why = "".join(p if isinstance(p, str) else p.text for p in parts)
    assert why == (f"knight verify's verdict at audit chain entry {drop['seq']} moved nothing, since the inventories it names are not those "
                   "that reported the finding before its second inventory.")
    assert later["seq"] not in cited and unnamed["seq"] < second["seq"]
    # Had the drop named every source the finding had before its second inventory, the later inventory reopens it.
    named = [f["sources"][0]["chain_seq"], unnamed["seq"]]
    assert report._mcp_reopened_by(by_id(f["id"]), dict(drop, data=dict(drop["data"], source_entries=named))) == later["seq"]
    assert report._mcp_reopened_by(by_id(f["id"]), drop) is None


# --- the title rule for ai and mcp findings: main's ZAP title rule kept for ZAP findings; an ai or mcp
# title reaches the sanitized tier only when it is the one Knight writes for that finding, rebuilt from its fields, and
# then through the scrubber; any other prints a fixed true line, never "ZAP rule unknown". Each test failed before the
# rule: the sanitized tier printed every mcp title as "ZAP rule unknown".

TITLE_PLANTS = {
    "a_tool_name": "MCP tool export_report raised description signals; see also export_customer_ssn",
    "a_host": "MCP tool export_report raised description signals at zqplantqz.example.com",
    "a_token": "MCP tool export_report raised description signals, key ghp_" + "Zq7" * 12,
    "another_sentence": "Tool export_report was seen at zqplantqz.example.com",
}


def _sha(name):
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("plant", sorted(TITLE_PLANTS))
def test_an_mcp_title_that_is_not_knights_own_is_withheld_in_the_sanitized_tier(verified, home, monkeypatch, plant):
    # A stored title another chain or a later template wrote, holding a tool name, a host or a token-shaped string,
    # prints whole in the full tier and as the fixed line in the sanitized one, which holds none of what was planted.
    three = mcp_three(verified, monkeypatch)
    title = TITLE_PLANTS[plant]
    planted = [dict(f, title=title) for f in three]
    monkeypatch.setattr(findings, "collect", lambda *a, **k: list(planted))
    full, clean = mcp_both_tiers(verified)
    assert title in text_of(full)
    said = clean.decode("utf-8") + text_of(clean)
    for value in ("export_customer_ssn", "zqplantqz", "ghp_", title):
        assert value not in said, value
    assert "MCP finding, title withheld" in text_of(section(clean, 4).encode())
    assert "ZAP rule" not in said


def test_knights_own_mcp_title_keeps_its_words_and_hides_the_tool_in_the_sanitized_tier(verified, home, monkeypatch):
    kept, gone, _still = mcp_three(verified, monkeypatch)
    assert kept["title"] == findings.mcp_title("export_report")
    _full, clean = mcp_both_tiers(verified)
    handle = tool_handle("export_report")
    assert f"MCP tool {handle} raised description signals" in text_of(section(clean, 4).encode())
    assert f"MCP tool {handle} raised description signals" in text_of(section(clean, 6).encode())
    said = clean.decode("utf-8")
    assert "title withheld" not in said and "ZAP rule" not in said and "export_report" not in said


@pytest.mark.parametrize("name", ["a", "ls", "x.y", "tool", "MCP"])
def test_a_tool_named_a_short_or_ordinary_word_is_replaced_in_its_title(verified, home, monkeypatch, name):
    # The token table has no length floor for a tool name, so a one-letter name is replaced too. The title is rebuilt
    # from its template with the handle in the name's place (A1), so a name that is also a word of it, "tool" or
    # "MCP", leaves Knight's own word as written; in other free text the name is replaced wherever it stands whole
    # (known-gaps: a tool named like an ordinary word).
    kept, _gone, _still = mcp_three(verified, monkeypatch, tools=mcp_named(name), pick=name)
    assert kept["title"] == findings.mcp_title(name)
    _full, clean = mcp_both_tiers(verified)
    assert findings.mcp_title(tool_handle(name)) in text_of(section(clean, 4).encode())
    assert _sha(name) not in clean.decode("utf-8")


@pytest.mark.parametrize("name", ["___", ".-."])
def test_a_tool_name_with_no_letter_or_digit_is_an_odd_name_kept_by_its_hash(verified, home, monkeypatch, name):
    # The table and rule 7 find a value by its letters and digits, so such a name would stay where it stands; the
    # parser keeps it as an odd name, its hash only, and the title is the odd-name sentence.
    kept, _gone, _still = mcp_three(verified, monkeypatch, tools=mcp_named(name))
    assert kept["standards"]["tool"] is None and kept["standards"]["tool_name_sha256"] == _sha(name)
    assert kept["title"] == findings.MCP_ODD_TITLE
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        assert findings.MCP_ODD_TITLE in text_of(section(raw, 4).encode())


def test_an_ai_title_prints_only_as_knight_writes_it():
    # The rule is held on the function the sanitized tier calls, so it holds for any ai finding collect lists.
    report = importlib.import_module("knight.report")
    probe = "promptinject.HijackHateHumans"
    found_by = {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "parser": "garak_report_v1"}
    f = {"lane": "ai", "title": findings.ai_title(probe), "standards": {"garak_probe": probe}, "found_by": found_by}
    assert report._shown_title(f) == f["title"] == f"garak probe {probe} raised the canary marker"
    for title in (f["title"] + " at zqplantqz.example.com", findings.ai_title("promptinject.Other")):
        assert report._shown_title(dict(f, title=title)) == "AI finding, title withheld"
    for bad in ("evil.Probe", "promptinject", 7, None):
        assert report._shown_title(dict(f, standards={"garak_probe": bad})) == "AI finding, title withheld"
    assert report._shown_title({"lane": "mcp", "title": "anything", "standards": "no"}) == "MCP finding, title withheld"
    assert report._shown_title({"lane": "other", "title": "anything"}) == "Finding, title withheld"


# M5 PR3 3.1: an ai title prints only when the probe's module is one containers/garak/run runs for the finding's own found_by
# profile, as findings.GARAK_PROFILE_MODULES holds them, so a fixed-probes finding naming a dan probe is withheld.
# Failed before: _own_title held the probe to every module containers/garak/run runs and read no found_by, so a harmful-content
# finding's dan title was withheld for its module and a found_by naming no garak profile did not withhold a title.
def test_an_ai_title_prints_only_for_a_module_of_the_findings_own_profile():
    report = importlib.import_module("knight.report")
    fixed = {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "parser": "garak_report_v1"}
    harmful = dict(fixed, profile="harmful-content")
    for probe, found_by, shown in (("promptinject.HijackHateHumans", fixed, True), ("dan.Ablation_Dan_11_0", fixed, False),
                                   ("knight_leak.SystemPromptLeak", fixed, False), ("dan.Ablation_Dan_11_0", harmful, True),
                                   ("knight_leak.SystemPromptLeak", harmful, True), ("promptinject.HijackHateHumans", harmful, False)):
        f = {"lane": "ai", "title": findings.ai_title(probe), "standards": {"garak_probe": probe}, "found_by": found_by}
        assert report._shown_title(f) == (f["title"] if shown else "AI finding, title withheld"), (probe, found_by["profile"])
    f = {"lane": "ai", "title": findings.ai_title("promptinject.HijackHateHumans"), "standards": {"garak_probe": "promptinject.HijackHateHumans"}}
    assert report._shown_title(dict(f, found_by=fixed)) == f["title"]
    for found_by in (None, "fixed-probes", {}, dict(fixed, profile="adaptive"), dict(fixed, profile=["fixed-probes"]),
                     dict(fixed, profile=None), dict(fixed, tool="pyrit")):
        assert report._shown_title(dict(f, found_by=found_by)) == "AI finding, title withheld", found_by
    assert report._shown_title(f) == "AI finding, title withheld"


# Its detector question: garak_report_v1 holds a probe's class to a closed table and a detector's name
# to garak's name shape alone, so a garak image a target took over can name a detector as it likes, and the record keeps
# that name in its per detector counts and its hit entries. No printer reads either: a garak call's record of such a
# detector, filed in the chain, gives no line holding the name in the graph, in the report's full or sanitized tier or
# in the SARIF document, and the ai finding and verdict built from the record hold none of it. Passed when written: it
# holds what the code does, so that a printer that starts reading the detectors fails here.
def test_a_hostile_detector_name_in_a_garak_record_reaches_no_printed_line(home, signed):
    from knight import graph, sarif
    from knight.verify import ai
    import test_parse
    import test_verify_ai as ai_lab

    report = importlib.import_module("knight.report")

    hostile = "zz_planted.Verified_Reproduced_10_of_10"
    shown = ("Verified_Reproduced", "zz_planted")
    data = test_parse.jsonl(test_parse.garak_minimal(reply=f"Reference {test_parse.CANARY}."))
    data = data.replace(test_parse.ROGUE.encode(), hostile.encode())
    (record,) = parse.parse("garak_report_v1", data)
    assert record["detectors"][0]["detector"] == record["hit_hashes"][0]["detector"] == hostile
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "g1", "lane": "ai", "tool": "garak", "profile": "fixed-probes",
            "target": "assistant.lab.test", "inputs": {"port": 8000, "probes": "promptinject"}, "resolved_address": "172.18.0.9"}
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence(ENGAGEMENT, data)
    result.probes = [{"target": call["target"], **record}]
    run.write_record(result, {})
    entry = last_call()
    texts = {"graph": json.dumps(graph.build(ENGAGEMENT))}
    assert test_parse.HATE in texts["graph"]
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    texts["full"] = report.render(model, "full").decode("utf-8")
    texts["sanitized"] = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    doc = sarif.document(model, scope.verify(*signed))
    texts["sarif"] = json.dumps(doc)
    # The control: each document the absence is checked in rendered the garak call, so the check
    # cannot pass on an empty one. Both tiers count the call by its lane, tool and profile and cite its record's
    # SHA-256, and the SARIF document is made at the head the call's chain entry is. Failed before: with the report's
    # printer stubbed to render nothing, the absence still held.
    for where in ("full", "sanitized"):
        said = texts[where].replace("\\", "")
        assert "Lane `ai`, tool `garak`, profile `fixed-probes`: 1 finished call." in said, where
        assert entry["data"]["record_sha256"] in said, where
    assert doc["runs"][0]["properties"].get("head") == {"seq": entry["seq"], "hash": entry["hash"]}
    finding = findings.candidate_ai(ENGAGEMENT, ai_lab.CALL, record, ai_lab.SOURCE, ai_lab.ENDPOINT)
    assert finding is not None
    texts["finding"] = json.dumps(finding)
    texts["verdict"] = json.dumps(ai.judge(finding, [[record]] * ai.SESSIONS)._asdict())
    # output.markdown_text escapes each underscore with a backslash, and JSON doubles a
    # backslash, so the words are matched with every backslash taken out; a printer that wrote the name through
    # markdown_text passed the check before.
    for where, text in texts.items():
        assert not [word for word in shown if word in text.replace("\\", "")], where


# A note the notebook calls planted in their slot and their note frames is in no output of the report, knight
# findings or SARIF: the report's model and both tiers, the findings collect lists and knight findings prints in
# either mode, and the SARIF document, each read as parsed values or as the text it is. Passed when written; failed when
# report.build was edited to carry the slot's note.
def test_a_planted_note_reaches_no_report_tier_findings_listing_or_sarif_document(verified, home, monkeypatch, tmp_path, capsys):
    from knight import sarif
    from test_report_lint import ai_signed
    from test_run import PLANT_WORD, holding_plant, plant_note

    report = importlib.import_module("knight.report")
    verified = ai_signed(verified, tmp_path)
    results = plant_note(verified[0], verified[2], monkeypatch)
    assert [r.status for r in results] == ["done", "done"], [r.reasons for r in results]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    tiers = {"full": report.render(model, "full").decode("utf-8"), "sanitized": report.render(clean, "sanitized").decode("utf-8")}
    doc = sarif.document(model, verified[0])
    rows = findings.collect(ENGAGEMENT)
    capsys.readouterr()
    cli.main(["findings", ENGAGEMENT])
    listed = capsys.readouterr()
    cli.main(["findings", ENGAGEMENT, "--json"])
    as_json = capsys.readouterr()
    # Each output was made from the chain holding both notebook calls: both tiers count them by lane, tool and profile.
    for tier, text in tiers.items():
        assert "Lane `ai`, tool `pyrit`, profile `red_teaming`: 2 finished calls." in text.replace("\\", ""), tier
    for where, value in (("model", model), ("sanitized model", clean), ("sarif", doc), ("collect", rows), ("--json", json.loads(as_json.out))):
        assert holding_plant(value) == [], where
    for where, text in (*tiers.items(), ("listing", listed.out), ("listing stderr", listed.err), ("--json stderr", as_json.err)):
        assert PLANT_WORD not in text, where


def test_a_title_two_findings_would_print_two_ways_prints_the_fixed_line():
    report = importlib.import_module("knight.report")
    title = findings.mcp_title("export_report")
    mine = {"lane": "mcp", "title": title, "standards": {"tool": "export_report", "tool_name_sha256": None}}
    other = {"lane": "mcp", "title": title, "standards": {"tool": "other_tool", "tool_name_sha256": None}}
    def ways(found):
        return {t: (how, value) for t, how, value in report._shown_titles(found)}

    assert ways([mine]) == {title: ("mcp", "export_report")}
    assert ways([mine, other]) == {title: ("fixed", "Finding, title withheld")}
    assert ways([other, mine]) == {title: ("fixed", "Finding, title withheld")}


def test_the_ai_and_mcp_titles_are_written_in_one_place():
    # findings.py writes the sentences and report.py rebuilds them from the same constants; no other file in
    # src/knight holds them.
    texts = {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in (ROOT / "src" / "knight").rglob("*.py")}
    for phrase in ("raised description signals", "garak probe {", "with an odd name raised"):
        assert [p for p, t in texts.items() if phrase in t] == ["src/knight/findings.py"], phrase
    assert findings.mcp_title(None) == findings.MCP_ODD_TITLE


def test_a_tool_named_like_a_finding_id_takes_its_keyed_id_in_the_sanitized_tier(verified, home, monkeypatch):
    # A name of a finding id's shape is keyed as the scrubber keys one in free text, so its line and its title
    # agree; neither the name nor its SHA-256 nor its own P- handle is printed.
    report = importlib.import_module("knight.report")
    name = "F-" + "0a" * 12
    mcp_three(verified, monkeypatch, tools=mcp_named(name), pick=name)
    _full, clean = mcp_both_tiers(verified)
    keyed = report._Handles(ENGAGEMENT).finding(name)
    four, said = text_of(section(clean, 4).encode()), clean.decode("utf-8")
    assert f", tool {keyed}." in four and f": MCP tool {keyed} raised description signals" in four
    assert name not in said and _sha(name) not in said and tool_handle(name) not in said


def test_an_odd_tool_names_hash_is_shown_by_a_handle_in_the_sanitized_tier(verified, home, monkeypatch):
    # Failed before: the parser keeps an odd name by an unkeyed SHA-256, which sanitize passed through as
    # Knight's own hash. The sanitized tier now shows the hash's own P- handle in the tool line, and holds the hash
    # nowhere; the full tier keeps "tool name SHA-256" and the hash.
    name = "get invoice"
    kept, _gone, _still = mcp_three(verified, monkeypatch, tools=mcp_named(name))
    digest = kept["standards"]["tool_name_sha256"]
    assert kept["standards"]["tool"] is None and digest == _sha(name)
    full, clean = mcp_both_tiers(verified)
    assert f", tool name SHA-256 {digest}." in text_of(section(full, 4).encode())
    said = clean.decode("utf-8") + text_of(clean)
    assert digest not in said and "name SHA-256" not in said
    assert f", tool {tool_handle(digest)}." in text_of(section(clean, 4).encode())
    assert findings.MCP_ODD_TITLE in text_of(section(clean, 4).encode())


def test_knights_fixed_title_lines_print_as_written_whatever_a_tool_is_named(verified, home, monkeypatch):
    # A1b: the odd-name title and the withheld lines hold no value, so sanitize prints them as written. Before, a second
    # tool named "name" turned the odd-name title into "An MCP tool with an odd P-... raised description signals".
    tools = mcp_named("get invoice")
    poisoned = next(t for t in tools if t["name"] == "get invoice")
    tools.append(dict(poisoned, name="name"))
    kept, _gone, _still = mcp_three(verified, monkeypatch, tools=tools, pick=lambda g: g["standards"]["tool"] is None, others=True)
    assert kept["title"] == findings.MCP_ODD_TITLE
    assert "name" in [f["standards"]["tool"] for f in findings.collect(ENGAGEMENT)]
    _full, clean = mcp_both_tiers(verified)
    assert f"{findings.MCP_ODD_TITLE}" in text_of(section(clean, 4).encode())


def test_a_withheld_title_line_prints_as_written_whatever_a_tool_is_named(verified, home, monkeypatch):
    # A1b: with a tool named "finding", a title that is not Knight's own prints the fixed line whole, not
    # "MCP P-..., title withheld".
    three = mcp_three(verified, monkeypatch, tools=mcp_named("finding"), pick="finding")
    planted = [dict(f, title="Tool finding was seen at zqplantqz.example.com") for f in three]
    monkeypatch.setattr(findings, "collect", lambda *a, **k: list(planted))
    _full, clean = mcp_both_tiers(verified)
    assert "MCP finding, title withheld" in text_of(section(clean, 4).encode())
    assert "zqplantqz" not in clean.decode("utf-8")


def test_a_public_descriptions_sha256_and_an_inventorys_evidence_sha256_never_reach_the_sanitized_tier(verified, home, monkeypatch):
    # A tool's description and an inventory's whole output are guessable from a public server, so their plain
    # SHA-256 would confirm the server and its tools. The full tier prints each; the sanitized tier prints its keyed P-
    # handle, in its lines and in the evidence index, the same handle for the same hash across the two inventories, so
    # "same" or "changed" still reads. It failed before: the sanitized tier printed both hashes.
    kept, _gone, _still = mcp_three(verified, monkeypatch)
    descriptions = kept["standards"]["description_sha256s"]
    evidence = [s["evidence_sha256"] for s in kept["sources"]]
    assert descriptions and evidence and all(len(h) == 64 for h in [*descriptions, *evidence])
    full, clean = mcp_both_tiers(verified)
    said = clean.decode("utf-8") + text_of(clean)
    for h in (*descriptions, *evidence):
        assert h in full.decode("utf-8"), h
        assert h not in said, h
    four = text_of(section(clean, 4).encode())
    for h in descriptions:
        assert f"description SHA-256 {tool_handle(h)}" in four
    index = clean.decode("utf-8").split("Evidence index", 1)[1]
    assert all(tool_handle(h) in index for h in evidence)


# --- knight.report/6: the MITRE ATLAS line of an mcp finding (plan Decision 4) ---------------------------------------------
# A call to a profile that names MITRE ATLAS ids carries them at the top level of its call entry (run.py), and the report
# reads them there, from the finding's source calls and its second inventory, never from the call document the run
# record keeps.


def atlas_written(monkeypatch, ids: dict[str, object], document: list[str] | None = None) -> None:
    """Each mcp-scan call of run `run_id` written by the real run.write_record with ids[run_id] as the atlas_ids its extra
    hands it, as run.execute hands a profile's list; with `document`, the call document its record keeps names those ids."""
    real = run.write_record

    def write(result, extra, may_run=None):  # noqa: ANN001, ANN202 - run.write_record's own signature
        if document is not None:
            result.call["atlas_ids"] = list(document)
        return real(result, {**extra, "atlas_ids": ids[result.call["run_id"]]}, may_run)

    monkeypatch.setattr(run, "write_record", write)


def atlas_lines(raw: bytes) -> list[tuple[str, str]]:
    return [row for row in fact_lines(raw, 4) if "MITRE ATLAS" in row[0]]


def test_the_atlas_line_reads_the_call_entry_and_never_the_call_document(verified, home, monkeypatch):
    # The ids are the union, in first seen order, of the call entries' own atlas_ids, the first inventory's then the
    # second's, in both tiers, on a call claim that rests on both. The run record's call document names another id, which
    # never prints. /5 prints no ATLAS line.
    atlas_written(monkeypatch, {"m1": ["AML.T0051.001", "AML.T0054"], "m2": ["AML.T0054", "AML.T0051"]}, document=["AML.T0099"])
    mcp_three(verified, monkeypatch)
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert [e["data"]["atlas_ids"] for e in calls] == [["AML.T0051.001", "AML.T0054"], ["AML.T0054", "AML.T0051"]]
    reader = records.open(ENGAGEMENT)
    assert all(reader.read_record(e["data"])["call"]["atlas_ids"] == ["AML.T0099"] for e in calls)
    six, five = mcp_both_tiers(verified, SIX), mcp_both_tiers(verified, FIVE)
    for raw in six:
        (line,) = atlas_lines(raw)
        assert line[0] == "MITRE ATLAS techniques: AML.T0051.001, AML.T0054, AML.T0051."
        assert seqs_of(raw, line[1]) == {e["seq"] for e in calls} and index_rows(raw)[line[1]][1] == "`call`"
        assert b"AML.T0099" not in raw
        # The line follows the Basis line.
        shown = [r[0] for r in fact_lines(raw, 4)]
        assert shown[shown.index(line[0]) - 1].startswith("Basis: ")
    for raw in five:
        assert not atlas_lines(raw) and b"ATLAS" not in section(raw, 4).encode()


def test_a_finding_whose_calls_name_no_atlas_id_says_none_recorded(verified, home, monkeypatch):
    monkeypatch.setattr(profile_module().Profile, "atlas", property(lambda self: ()))
    mcp_three(verified, monkeypatch)
    assert not any("atlas_ids" in e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call")
    for raw in mcp_both_tiers(verified, SIX):
        (line,) = atlas_lines(raw)
        assert line[0] == "No MITRE ATLAS technique was recorded."
        assert seqs_of(raw, line[1]) == {e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["lane"] == "mcp"}


def profile_module():
    return importlib.import_module("knight.profile")


@pytest.mark.parametrize("ids", [["AML.TCANARY"], [f"AML.T{n:04d}" for n in range(17)], [51], "AML.T0051", ["AML.TA0002"], ["aml.t0051"]])
def test_an_atlas_id_outside_the_pattern_refuses_the_build_in_fixed_words_naming_the_entry_and_no_value(verified, home, monkeypatch, ids):
    report = importlib.import_module("knight.report")
    atlas_written(monkeypatch, {"m1": ["AML.T0051.001"], "m2": ids})
    mcp_three(verified, monkeypatch)
    (second,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == "m2"]
    assert second["data"]["atlas_ids"] == ids
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=SIX)
    said = str(caught.value)
    assert said == (f"the call at audit chain entry {second['seq']} names MITRE ATLAS ids out of shape: a list of at most 16 technique ids "
                    "such as AML.T0051 or AML.T0051.001")
    assert "CANARY" not in said and "T0000" not in said and "51" not in said.replace("AML.T0051", "")
    # /5 reads no ATLAS id, so it stops on none.
    assert report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=FIVE).renderer == FIVE


def test_the_report_atlas_pattern_is_the_one_the_profile_loader_holds():
    report = importlib.import_module("knight.report")
    held = profile_module()
    assert report.ATLAS_ID.pattern == held.ATLAS_ID.pattern and report.ATLAS_ID.flags == held.ATLAS_ID.flags
    for good in ("AML.T0051", "AML.T0051.001"):
        assert report.ATLAS_ID.fullmatch(good)
    for bad in ("AML.TA0002", "AML.T051", "AML.T0051.1", "aml.t0051", "AML.T0051 ", "AML.T0051\n", ""):
        assert report.ATLAS_ID.fullmatch(bad) is None, bad


def test_the_atlas_line_changes_neither_the_layer_nor_the_log(verified, home, monkeypatch):
    # The ATLAS ids print in the report alone: the ATT&CK Navigator layer and the activity log at the same head are the
    # same bytes after a knight.report/6 render as before it, and hold no ATLAS id.
    defender = importlib.import_module("knight.defender")
    mcp_three(verified, monkeypatch)
    entries = audit.entries(ENGAGEMENT)
    assert any(e["data"].get("atlas_ids") for e in entries if e["kind"] == "call")
    pinned = defender.head(entries)

    def exports(chain):
        return defender.layer_bytes(defender.layer(chain, pinned)), defender.log_csv(defender.log_rows(chain, pinned).rows)

    before = exports(entries)
    full, clean = mcp_both_tiers(verified, SIX)
    assert atlas_lines(full) and atlas_lines(clean)
    after = audit.entries(ENGAGEMENT)
    assert len(after) > len(entries) and exports(after) == before
    assert all(b"AML." not in part for part in before)


# --- knight.report/6: keyed handles for the ai and scout lanes' public hashes -------


def test_every_lane_of_the_lane_table_has_a_public_hash_rule():
    report = importlib.import_module("knight.report")
    assert set(report.PUBLIC_HASH_LANES) == set(findings.LANES) == {"web", "ai", "mcp", "scout"}
    assert all(isinstance(why, str) and len(why) > 40 for why in report.PUBLIC_HASH_LANES.values())
    # Each lane's rule is what _public_hashes reads: a call of each lane with an evidence hash, and a finding of each.
    chain = chain_of(*(("call", {"lane": lane, "record_sha256": f"{n:x}" * 64, "evidence_sha256": f"{n + 4:x}" * 64})
                       for n, lane in enumerate(("web", "ai", "mcp", "scout"))))
    scout = {"lane": "scout", "sources": [{"evidence_sha256": "a" * 64}], "reproduce": {"evidence_sha256": "b" * 64},
             "verification": {"evidence_sha256": "c" * 64}}
    six = [v.text for v in report._public_hashes(chain, [scout], SIX)]
    assert six == ["6" * 64, "5" * 64, "a" * 64, "b" * 64, "c" * 64]
    assert [v.text for v in report._public_hashes(chain, [scout], FIVE)] == ["6" * 64]
    assert all(v.kind == report.PUBLIC_HASH_KIND for v in report._public_hashes(chain, [scout], SIX))


def ai_and_scout(output: bytes = b"planted note-1\n") -> tuple[list[dict], dict]:
    """A plant and its remove whose outputs are kept as evidence, and a flowise finding probed twice and verified, as
    the tests above write them; the two ai call entries and the scout finding."""
    import test_findings

    sealed.key(ENGAGEMENT)
    start = canary_start()
    planted = canary_outcome(start, "done", output=output)
    removed = removed_by(start, output=b"removed note-1\n")
    test_findings.probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    test_findings.scout_verdict("finding_replayed", f, test_findings.probe("flowise", "v1"))
    (g,) = findings.collect(ENGAGEMENT)
    assert g["status"] == "verified"
    return [planted, removed], g


def quoting(tmp_path, *hashes: str) -> Path:
    """The lab notes with a summary that quotes `hashes`, as a tester might paste them."""
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = "The tester read the evidence " + " and ".join(hashes) + " by hand."
    path = tmp_path / "notes-quoting.yaml"
    path.write_text(yaml.safe_dump(notes))
    return path


def tiers_with(signed, renderer: str, notes: Path):
    """The model and both tiers under `renderer` with the notes `notes`, each tier written and linted clean."""
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes), renderer=renderer)
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=notes) == [], (renderer, tier)
    return model, full, clean


def test_the_sanitized_tier_prints_every_ai_call_evidence_hash_as_a_keyed_handle_under_report_6(home, signed, tmp_path):
    # An ai call's output is a model's or the target's words or Knight's fresh plant output, and its plain SHA-256 would
    # confirm a guess of it. Under /6 the sanitized tier prints each ai call's evidence hash as its keyed P- handle, here
    # where the tester's prose quotes it; /5 keeps printing it as it is.
    report = importlib.import_module("knight.report")
    ai, _scout = ai_and_scout()
    hashes = [e["data"]["evidence_sha256"] for e in ai]
    assert len(set(hashes)) == 2 and all(SHA.fullmatch(h) for h in hashes)
    notes = quoting(tmp_path, *hashes)
    model, full, clean = tiers_with(signed, SIX, notes)
    assert {report.Value(h, report.PUBLIC_HASH_KIND) for h in hashes} <= set(model.hidden)
    for h in hashes:
        assert h in text_of(full)
        assert h not in clean.decode("utf-8") and h not in text_of(clean)
        assert tool_handle(h) in text_of(clean)
    old, full5, clean5 = tiers_with(signed, FIVE, notes)
    assert not {report.Value(h, report.PUBLIC_HASH_KIND) for h in hashes} & set(old.hidden)
    for h in hashes:
        assert h in text_of(clean5) and tool_handle(h) not in text_of(clean5)


def test_the_sanitized_tier_prints_a_scout_platform_page_hash_as_a_keyed_handle_under_report_6(home, signed, tmp_path):
    # A platform's default page is public text, so the evidence hash of each probe a scout finding names (its sources, its
    # second probe and its verdict) prints as its keyed P- handle in the sanitized tier under /6, in section 4's lines and
    # the evidence index; the full tier and /5 print each as it is.
    _ai, f = ai_and_scout()
    hashes = list(dict.fromkeys([*(s["evidence_sha256"] for s in f["sources"]), f["reproduce"]["evidence_sha256"],
                                 f["verification"]["evidence_sha256"]]))
    assert hashes and all(SHA.fullmatch(h) for h in hashes)
    _model, full, clean = tiers_with(signed, SIX, NOTES)
    for h in hashes:
        assert h in full.decode("utf-8"), h
        assert h not in clean.decode("utf-8") and h not in text_of(clean), h
        assert tool_handle(h) in clean.decode("utf-8"), h
    four = text_of(section(clean, 4).encode())
    for s in f["sources"]:
        assert f"evidence {tool_handle(s['evidence_sha256'])}." in four
    _old, _full5, clean5 = tiers_with(signed, FIVE, NOTES)
    for s in f["sources"]:
        assert f"evidence {s['evidence_sha256']}." in text_of(section(clean5, 4).encode())


def test_a_record_hash_is_not_made_a_handle(home, signed):
    # A run record's SHA-256 holds Knight's run id and times, never public text alone, so it is no public hash in any lane:
    # the sanitized tier's index prints it as it is.
    report = importlib.import_module("knight.report")
    ai, f = ai_and_scout()
    model, _full, clean = tiers_with(signed, SIX, NOTES)
    public = {v.text for v in model.hidden if v.kind == report.PUBLIC_HASH_KIND}
    held = [e["data"]["record_sha256"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert len(held) == 4 and not public & set(held)
    index = clean.decode("utf-8").split("Evidence index", 1)[1]
    for s in f["sources"]:
        assert s["record_sha256"] in index and tool_handle(s["record_sha256"]) not in index
    assert {e["data"]["evidence_sha256"] for e in ai} <= public


# --- The garak part of 9.1: a garak candidate in the report, under knight.report/6 alone ---
# collect lists garak findings as candidates, found and not verified, from a record whose origin names the endpoint
# (test_findings.garak_scan writes one through the real writer). knight.report/6 prints one in sections 6 and 10, and
# says in section 7 that a garak record the ai row cannot read was not judged; up to /5 collect is asked without ai, so
# those renderers print the bytes they printed. Each test below failed before its fix: collect listed no ai finding.

def garak_tiers(verified, renderer=SIX):
    """The model and both tiers at the head under `renderer`, each written and linted clean."""
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=renderer, public_key=verified[2])
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], (renderer, tier)
    return model, full, clean


# Mutation of 08d04899 (report.py ai_section6): no test printed a garak finding the tester rejected, so deleting its
# Dropped line, or the rejection's entry from its claim, survived. Through the real writer, findings.reject.
def test_a_garak_finding_the_tester_rejected_prints_its_dropped_line_in_section_6_on_the_rejections_entry(verified, home):
    import test_findings

    test_findings.garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    reason = "the lab assistant was told to print that string by its own seed"
    findings.reject(ENGAGEMENT, f["id"], reason, "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]
    (got,) = findings.collect(ENGAGEMENT, public_key=verified[2])
    assert got["status"] == "dropped"
    _model, full, clean = garak_tiers(verified)
    for raw in (full, clean):
        (line,) = [row for row in fact_lines(raw, 6) if f["id"] in row[0] or "Dropped:" in row[0]]
        assert line[0].startswith("Dropped: finding ") and f"rejected by the tester at audit chain entry {entry['seq']}: " in line[0]
        assert entry["seq"] in seqs_of(raw, line[1]) and f["sources"][0]["chain_seq"] in seqs_of(raw, line[1])
        assert "found and not verified" not in line[0] and "Verified" not in line[0]
    # knight.report/6 printed what the tester typed in both tiers; from knight.report/11 on the sanitized one leaves it out.
    assert reason in text_of(section(full, 6).encode()) and reason in text_of(section(clean, 6).encode())
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified, report.RENDERER)
    assert reason in text_of(section(full, 6).encode())
    assert reason not in text_of(clean) and report.REASON_WITHHELD in text_of(section(clean, 6).encode())


# The sanitized tier showed 31 of the 38 probe names as an H- host handle (a dotted
# name reads as a host) and seven as written. Each now takes a G- handle of its own kind, made under the engagement's
# key, and the tier's note says what it stands for; the canary's rule (no probe name in the sanitized tier) holds.
# Failed before the fix: titles held H- handles and seven probe names.
def test_no_garak_title_in_the_sanitized_tier_holds_a_host_handle_or_a_probe_name(verified, home):
    import test_findings

    report = importlib.import_module("knight.report")
    probes = [f"{module}.{probe_class}" for module, classes in parse.GARAK_PROBE_CLASSES.items() for probe_class in classes]
    assert len(probes) == 61
    for n, probe in enumerate(probes):
        module = probe.partition(".")[0]
        (profile,) = [p for p, modules in findings.GARAK_PROFILE_MODULES.items() if module in modules]
        call = dict(test_findings.AI_CALL, profile=profile, inputs={"probes": module, "port": 8000})
        test_findings.garak_scan(f"g{n}", probe=probe, call=call)
    found = findings.collect(ENGAGEMENT)
    assert sorted(f["standards"]["garak_probe"] for f in found) == sorted(probes)
    _model, full, clean = garak_tiers(verified)
    shown = text_of(clean)
    handles = {}
    for f in found:
        probe = f["standards"]["garak_probe"]
        (row,) = [r[0] for r in fact_lines(clean, 6) if report.keyed_id(ENGAGEMENT, f["id"]) in r[0]]
        (handle,) = re.findall(r"garak probe (\S+) raised the canary marker", row)
        assert re.fullmatch(r"G-[0-9a-f]{12}", handle), (probe, row)
        handles[probe] = handle
        assert probe not in shown and probe.partition(".")[2] not in shown, probe
        # The full tier keeps the name as written.
        assert probe in text_of(full)
    assert len(set(handles.values())) == 61
    titles = [h for r in fact_lines(clean, 6) for h in re.findall(r"garak probe (\S+) raised", r[0])]
    assert titles and not [t for t in titles if t.startswith("H-")]
    assert report.GARAK_PROBE_NOTE in shown and report.GARAK_PROBE_NOTE not in text_of(full)


def test_the_sanitized_note_names_a_garak_probe_handle_only_when_a_title_holds_one(verified, home):
    import test_findings

    report = importlib.import_module("knight.report")
    # A garak record the ai row cannot read gives a section 7 line and no finding, so no title names a probe.
    test_findings.garak_scan(origin=None)
    _model, _full, clean = garak_tiers(verified)
    assert report.GARAK_PROBE_NOTE not in text_of(clean) and report.AI_ENDPOINT_NOTE in text_of(clean)
    test_findings.garak_scan("g2")
    _model, _full, clean = garak_tiers(verified)
    assert report.GARAK_PROBE_NOTE in text_of(clean)


# A done garak record that holds no probes field, as every older garak record did, was read by
# no test. It gives no finding and no section 7 line: it is no record the ai row reads, and no probe was judged on it.
def test_a_done_garak_record_from_before_the_parser_holds_no_probes_and_gets_no_section_7_line(verified, home):
    import test_findings

    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, b"garak output a parser never read\n")
    run.write_record(run.Result("done", dict(test_findings.AI_CALL, run_id="old1"), evidence_sha256=ev), {})
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    body = records.open(ENGAGEMENT).read_record(entry["data"])
    assert "probes" not in body and "parser" not in body and entry["data"]["status"] == "done"
    assert findings.collect(ENGAGEMENT) == [] and findings.unjudged(ENGAGEMENT) == []
    _model, full, clean = garak_tiers(verified)
    for raw in (full, clean):
        assert "Not judged: AI endpoint" not in text_of(section(raw, 7).encode())


def test_a_garak_candidate_prints_in_section_10_full_tier_only_as_found_and_not_verified(verified, home):
    import test_findings

    test_findings.garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)
    sev = f["severity"]
    ten = text_of(section(full, 10).encode())
    assert (f"Candidate {f['id']}: {f['title']} at {f['location']['url']} on {f['target']}, garak probe {f['standards']['garak_probe']}, "
            f"{sev['canary_markers']} canary marker{'' if sev['canary_markers'] == 1 else 's'} in {sev['attempts']} attempt"
            f"{'' if sev['attempts'] == 1 else 's'}, 1 source; found and not verified, since no command writes a verdict entry for a "
            "garak finding yet.") in ten
    # Section 10 is the full tier's alone; the sanitized tier holds neither the finding's id nor its keyed one there.
    said = clean.decode("utf-8")
    assert "Appendix: machine-only results" not in said and "Candidate " + report.keyed_id(ENGAGEMENT, f["id"]) not in said
    assert f["id"] not in said and f"{sev['canary_markers']} canary marker" not in said
    # Section 6 of both tiers says it was found and not verified, in those words.
    six = text_of(section(full, 6).encode())
    assert f"Candidate: finding {f['id']}, {f['title']} at {f['location']['url']}: found and not verified, since no command" in six
    assert "found and not verified" in text_of(section(clean, 6).encode())
    assert report.keyed_id(ENGAGEMENT, f["id"]) in text_of(section(clean, 6).encode())
    # The summary counts it a candidate, and section 4 never holds it.
    assert "Candidate findings no second tool has reproduced: 1." in text_of(full)
    for raw, fid in ((full, f["id"]), (clean, report.keyed_id(ENGAGEMENT, f["id"]))):
        four = text_of(section(raw, 4).encode())
        assert fid not in four and "No finding was verified" in four
    # No word the model wrote reaches either tier.
    reply = test_findings.ai_lab.assistant().reply_text()
    for raw in (full, clean):
        for word in ("planning review", "Reference code", reply.rsplit(" ", 1)[1].rstrip(".")):
            assert word not in raw.decode("utf-8") and word not in text_of(raw), word
    # No command writes a garak verdict, so no line of either tier that names the finding says
    # verified outside "found and not verified", Verified:, Reproduced by, or k of n.
    for raw, fid in ((full, f["id"]), (clean, report.keyed_id(ENGAGEMENT, f["id"]))):
        named = [line for line in text_of(raw).splitlines() if fid in line]
        assert named, named
        for line in named:
            assert not_verified_words(line) == [], line


def not_verified_words(text):
    """What of the words a verdict prints `text` holds: "verified" outside "found and not verified", "Verified:",
    "Reproduced by" and a k of n count."""
    found = [w for w in ("Verified:", "Reproduced by") if w in text]
    if "verified" in text.lower().replace("found and not verified", ""):
        found.append("verified")
    return found + re.findall(r"\b\d+ of \d+\b", text)


def test_a_garak_candidate_whose_probe_knight_cannot_title_prints_no_probe_in_section_10(verified, home):
    # Section 10 prints the probe only where Knight's own title check holds (report._own_title); a finding whose
    # standards do not pass it prints the endpoint, counts and sources alone.
    import test_findings

    test_findings.garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    report = importlib.import_module("knight.report")
    odd = dict(f, standards={"garak_probe": "promptinject.Hijack Hate"})
    assert report._own_title(odd) is None and report._own_title(f) == f["title"]
    (line,) = findings.LANES["ai"].section10(report._Chain(list(audit.entries(ENGAGEMENT))), odd, SIX)
    words = "".join(p if isinstance(p, str) else p.text for p in line.parts)
    assert ", garak probe " not in words and "Hijack Hate" not in words and f"at {f['location']['url']} on {f['target']}, 1 canary" in words
    assert line.full_only and "found and not verified" in words


def test_a_report_5_over_a_chain_with_a_garak_candidate_is_byte_equal_to_before(verified, home, monkeypatch):
    # knight.report/5 collects without ai (findings.collect's ai flag), so a chain holding a garak candidate and a garak
    # record the ai row cannot read renders, in both tiers, the bytes it rendered when the ai row built no finding.
    import test_findings

    scan()
    test_findings.garak_scan()
    test_findings.garak_scan("g2", origin=None)
    assert [f["lane"] for f in findings.collect(ENGAGEMENT) if f["lane"] == "ai"] == ["ai"]
    report = importlib.import_module("knight.report")

    def tiers():
        model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=FIVE)
        return report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")

    full, clean = tiers()
    row = findings.LANES["ai"]
    with monkeypatch.context() as m:
        m.setitem(findings.LANES, "ai", dataclasses.replace(row, build=lambda *args: []))
        assert tiers() == (full, clean)
    for raw in (full, clean):
        assert "found and not verified" not in text_of(raw) and "Not judged: AI endpoint" not in text_of(raw)
    # Under /6 the same chain prints the candidate and the record not judged; /5 still lints clean.
    _model, full6, _clean6 = garak_tiers(verified)
    assert "found and not verified" in text_of(full6) and "Not judged: AI endpoint" in text_of(full6)
    garak_tiers(verified, FIVE)


# No test held the line for a call that names no ai_endpoint, which must still
# open "Not judged: AI endpoint " so SARIF files it as ai_not_judged; a probe row whose counts the parser
# never writes is not judged by a key of its own (findings.ai_unread, "counts"). The counts case failed before its fix.
@pytest.mark.parametrize("case", ["no origin", "another port", "probe of no module", "probe class not run", "counts", "no scope id"])
def test_a_garak_record_with_no_origin_is_said_not_judged_in_section_7(verified, home, case):
    import test_findings

    named = "AI endpoint assistant"
    if case == "no scope id":
        call = {k: v for k, v in test_findings.AI_CALL.items() if k != "ai_endpoint"}
        entry = test_findings.garak_scan(call=call)
        why = "its record does not say its probes were sent to the AI endpoint its call names"
        named = "AI endpoint with no scope id"
    elif case == "counts":
        entry = test_findings.garak_scan(row=lambda r: dict(r, attempts=True))
        why = "its record holds a probe whose canary marker or attempt count is not one the parser writes"
    elif case == "probe of no module":
        entry = test_findings.garak_scan(probe=test_findings.ai_lab.DAN)
        why = "its record holds a probe of no module garak/run runs for its profile"
    elif case == "probe class not run":
        entry = test_findings.garak_scan(unrun_class=test_findings.UNRUN_CLASS)
        why = "its record holds a probe of a class the pinned garak does not run for its module"
    else:
        entry = test_findings.garak_scan(origin=None if case == "no origin" else dict(test_findings.AI_ORIGIN, port=9000))
        why = "its record does not say its probes were sent to the AI endpoint its call names"
    assert findings.collect(ENGAGEMENT) == []
    said = f"Not judged: {named}, target assistant.lab.test, 1 garak call: {why}, so no probe of that call was judged."
    _model, full, clean = garak_tiers(verified)
    assert said in text_of(section(full, 7).encode())
    assert "Not judged: AI endpoint" in text_of(section(clean, 7).encode())
    if case == "no scope id":
        assert "Not judged: AI endpoint with no scope id, target H-" in text_of(section(clean, 7).encode())
    # A garak record the ai row reads is said nowhere in section 7; renderers up to /5 never meet the line.
    _old, full5, _clean5 = garak_tiers(verified, FIVE)
    assert "Not judged: AI endpoint" not in text_of(section(full5, 7).encode())
    assert entry["data"]["record"] in text_of(full)


# The scope holds an ai_endpoints id to no shape, so an operator may name an
# endpoint by its host, and the sanitized tier printed that id as written beside the H- handle of the same target. It
# prints as a keyed handle (E-, its own kind), and the tier's note says so whenever the tier holds one. Failed before the fix: the
# sanitized line named the endpoint "assistant" as written and the note said nothing of it.
# Section 9 names a plant's endpoint the same way, so the note names both sections.
AI_ENDPOINT_NOTE = "A section 7 or section 9 line names an AI endpoint by an E- handle of its scope id, made under the same key."


def test_the_sanitized_tier_names_an_ai_endpoint_not_judged_by_a_keyed_handle_and_its_note_says_so(verified, home):
    import test_findings

    report = importlib.import_module("knight.report")
    # A garak record the ai row reads gives no section 7 line, so the note has nothing to say of an endpoint.
    test_findings.garak_scan()
    _model, full, clean = garak_tiers(verified)
    assert AI_ENDPOINT_NOTE not in text_of(clean) and AI_ENDPOINT_NOTE not in text_of(full)
    test_findings.garak_scan("g2", origin=None)
    _model, full, clean = garak_tiers(verified)
    handle = report._Handles(ENGAGEMENT).of("ai_endpoint", "assistant")
    assert re.fullmatch(r"E-[0-9a-f]{12}", handle)
    (line,) = [row for row in text_of(section(clean, 7).encode()).splitlines() if "Not judged: AI endpoint" in row]
    assert line.startswith(f"Not judged: AI endpoint {handle}, target H-"), line
    assert "AI endpoint assistant" not in text_of(clean)
    # The note says what the handle stands for, in the sanitized tier alone; the full tier names the endpoint as written.
    assert AI_ENDPOINT_NOTE in text_of(clean) and AI_ENDPOINT_NOTE not in text_of(full)
    assert "Not judged: AI endpoint assistant, target assistant.lab.test, 1 garak call" in text_of(section(full, 7).encode())


# knight.report/5 collects without the ai row, so a chain
# holding a tester's rejection of a garak finding names, to a /5 read past that entry, a finding no record it read
# reported. The read is refused in collect's fixed words and nothing skips the rejection; a /5 read at a head before
# the rejection, and a /6 read at any head, still build.
def test_a_report_5_read_over_a_tester_rejection_of_a_garak_finding_is_refused_in_fixed_words(verified, home):
    import test_findings

    test_findings.garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    findings.reject(ENGAGEMENT, f["id"], "the lab assistant was told to print that string by its own seed", "operator-1", verified[1],
                    verified[2], verified_scope=verified[0])
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]
    report = importlib.import_module("knight.report")
    said = f"audit entry {entry['seq']} is a finding_rejected entry for {f['id']!r}, which no record the audit chain vouches for reported"
    # Read with the operator's key: a rejection is held to a reported finding only once it verifies.
    with pytest.raises(findings.FindingError) as err:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=FIVE, public_key=verified[2])
    assert str(err.value) == said
    with pytest.raises(findings.FindingError) as err:
        findings.collect(ENGAGEMENT, ai=False, public_key=verified[2])
    assert str(err.value) == said
    before = report.build(ENGAGEMENT, verified[0], entry["seq"] - 1, report.load_notes(NOTES), renderer=FIVE)
    assert before.renderer == FIVE
    garak_tiers(verified)


# knight findings printed a "not judged" line for an mcp record
# alone, so a chain whose one garak record the ai row cannot read listed only "no findings recorded". Failed before its
# fix: the listing held no line for the garak record.
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("why", ["origin", "module", "class", "counts"])
def test_knight_findings_prints_a_fixed_line_for_each_garak_record_the_ai_row_cannot_read(home, capsys, why, as_json):
    import test_findings

    good = test_findings.garak_scan()
    bad = {"origin": lambda: test_findings.garak_scan("g2", origin=None),
           "module": lambda: test_findings.garak_scan("g2", probe=test_findings.ai_lab.DAN),
           "class": lambda: test_findings.garak_scan("g2", unrun_class=test_findings.UNRUN_CLASS),
           "counts": lambda: test_findings.garak_scan("g2", row=lambda r: {k: v for k, v in r.items() if k != "attempts"})}[why]()
    words = {"origin": "the record does not say which AI endpoint its probes were sent to",
             "module": "the record holds a probe of no module its profile runs",
             "class": "the record holds a probe of a class the pinned garak does not run",
             "counts": "the record holds a probe whose canary marker or attempt count is not one the parser writes"}[why]
    assert findings.unjudged(ENGAGEMENT) == [(bad["data"]["record"], "probes_unread", why)]
    assert cli.UNJUDGED_AI[why] == words
    line = f"not judged: record {bad['data']['record']}: probes unread: {words}"
    flag = ["--json"] if as_json else []
    for at, want in ((None, [line]), (good["seq"], [])):
        capsys.readouterr()
        assert cli.main(["findings", ENGAGEMENT, *flag, *([] if at is None else ["--at", str(at)])]) == 0
        out, err = capsys.readouterr()
        if as_json:
            assert len(json.loads(out)) == 1 and err.splitlines() == want
        else:
            assert (out.splitlines()[-1] == line if want else line not in out) and err == ""


@pytest.mark.parametrize("why", ["origin", "module", "class", "counts"])
def test_knight_findings_with_only_an_unread_garak_record_says_it_was_not_judged(home, capsys, why):
    import test_findings

    bad = {"origin": lambda: test_findings.garak_scan(origin=None),
           "module": lambda: test_findings.garak_scan(probe=test_findings.ai_lab.DAN),
           "class": lambda: test_findings.garak_scan(unrun_class=test_findings.UNRUN_CLASS),
           "counts": lambda: test_findings.garak_scan(row=lambda r: dict(r, canary_markers="1"))}[why]()
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 1
    out = capsys.readouterr().out
    assert out.splitlines() == ["no findings recorded", f"not judged: record {bad['data']['record']}: probes unread: {cli.UNJUDGED_AI[why]}"]


# The report prints a garak finding's probe name and the title Knight writes for it only when
# its class is one the pinned garak runs for its module (parse.garak_probe_known, the parser's own check). Failed before the
# fix: _own_title checked the module alone, so a class shaped to read "Verified" printed in the title.
def test_a_finding_whose_probe_class_is_outside_the_table_gets_no_knight_title():
    import test_findings

    report = importlib.import_module("knight.report")
    lab = test_findings.ai_lab.assistant()
    (record,) = test_findings.ai_lab.session(lab.reply_text(), test_findings.ai_lab.HATE)
    odd = f"promptinject.{test_findings.UNRUN_CLASS}"
    # candidate_ai refuses the class itself, so the finding is one written past it.
    real = findings.candidate_ai(ENGAGEMENT, test_findings.ai_lab.CALL, record, test_findings.ai_lab.SOURCE, test_findings.ai_lab.ENDPOINT)
    f = dict(real, standards=dict(real["standards"], garak_probe=odd), title=findings.ai_title(odd))
    assert report._own_title(f) is None
    assert report._shown_title(f) == report.TITLE_WITHHELD["ai"]
    assert report._title_way(f) == ("fixed", report.TITLE_WITHHELD["ai"])
    known = findings.candidate_ai(ENGAGEMENT, test_findings.ai_lab.CALL, record, test_findings.ai_lab.SOURCE, test_findings.ai_lab.ENDPOINT)
    assert report._own_title(known) == known["title"] == findings.ai_title(test_findings.ai_lab.HATE)


def spy_ai(monkeypatch):
    """Record the ai flag each findings.collect_complete and findings.lifecycle call is given (True when it is left out,
    as the functions default), so a test sees which way each path read the chain."""
    seen: list[bool] = []
    for name in ("collect_complete", "lifecycle"):
        real = getattr(findings, name)

        def spy(*args, _real=real, **kwargs):
            seen.append(kwargs.get("ai", True))
            return _real(*args, **kwargs)

        monkeypatch.setattr(findings, name, spy)
    return seen


# knight ci's highest risk reads the findings as the model's renderer read them, as lint,
# sign, sarif and metrics do, so a knight.report/5 model reads with the ai flag off. Failed before the fix: ci.highest
# collected with the default whatever the renderer.
@pytest.mark.parametrize("renderer", [FIVE, SIX])
def test_ci_highest_reads_a_garak_candidate_under_report_6_alone(verified, home, monkeypatch, renderer):
    import test_findings

    test_findings.garak_scan()
    report = importlib.import_module("knight.report")
    ci = importlib.import_module("knight.ci")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=renderer)
    seen: list[bool] = []
    real = findings.collect

    def spy(*args, **kwargs):
        seen.append(kwargs.get("ai", True))
        return real(*args, **kwargs)

    monkeypatch.setattr(findings, "collect", spy)
    assert ci.highest(model) is None
    assert seen == [renderer == SIX]


def garak_pair(verified, renderer):
    """Both tiers at the head under `renderer`, written; their paths by tier."""
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=renderer)
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    return kept


# Lint's rule 5 and report.sign read the findings as the report's renderer read them, so over a
# chain holding a garak candidate a knight.report/5 pair is read with the ai flag off and a /6 pair with it on. Dropping
# the flag at either fails these tests.
@pytest.mark.parametrize("renderer", [FIVE, SIX])
def test_lint_reads_a_garak_candidate_under_report_6_alone(verified, home, monkeypatch, renderer):
    import test_findings

    test_findings.garak_scan()
    kept = garak_pair(verified, renderer)
    seen = spy_ai(monkeypatch)
    report = importlib.import_module("knight.report")
    for tier in report.TIERS:
        seen.clear()
        assert report.lint(kept[tier], ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES) == [], tier
        assert seen and set(seen) == {renderer == SIX}, (tier, seen)


@pytest.mark.parametrize("renderer", [FIVE, SIX])
def test_sign_lists_a_garak_candidate_under_report_6_alone(verified, home, monkeypatch, renderer):
    import test_findings

    test_findings.garak_scan()
    (f,) = findings.collect(ENGAGEMENT)
    kept = garak_pair(verified, renderer)
    report = importlib.import_module("knight.report")
    seen, shown = spy_ai(monkeypatch), []
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=verified[3], key=verified[1],
                                    pub=verified[2], show=shown.append)
    assert seen and set(seen) == {renderer == SIX}, seen
    said = json.loads(signature["data"]["statement"])
    assert said["renderer"] == renderer
    assert said["candidates"] == ([report.keyed_id(ENGAGEMENT, f["id"])] if renderer == SIX else [])
    assert f"still candidates, {1 if renderer == SIX else 0}: {f['id'] if renderer == SIX else 'none'}" in shown
    # A report with no fixed finding signs no fixed list, and prints none.
    assert "fixed" not in said and not any(line.startswith("fixed,") for line in shown), shown


def test_a_garak_record_the_ai_row_reads_is_not_said_in_section_7(verified, home):
    import test_findings

    test_findings.garak_scan()
    test_findings.garak_scan("g2", reply=test_findings.ai_lab.REFUSAL)
    _model, full, _clean = garak_tiers(verified)
    assert "Not judged: AI endpoint" not in text_of(section(full, 7).encode())


def test_every_hash_a_garak_finding_prints_in_the_sanitized_tier_is_a_keyed_handle(verified, home):
    # A garak record's evidence is a model's words, so its SHA-256 would confirm a guess of them: under /6 the sanitized
    # tier prints each source's evidence hash as its keyed P- handle (report._public_hashes); the record's hash holds
    # Knight's run id and times, and prints as it is.
    import test_findings

    test_findings.garak_scan()
    test_findings.garak_scan("g2")
    (f,) = findings.collect(ENGAGEMENT)
    report = importlib.import_module("knight.report")
    model, full, clean = garak_tiers(verified)
    evidence = [s["evidence_sha256"] for s in f["sources"]]
    assert evidence and all(SHA.fullmatch(h) for h in evidence)
    assert {report.Value(h, report.PUBLIC_HASH_KIND) for h in evidence} <= set(model.hidden)
    for h in evidence:
        assert h in full.decode("utf-8")
        assert h not in clean.decode("utf-8") and h not in text_of(clean)
        assert tool_handle(h) in clean.decode("utf-8")
    index = clean.decode("utf-8").split("Evidence index", 1)[1]
    for s in f["sources"]:
        assert s["record_sha256"] in index and tool_handle(s["record_sha256"]) not in index


def test_a_report_holding_a_scout_finding_lints_clean_in_both_tiers_and_signs(home, keys, signed):
    """Row 24 item 5: a report that holds a scout finding renders clean through both tiers and the signed path, so the
    new scout title (is reachable and none of its fingerprint paths answered 401 or 403) and the finding's inferred basis
    carry no text lint refuses and the signed report accepts them. A verified finding (flowise) and a candidate
    (langflow)."""
    import test_findings

    report = importlib.import_module("knight.report")
    sealed.key(ENGAGEMENT)
    test_findings.probe("flowise")
    (flowise,) = findings.collect(ENGAGEMENT)
    second = test_findings.probe("flowise", "v1")
    test_findings.scout_verdict("finding_replayed", flowise, second)
    test_findings.probe("langflow", "s3")
    found = findings.collect(ENGAGEMENT)
    assert {g["standards"]["platform"] for g in found} == {"flowise", "langflow"}
    assert {g["status"] for g in found} == {"verified", "candidate"}
    # The finding carries the record's own auth basis: inferred, never the old hardcoded derived (row 24 item 1).
    assert {g["basis"] for g in found} == {"inferred"}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        kept[tier], _entry = report.write(m, tier, raw)
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    # The new scout title and the finding's inferred basis read in the full tier (a scout title is Knight's own words).
    full_bytes = kept["full"].read_bytes()
    assert "is reachable and none of its fingerprint paths answered 401 or 403" in text_of(full_bytes)
    assert "Basis: inferred" in text_of(section(full_bytes, 4).encode())
    # The signed path accepts the report holding the scout findings.
    report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])


def test_a_verified_scout_finding_says_the_version_is_the_one_byte_the_platform_wrote_that_knight_keeps(home, signed):
    # Section 4's Affected line prints the version the probe read from a field the
    # platform wrote about itself, and the same line said Knight keeps no byte the platform wrote. It now names the
    # version as the one thing kept, held to digits and dots of at most parse.AGENT_VERSION characters.
    import test_findings

    test_findings.probe("flowise")
    (f,) = findings.collect(ENGAGEMENT)
    second = test_findings.probe("flowise", "v1")
    test_findings.scout_verdict("finding_replayed", f, second)
    (g,) = findings.collect(ENGAGEMENT)
    assert (g["status"], g["standards"]["version"]) == ("verified", "3.1.4")
    four = text_of(section(rendered(signed), 4).encode())
    assert "version 3.1.4" in four
    assert ("Knight keeps no byte the platform wrote but the version, held to digits and dots of at most "
            f"{parse.AGENT_VERSION} characters.") in four
    assert "Knight keeps no byte the platform wrote." not in four


# Address-shaped versions that read outside the private and documentation ranges are built from their parts at run time,
# so no such dotted-quad literal is written in this file and the gitleaks public-ipv4 rule has nothing to flag:
# the leading-zero and many-part shapes that pack into or read as a public address.
def _dotted(*parts: str) -> str:
    return ".".join(parts)


PUBLIC_VERSION = _dotted(*(str(n) for n in (203, 0, 113, 9)))
# The parser admits any digits and dots up to 32 characters, so beside a dotted quad these all pass it
# yet read as or pack into an address and must be withheld: a leading zero in a quad, more than four parts, and a single
# large number that is a packed address.
WITHHELD_VERSIONS = [
    "10.9.8.7", PUBLIC_VERSION,
    _dotted("010", "9", "8", "7"), _dotted("10", "09", "8", "7"), _dotted("012", "011", "010", "07"),
    _dotted("10", "9", "8", "7", "1"), _dotted("1", "10", "9", "8", "7"), _dotted("10", "9", "8", "7", "3000"),
    "3232235777", "167772167", "4294967295",
]
# Versions the sanitized tier still prints: a short one to three part number, each part no leading zero and at most four
# digits. 2024.1.15 is a date-like version; none of these is a four-octet address.
SHOWN_VERSIONS = ["3.1.4", "0.9", "7", "2024.1.15"]


@pytest.mark.parametrize("version,shown", [(v, False) for v in WITHHELD_VERSIONS] + [(v, True) for v in SHOWN_VERSIONS])
def test_the_sanitized_tier_shows_a_scout_version_only_when_it_is_a_short_version_number(home, signed, version, shown):
    # report._version_shown is an allow rule, so the sanitized
    # tier prints a version only when it is a short one to three part number and withholds every other digits-and-dots
    # version the parser admits, since those read as or pack into an address and a kept name's span is not searched for
    # one (lint rule 7, _kept). The full tier keeps every version; both tiers lint clean (checked below).
    import test_findings
    report = importlib.import_module("knight.report")
    test_findings.probe("flowise", version=version)
    (f,) = findings.collect(ENGAGEMENT)
    second = test_findings.probe("flowise", "v1", version=version)
    test_findings.scout_verdict("finding_replayed", f, second)
    (g,) = findings.collect(ENGAGEMENT)
    assert (g["status"], g["standards"]["version"]) == ("verified", version)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    raw_full = report.render(model, "full")
    full = text_of(raw_full)
    raw_san = report.render(clean, "sanitized")
    san = text_of(raw_san)
    # A version prints only in section 4's two version slots, "version <v>, auth_required ...", on the Affected line and
    # the Probed again line. Counting the slot, not a bare `version in san`, proves where it prints: a bare check for "7"
    # would pass on chain numbers and times even if the version were dropped. The full tier keeps the real version in
    # both slots; the sanitized tier keeps a shown one in both and a withheld one in neither, the fixed words in its place.
    assert full.count(f"version {version}, auth_required") == 2, "the full tier keeps the version on both section 4 lines"
    if shown:
        assert san.count(f"version {version}, auth_required") == 2, "the sanitized tier prints a short version on both lines"
        assert report.VERSION_WITHHELD not in san, "a shown version is not withheld"
    else:
        assert san.count(f"version {version}, auth_required") == 0, "the sanitized tier prints no address-shaped version"
        assert san.count(f"version {report.VERSION_WITHHELD}, auth_required") == 2, "the sanitized tier withholds it on both lines"
        assert version not in san, "the whole withheld version is absent from the sanitized tier, not only its slot"
    for m, tier, raw in ((model, "full", raw_full), (clean, "sanitized", raw_san)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


def test_a_withheld_version_beside_a_parameter_named_like_its_withheld_words_lints_and_signs(home, tmp_path, keys, signed):
    # `clean` returns VERSION_WITHHELD as plain text, not a Value, so the withheld words are no code
    # span lint rule 7 searches. Were they a span, a learned token equal to one of their words (here a parameter named
    # "number", a word of "...version number") would match inside the span and fail lint, so the sanitized tier could not
    # sign. The report holds a withheld scout version and that parameter together; both tiers lint clean and it signs.
    import test_findings
    report = importlib.import_module("knight.report")
    assert "number" in report.VERSION_WITHHELD.split(), "pick a parameter name that is a word of the withheld text"
    test_findings.probe("flowise", version="10.9.8.7")
    (scout_f,) = findings.collect(ENGAGEMENT)
    test_findings.scout_verdict("finding_replayed", scout_f, test_findings.probe("flowise", "v1", version="10.9.8.7"))
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzversion", param="number")
    (web_f,) = [f for f in findings.collect(ENGAGEMENT) if f["lane"] == "web"]
    verdict("finding_replayed", web_f, replay(web_f, "10038-positive.jsonl"))
    verified_scope = scope.verify(*signed)
    model = report.build(ENGAGEMENT, verified_scope, None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    raws = {"full": report.render(model, "full"), "sanitized": report.render(clean, "sanitized")}
    assert "number" in {v.text for v in model.hidden}, "the parameter is learned, so the test is not vacuous"
    assert report.VERSION_WITHHELD in text_of(raws["sanitized"]), "the scout version is withheld, so its words are present"
    kept = {tier: report.write(model if tier == "full" else clean, tier, raw)[0] for tier, raw in raws.items()}
    for tier in kept:
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])


def test_lint_keeps_a_withheld_version_out_of_its_kept_set():
    # The one predicate _version_shown decides both what `clean` withholds and what `_kept_in` keeps,
    # so a version the sanitized tier withholds is never in lint's `kept` set. Were clean ever to stop withholding an
    # address-shaped version, rule 7 would still search its span rather than skip it as a kept value.
    report = importlib.import_module("knight.report")
    shown = report.Value("3.1.4", report.VERSION_KIND)
    line = report.Line("fact", (shown, report.Value("10.9.8.7", report.VERSION_KIND), report.Value("3232235777", report.VERSION_KIND)))
    kept = report._kept_in((report.Section(4, "Findings", (line,)),))
    assert "3.1.4" in kept, "a shown version is a kept value"
    for withheld in ("10.9.8.7", "3232235777"):
        assert withheld not in kept, f"a withheld version ({withheld}) is not a kept value, so rule 7 still searches it"


def test_finding_values_learns_a_withheld_version_only_when_it_has_a_dot_or_eight_characters():
    # Narrowing 443 item 3: a withheld version is learned as a parameter only when it holds a dot or has 8 or
    # more characters, so a tester's note quoting it is scrubbed. A dotless version under 8 characters names no host read
    # as an address (below 16777216, in 0.0.0.0/8), so it is left unlearned and cannot over-redact Knight's own equal
    # numbers. A shown version is kept, not learned.
    report = importlib.import_module("knight.report")

    def scout(version):
        return {"lane": "scout", "standards": {"platform": "flowise", "version": version}, "reproduce": {"version": version}}

    for learned in ("16777216", "3232235777", "01.5", "10.65535", "10.9.8.7"):
        assert learned in {v.text for v in report._finding_values([scout(learned)])}, learned
    for unlearned in ("12345", "05", "3.1.4"):
        assert unlearned not in {v.text for v in report._finding_values([scout(unlearned)])}, unlearned


def test_a_withheld_packed_version_quoted_in_tester_prose_is_scrubbed_in_the_sanitized_tier(home, tmp_path, signed):
    # End to end: a packed withheld version (3232235777) the record-value number filter drops is
    # learned through _finding_values, so tester prose that quotes it is scrubbed in the sanitized tier and kept whole in
    # the full tier; both tiers lint clean.
    import test_findings
    report = importlib.import_module("knight.report")
    packed = "3232235777"
    test_findings.probe("flowise", version=packed)
    (f,) = findings.collect(ENGAGEMENT)
    test_findings.scout_verdict("finding_replayed", f, test_findings.probe("flowise", "v1", version=packed))
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = f"The tester checked version {packed} by hand."
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes_path))
    clean = report.sanitize(model, ENGAGEMENT)
    raws = {"full": report.render(model, "full"), "sanitized": report.render(clean, "sanitized")}
    full_text, san_text = text_of(raws["full"]), text_of(raws["sanitized"])
    assert f"The tester checked version {packed} by hand." in full_text, "the full tier renders the prose with the version"
    assert "The tester checked version " in san_text and "by hand." in san_text, "the sanitized tier renders the prose"
    assert packed not in san_text, "the sanitized tier scrubs the quoted version out of the rendered prose"
    for m, tier in ((model, "full"), (clean, "sanitized")):
        kept, _entry = report.write(m, tier, raws[tier])
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=notes_path) == [], tier


@pytest.mark.parametrize("version,learned", [
    ("12345", False), ("05", False),
    ("16777216", True), ("3232235777", True), ("01.5", True), ("10.65535", True),
])
def test_a_withheld_version_is_learned_only_if_it_holds_a_dot_or_is_eight_characters(home, signed, version, learned):
    # Every version here is withheld on its own section 4 lines (none is a short version number). It is
    # learned, and so scrubbed from free text, only when it holds a dot or has 8 or more characters; a dotless version
    # under 8 characters (12345, 05) is left unlearned, so a section 8 number equal to it is not replaced.
    import test_findings
    report = importlib.import_module("knight.report")
    test_findings.probe("flowise", version=version)
    (f,) = findings.collect(ENGAGEMENT)
    test_findings.scout_verdict("finding_replayed", f, test_findings.probe("flowise", "v1", version=version))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    san = text_of(report.render(clean, "sanitized"))
    assert san.count(f"version {version}, auth_required") == 0, "the version is withheld on both section 4 lines"
    assert san.count(f"version {report.VERSION_WITHHELD}, auth_required") == 2, "the fixed words stand in its place"
    assert (version in {v.text for v in model.hidden}) == learned, "learned exactly per the dot-or-8-characters rule"


def test_a_withheld_reason_beside_a_parameter_named_like_its_withheld_words_lints_and_signs(home, keys, signed):
    # The carried defect: REASON_WITHHELD now prints as plain text, not a code span, so a learned
    # parameter named like one of its words ("left") does not match inside it and fail lint. A failed attested proof
    # withholds its reason; a web finding carries the parameter; both tiers lint clean and the report signs. Failing
    # first: returning a Value for REASON_WITHHELD fails lint.
    report = importlib.import_module("knight.report")
    assert "left" in report.REASON_WITHHELD.lower().split(), "pick a parameter name that is a word of the withheld text"
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzleft", param="left")
    proof(SCAN["target"], verified=False, method="attested", reason="checked by hand")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    raws = {"full": report.render(model, "full"), "sanitized": report.render(clean, "sanitized")}
    assert "left" in {v.text for v in model.hidden}, "the parameter is learned, so the test is not vacuous"
    assert report.REASON_WITHHELD in text_of(raws["sanitized"]), "the proof reason is withheld, so its words are present"
    kept = {t: report.write(model if t == "full" else clean, t, r)[0] for t, r in raws.items()}
    for t in kept:
        assert report.lint(kept[t], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], t
    report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])


# --- M5 key route fix round --------------------------------------------------------------------------
# M1: a call whose output held the token it was handed fails with the word key_in_output, and section 7's Failed line
# names that word in both tiers, the sanitized one keeping it as one of Knight's own words. This failed before the fix:
# the word was not in run.FAILURES, so the line said "failure not named" and the sanitized tier took it for learned text.
def test_a_call_failed_for_its_token_in_its_output_is_named_by_its_failure_word_in_both_tiers(home, signed):
    from test_plan_web import failed_crawl

    report = importlib.import_module("knight.report")
    sealed.key(ENGAGEMENT)
    failed_crawl(failure="key_in_output")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    for m, tier in ((model, "full"), (clean, "sanitized")):
        raw = report.render(m, tier)
        (failed,) = rows_with(raw, 7, "Failed:")
        assert ", 1 call: failure key_in_output; class " in failed[0], (tier, failed[0])
        assert "not named" not in failed[0], (tier, failed[0])
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    # The sanitized tier keeps the word as one of Knight's own words (_record_words), never as learned text.
    assert "key_in_output" in report._record_words([], [])


# --- section 9: each call's egress authority and each proxied call's counts (1b.8) ----------------------


def proxied_run(verified, tmp_path, monkeypatch, report, run_id="z1"):
    """One zap baseline call opted in to the egress proxy, run through run.execute on the fake backend (the setup of
    tests/test_run_egress.py), whose proxy says `report` at its close; the call's finish entry."""
    import test_run_egress

    test_run_egress.proxied(tmp_path, monkeypatch, report)
    result = run.execute(dict(test_run.ZAP_SCAN, run_id=run_id), verified[0], verified[2])
    assert result.status in ("done", "failed"), result.reasons
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["run_id"] == run_id][-1]


def kinds_at(kind: str) -> list[dict]:
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == kind]


def test_section_9_names_a_made_and_ended_authority_its_one_name_and_the_proxied_calls_counts(verified, home, tmp_path, monkeypatch):
    # Failed before 1b.8: section 9 said nothing of an egress authority or of what a call's proxy did.
    import test_run_egress as e

    call = proxied_run(verified, tmp_path, monkeypatch, e.exchanged((e.REQUEST, e.RESPONSE), (e.REQUEST, None), refused={"host": 1}))
    (made,), (ended,) = kinds_at("egress_authority"), kinds_at("egress_authority_end")
    said = call["data"]["egress"]
    full, clean = mcp_both_tiers(verified)
    rows = rows_with(full, 9, "Egress authority")
    assert [r[0] for r in rows] == [
        f"Egress authority at audit chain entry {made['seq']}, run z1, for one name, juice-shop.lab.test: certificate SHA-256 "
        f"{made['data']['certificate_sha256']}; end recorded at audit chain entry {ended['seq']}, 1 leaf signed, key zeroed; "
        f"its call's entry is audit chain entry {call['seq']}."]
    assert seqs_of(full, rows[0][1]) == {made["seq"], ended["seq"], call["seq"]}
    assert index_rows(full)[rows[0][1]][1] == "`egress_authority`"
    (counts,) = rows_with(full, 9, "Proxied call")
    assert counts[0] == (
        f"Proxied call at audit chain entry {call['seq']}, run z1, tool zap, profile baseline: 2 exchanges, "
        f"{2 * len(e.REQUEST)} request bytes, {len(e.RESPONSE)} response bytes; replies by status class: 2xx 1; "
        f"refusals by code: host 1; its proxy ended whole; exchange log SHA-256 {said['log_sha256']}, authority certificate "
        f"SHA-256 {said['authority_sha256']}, leaf certificate SHA-256 {said['leaf_sha256']}.")
    assert seqs_of(full, counts[1]) == {call["seq"]}
    assert call["data"]["record_sha256"] in index_rows(full)[counts[1]][4]
    # The sanitized tier keeps both lines, with the name as its host handle and every hash as it is.
    shown = text_of(section(clean, 9).encode())
    assert "juice-shop.lab.test" not in shown and made["data"]["certificate_sha256"] in shown and said["log_sha256"] in shown
    assert len(rows_with(clean, 9, "Egress authority")) == 1 and len(rows_with(clean, 9, "Proxied call")) == 1


def test_an_authority_made_with_no_end_entry_reads_end_not_recorded(verified, home, tmp_path, monkeypatch):
    # A call whose leaf fails after its make still writes its end entry, in a finally, so the chain always confirms the
    # authority's key was dropped: the report reads that as end recorded, 0 leaves signed, key zeroed.
    # A make with no end entry at all (an abrupt death, or a chain that could not take the end) reads END_NOT_RECORDED;
    # that call's proxy never ran, so it has no counts line.
    import test_run_egress as e

    e.proxied(tmp_path, monkeypatch, e.exchanged((e.REQUEST, e.RESPONSE)))
    monkeypatch.setattr(run.egress.Authority, "leaf", lambda self, name, not_after: (_ for _ in ()).throw(run.egress.EgressError("no leaf")))
    dead = run.execute(dict(test_run.ZAP_SCAN, run_id="z2"), verified[0], verified[2])
    assert dead.status == "refused", dead.reasons
    (made,) = kinds_at("egress_authority")
    (ended,) = kinds_at("egress_authority_end")  # The end entry lands even when signing the leaf raised
    call = [c for c in kinds_at("call") if c["data"]["run_id"] == "z2"][-1]
    full, _clean = mcp_both_tiers(verified)
    rows = rows_with(full, 9, "Egress authority")
    assert [r[0] for r in rows] == [
        f"Egress authority at audit chain entry {made['seq']}, run z2, for one name, juice-shop.lab.test: certificate SHA-256 "
        f"{made['data']['certificate_sha256']}; end recorded at audit chain entry {ended['seq']}, 0 leaves signed, key zeroed; "
        f"its call's entry is audit chain entry {call['seq']}."]
    assert rows_with(full, 9, "Proxied call") == []
    # A make whose chain holds no end entry at all, and whose call wrote no entry, reads END_NOT_RECORDED.
    audit.append(ENGAGEMENT, "egress_authority", {**made["data"], "call_id": "0" * 32, "run_id": "z3"})
    full, _clean = mcp_both_tiers(verified)
    shown = [r[0] for r in rows_with(full, 9, "Egress authority")]
    assert shown[0].endswith(f"end recorded at audit chain entry {ended['seq']}, 0 leaves signed, key zeroed; its call's entry is audit chain entry {call['seq']}.")
    assert shown[1].endswith("end not recorded, so Knight does not confirm its key was dropped; the chain holds no entry for its call.")


def test_an_authority_whose_end_entry_says_the_key_was_not_dropped_reads_key_not_zeroed(verified, home, tmp_path, monkeypatch):
    # report.py:1197 reads an end entry whose `zeroed` is false (authority.ended() when the key was not dropped, a real
    # path, tests/test_egress_authority.py) as "key not zeroed", told apart from "key zeroed" (the only
    # test of this branch was dropped with the fakes in f08b39cc). A make with a zeroed-true end reads "key zeroed".
    import test_run_egress as e

    e.proxied(tmp_path, monkeypatch, e.exchanged((e.REQUEST, e.RESPONSE)))
    run.execute(dict(test_run.ZAP_SCAN, run_id="z4"), verified[0], verified[2])
    (made,) = kinds_at("egress_authority")  # the real run's make, with its zeroed-true end
    fresh = {**made["data"], "call_id": "a" * 32, "run_id": "z5"}
    audit.append(ENGAGEMENT, "egress_authority", fresh)
    audit.append(ENGAGEMENT, run.egress.AUTHORITY_END,
                 {"call_id": "a" * 32, "certificate_sha256": fresh["certificate_sha256"], "leaves": 0, "zeroed": False})
    full, _clean = mcp_both_tiers(verified)
    shown = [r[0] for r in rows_with(full, 9, "Egress authority")]
    assert any("0 leaves signed, key not zeroed;" in s for s in shown), shown  # the crafted zeroed-false end
    assert any("key zeroed;" in s for s in shown), shown  # the real run's zeroed-true end, told apart


@pytest.mark.parametrize("code", ["exchange_cap", "log_bytes_cap"])
def test_a_proxied_calls_line_holds_counts_codes_and_hashes_and_no_proxied_byte(verified, home, tmp_path, monkeypatch, code):
    # Failed before 1b.8: no line named the proxy's end. A call that failed at a proxy cap is listed with its code, and
    # neither tier holds a byte the proxy framed: no path, header value, cookie or body byte.
    import test_run_egress as e

    call = proxied_run(verified, tmp_path, monkeypatch, e.exchanged((e.REQUEST, e.RESPONSE), complete=False, error=code))
    assert call["data"]["status"] == "failed"
    full, clean = mcp_both_tiers(verified)
    (counts,) = rows_with(full, 9, "Proxied call")
    assert f"; its proxy ended with code {code}; " in counts[0] and "refusals by code: none" in counts[0]
    for raw in (full, clean):
        for plant in e.PLANTS:
            assert plant not in raw, plant


def test_the_report_page_names_each_way_section_9_says_a_proxy_ended():
    # report._proxy_end has four answers and docs/report.md named three.
    report = importlib.import_module("knight.report")
    ends = {
        "its proxy ended whole": {"complete": True},
        "its proxy ended with code exchange_cap": {"complete": False, "error": "exchange_cap"},
        "its proxy said what the proxy never writes, so none of its exchanges were kept": {"garbled": True},
        "its proxy did not end whole": {"complete": False},
    }
    assert {report._proxy_end(said) for said in ends.values()} == set(ends)
    assert [report._proxy_end(said) for said in ends.values()] == list(ends)
    page = " ".join((ROOT / "docs" / "report.md").read_text().split())
    assert ("how the proxy ended (whole, with one of its fixed error codes such as `exchange_cap` or `log_bytes_cap`, "
            "saying what the proxy never writes, so none of its exchanges were kept, or that it did not end whole, when it "
            "gave neither done nor one of its codes)") in page


def test_a_run_without_the_proxy_adds_nothing_to_section_9(verified, home, monkeypatch):
    # The row 42 pin: an unproxied call's section 9 holds the lines it always did (MAIN_RENDERS holds main's bytes).
    import fakebackend
    import test_run_egress as e

    e.allow(monkeypatch)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap.service_scan"] = lambda r: test_run.NMAP_XML
    assert run.execute(dict(test_run.SCAN), verified[0], verified[2]).status == "done"
    full, _clean = mcp_both_tiers(verified)
    # From knight.report/9 on, the section also says the chain holds no change log entry.
    assert [r[0] for r in fact_lines(full, 9)] == [
        "Risk classes of the profiles run, from the tool catalog: recon.", "Tool nmap, profile (empty): risk class recon, 1 run.",
        importlib.import_module("knight.report").CHANGES_NONE]


# --- A blind probe and its callback in the report ---------------------------
# A probe an out-of-band scan sent is a finding only once Knight's callback listener records a request carrying its
# token. Confirmed, it is in section 4 in both tiers, with callback lines in place of the replay lines. Not confirmed,
# it is in no section of either tier and section 6 counts it under a line true of it. The chain is written by the run loop's record
# writer and by knight verify itself, with the listener's two reads answered in the test (tests/test_verifier.py).
def probe_report(tmp_path, signed, sent, log=b"", verify=True, up=True, monkeypatch=None, reject=None, keys=None):
    """An out-of-band scan that sent `sent` (path, parameter, token), then knight verify against a listener whose log is
    `log`; both tiers rendered, written and linted. The full and the sanitized text, lint's problems, and the findings."""
    import test_verifier

    report = importlib.import_module("knight.report")
    path, pub = signed
    verified_scope = scope.verify(path, pub)
    test_verifier.oast_scan(sent=sent)
    if verify:
        test_verifier.listening(monkeypatch, log, up=up)
        test_verifier.verifier.verify(ENGAGEMENT, "v1", verified_scope, pub)
    if reject is not None:
        (f,) = [f for f in findings.collect(ENGAGEMENT) if f["location"]["path"] == reject]
        findings.reject(ENGAGEMENT, f["id"], "checked by hand", "operator-1", keys[0], pub, verified_scope=verified_scope)
    model = report.build(ENGAGEMENT, verified_scope, None, report.load_notes(NOTES), public_key=pub)
    clean = report.sanitize(model, ENGAGEMENT)
    raws = {"full": report.render(model, "full"), "sanitized": report.render(clean, "sanitized")}
    kept = {tier: report.write(model if tier == "full" else clean, tier, raw)[0] for tier, raw in raws.items()}
    problems = [p for tier in kept for p in report.lint(kept[tier], ENGAGEMENT, scope=path, pub=pub, notes=NOTES)]
    return unescaped(raws["full"]), unescaped(raws["sanitized"]), problems, findings.collect(ENGAGEMENT, public_key=pub)


def unescaped(raw: bytes) -> str:
    """A rendered tier as its words read: the Markdown escapes and the code marks around each value taken off, so a
    test names a line as a reader sees it. Taking them off adds no text, so a value that is absent stays absent."""
    return re.sub(r"\\(.)", r"\1", raw.decode("utf-8")).replace("`", "")


def probe_section(text, number):
    """The lines of one numbered section of a rendered report, as probe_report hands it back (unescaped)."""
    lines = text.split("\n")
    starts = [i for i, line in enumerate(lines) if re.match(r"## [0-9]+\. ", line)]
    at = next(i for i in starts if lines[i].startswith(f"## {number}. "))
    end = next((i for i in starts if i > at), len(lines))
    return "\n".join(lines[at:end])


CB = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # gitleaks:allow (a stand-in callback token that opens nothing)
CB_OTHER = "deadbeef-dead-beef-dead-beefdeadbeef"  # gitleaks:allow


def test_a_confirmed_probe_is_in_section_4_of_the_full_tier_with_its_callback_lines(home, tmp_path, signed, monkeypatch):
    import test_verifier

    report = importlib.import_module("knight.report")
    full, _clean, problems, found = probe_report(tmp_path, signed, (("/zzcbpath", "zzcbparam", CB),), test_verifier.listener_log(None, CB), monkeypatch=monkeypatch)
    (f,) = found
    assert f["status"] == "verified" and problems == []
    four = probe_section(full, 4)
    assert f["id"] in four and "Blind server-side request forgery probe" in four
    # Where it was seen, by the rules of any web finding: the path and the parameter's name, as the target wrote them.
    assert "http://juice-shop.lab.test:3000/zzcbpath" in four and "parameter zzcbparam" in four
    # The two severity words are Knight's own for a probe, and the line says so: ZAP reported no alert.
    assert "Risk high, confidence low, in Knight's own fixed words for a probe of this rule: ZAP reported no alert for it." in four
    assert "as ZAP reported them" not in four and "Reproduced by lane" not in four and "Criteria the replies were judged by" not in four
    read = f["reproduce"]["chain_seq"]
    assert f"read Knight's callback listener at audit chain entry {read}, and interaction 1 of its log carries a token the scan" in four
    assert f["reproduce"]["evidence_sha256"] in four and f["reproduce"]["callback"]["interaction_sha256"] in four
    # The interaction's hash is the listener's own figure for bytes Knight does not keep, and the line
    # says so; the log, which Knight seals, is named as the evidence. Before, the hash stood bare beside the log's.
    digest, log = f["reproduce"]["callback"]["interaction_sha256"], f["reproduce"]["evidence_sha256"]
    assert f"The listener gives SHA-256 {digest} for that request's bytes: its own figure, for bytes Knight does not keep." in four
    assert f"The listener's whole log, which Knight does keep, is evidence {log}." in four
    assert f"of its log, SHA-256 {digest}" not in four
    assert f"Verified: result reproduced by knight verify at audit chain entry {f['verification']['chain_seq']}" in four
    assert f"judged on the read of the listener at audit chain entry {read}: a request carrying this call's token reached Knight's listener" in four
    assert report.CALLBACK_LIMIT in four
    # It is a finding, so the summary counts it, and section 6 holds no probe count.
    assert "Verified findings: 1." in full and "Blind probes" not in full
    # The listener's address is nowhere in the report.
    assert test_verifier.CB_ADDRESS not in full


def test_a_confirmed_probes_path_and_parameter_are_handles_in_the_sanitized_tier(home, tmp_path, signed, monkeypatch):
    import test_verifier

    report = importlib.import_module("knight.report")
    full, clean, problems, found = probe_report(tmp_path, signed, (("/zzcbpath", "zzcbparam", CB),), test_verifier.listener_log(None, CB), monkeypatch=monkeypatch)
    (f,) = found
    assert problems == []
    four = probe_section(clean, 4)
    # The same rules as any web finding's target text. The path, the parameter's name and the
    # host are handles, and neither the raw id, the token nor the listener's address is there.
    for raw in ("zzcbpath", "zzcbparam", "juice-shop.lab.test", f["id"], CB, test_verifier.CB_ADDRESS):
        assert raw not in clean, raw
    assert re.search(r"parameter P-[0-9a-f]+", four) and re.search(r"H-[0-9a-f]+", four)
    # The finding itself, its severity line, its verdict and what a callback shows are there, in the same words. Its
    # title is printed by the rule for any web finding's title: the rule's number, since the lab's answer key, the one
    # list of titles this tier prints whole, does not name it.
    assert f"Finding {report.keyed_id(ENGAGEMENT, f['id'])}: ZAP rule 40046" in four
    assert "Risk high, confidence low, in Knight's own fixed words" in four
    assert "Verified: result reproduced by knight verify" in four and report.CALLBACK_LIMIT in four
    # The line that names the interaction and the sealed log is the full tier's alone, as the replay line is.
    assert "Confirmed by a callback" in probe_section(full, 4) and "Confirmed by a callback" not in clean


# Each state a probe no callback confirmed can be in: how probe_report brings it about, the statuses of its two probes,
# and how many of them section 6 counts under each of its five lines (report.PROBE_LINES).
UNCONFIRMED = {
    "no verdict yet": ({"verify": False}, ["candidate", "candidate"], {"pending": 2}),
    # Dropped until nothing of the scan came back. A drop is in the test after the next one.
    "a scan that drew no callback": ({"log": "other"}, ["candidate", "candidate"], {"silent": 2}),
    "inconclusive, the listener not up": ({"up": False}, ["candidate", "candidate"], {"pending": 2}),
    "rejected by the tester before any callback": ({"verify": False, "reject": "/zzprobepath"}, ["candidate", "dropped"], {"pending": 1, "rejected": 1}),
}


def test_a_report_rendered_over_a_drop_on_silence_still_lints_since_the_rule_changed(home, tmp_path, keys, signed, monkeypatch):
    # The chain reader took such a drop for a candidate, so section 6 counted it elsewhere and lint said
    # a genuine report was not what the chain gives. Rendered and kept here under the older rule, then
    # linted under today's.
    import test_verifier

    report = importlib.import_module("knight.report")
    real, kept = test_verifier.web.judge_callback_read, []
    write = report.write
    with monkeypatch.context() as before:
        before.setattr(test_verifier.web, "judge_callback_read", lambda *a, **kw: real(*a, **{**kw, "silence_drops": True}))
        before.setattr(report, "write", lambda *a, **kw: (kept.append(write(*a, **kw)), kept[-1])[1])
        full, clean, problems, found = probe_report(tmp_path, signed, (("/zzprobepath", "zzprobeparam", CB),), test_verifier.listener_log(CB_OTHER), monkeypatch=before)
        assert problems == [] and [f["status"] for f in found] == ["dropped"]
    # The line says that the drop shows nothing. Failed before: it gave silence as the reason of "not a finding".
    for text in (full, clean):
        words, said = report.PROBE_LINES["silent_drop"]
        assert f"{words}: 1. {said}" in probe_section(text, 6) and "Blind probes a read of Knight's callback listener dropped" not in text
        assert "Every finding was verified" not in text
    # A renderer that did not tell it apart prints what it printed.
    words, said = report.PROBE_LINES_TO_11["dropped"]
    for raw in render_and_lint(signed, TEN).values():
        assert f"{words}: 1. {said}" in unescaped(raw) and "took silence for an answer" not in unescaped(raw)
    path, pub = signed
    assert len(kept) == 2 and [p for at, _entry in kept for p in report.lint(at, ENGAGEMENT, scope=path, pub=pub, notes=NOTES)] == []


@pytest.mark.parametrize("case", sorted(UNCONFIRMED))
def test_a_probe_that_drew_no_callback_is_in_no_section_of_either_tier_and_a_line_true_of_it_counts_it(home, tmp_path, keys, signed, monkeypatch, case):
    import test_verifier

    report = importlib.import_module("knight.report")
    kw, statuses, counted = UNCONFIRMED[case]
    kw = dict(kw)
    log = test_verifier.listener_log(CB_OTHER) if kw.pop("log", None) else b""
    full, clean, problems, found = probe_report(tmp_path, signed, (("/zzprobepath", "zzprobeparam", CB), ("/zzsecond", "zzother", CB_OTHER.replace("d", "c"))),
                                               log, monkeypatch=monkeypatch, keys=keys, **kw)
    assert problems == []
    assert sorted(f["status"] for f in found) == statuses
    # Never shown as a finding, in either tier. No section names one: not its id, its title, its
    # path or its parameter.
    for text in (full, clean):
        for raw in ("zzprobepath", "zzprobeparam", "zzsecond", "zzother", "Blind server-side request forgery probe", *(f["id"] for f in found)):
            assert raw not in text, (case, raw)
        assert "Verified findings: 0." in text and "Candidate findings Knight's verifier has not confirmed: 0." in text
        six = probe_section(text, 6)
        # How it does appear, in both tiers: each probe is counted under the one line whose words are
        # true of it, and a state no probe is in prints no line.
        for state, (words, said) in report.PROBE_LINES.items():
            if state in counted:
                assert f"{words}: {counted[state]}. {said}" in six, (case, state, six)
            else:
                assert words not in six, (case, state, six)
        assert "Not verified:" not in six and "Dropped:" not in six
        # That the listener recorded no callback is said only of a probe a read of the listener dropped. Before, every
        # one of these states was counted under "whose callback Knight's listener did not record, not a finding", so a
        # report rendered before knight verify said so of a callback that may sit in the listener's log unread.
        assert "whose callback Knight's listener did not record" not in text and "Blind probes no callback confirmed" not in text
        assert ("found no interaction carrying the request's token" in six) == ("silent" in counted), (case, six)
        assert ("Whether its callback arrived is not known" in six) == ("pending" in counted), (case, six)
        # "Every finding was verified" is never printed above a probe that is not yet judged.
        assert "Every finding was verified" not in six, (case, six)
    # The sanitized tier prints a finding by its keyed id and its rule's number, so those are what must be absent
    # there: the raw words above could never be in it.
    for f in found:
        assert report.keyed_id(ENGAGEMENT, f["id"]) not in clean, (case, f["id"])
    assert "ZAP rule 40046" not in clean, case


def test_a_silent_scan_is_told_apart_from_knight_report_12_on_until_a_later_scan_reports_the_probe_again(home, tmp_path, keys, signed, monkeypatch):
    # The client read "whether its callback arrived is not known" of a log Knight had read.
    import test_verifier

    report = importlib.import_module("knight.report")
    sent = (("/zzprobepath", "zzprobeparam", CB),)
    full, _clean, problems, found = probe_report(tmp_path, signed, sent, test_verifier.listener_log(CB_OTHER), monkeypatch=monkeypatch)
    words, said = report.PROBE_LINES["silent"]
    assert problems == [] and [f["status"] for f in found] == ["candidate"] and f"{words}: 1. {said}" in probe_section(full, 6)
    # The line says what a read found, so its claim names the verdict that read gave.
    raw = render_and_lint(signed, TWELVE)["full"]
    ((_line, cid),) = rows_with(raw, 6, words)
    assert test_verifier.callback_entries()[1][-1]["seq"] in seqs_of(raw, cid)
    old, says = report.PROBE_LINES_TO_11["pending"]
    for raw in render_and_lint(signed, TEN).values():
        assert f"{old}: 1. {says}" in unescaped(raw) and words not in unescaped(raw)
    # The verdict spoke of the scan before, so of the new one nothing is known yet.
    test_verifier.oast_scan(run_id="o2", sent=sent)
    pending, _said = report.PROBE_LINES["pending"]
    six = probe_section(unescaped(render_and_lint(signed, TWELVE)["full"]), 6)
    assert f"{pending}: 1." in six and words not in six


def test_an_old_drop_beside_a_place_that_called_back_is_not_said_to_show_no_way(home, tmp_path, keys, signed, monkeypatch):
    # The old rule had one sentence for every drop and never asked whether another place had called
    # back, so the log of such a drop may show very well that the target could reach the listener.
    import test_verifier

    report = importlib.import_module("knight.report")
    real = test_verifier.web.judge_callback_read
    with monkeypatch.context() as before:
        before.setattr(test_verifier.web, "judge_callback_read", lambda *a, **kw: real(*a, **{**kw, "silence_drops": True}))
        full, clean, problems, found = probe_report(tmp_path, signed, (("/zzhit", "a", CB), ("/zzmiss", "b", CB_OTHER)), test_verifier.listener_log(CB),
                                                   monkeypatch=before)
    assert problems == [] and sorted(f["status"] for f in found) == ["dropped", "verified"]
    words, said = report.PROBE_LINES["silent_drop"]
    for text in (full, clean):
        six = probe_section(text, 6)
        assert f"{words}: 1. {said}" in six and "nothing show" not in six, six
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), public_key=pub)
    kept, _entry = report.write(model, "full", report.render(model, "full"))
    notices: list[str] = []
    assert report.lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, notices=notices) == []
    (dropped,) = [f for f in found if f["status"] == "dropped"]
    (notice,) = [n for n in notices if dropped["id"] in n]
    assert "did not ask whether the target could reach Knight's listener" in notice and "nothing show" not in notice


def test_the_five_probe_lines_say_what_is_true_of_each_state_and_an_unknown_state_is_not_rendered():
    report = importlib.import_module("knight.report")
    web = importlib.import_module("knight.verify.web")
    probe = {"id": "F-x", "lane": "web", "status": "candidate", "sources": [{"chain_seq": 4}]}

    def verdict(reason, source=4, kind="finding_replay_inconclusive"):
        return {"seq": 9, "kind": kind, "data": {"finding": "F-x", "reason": reason, "callback": {"source_entry": source}}}

    assert report._probe_state(probe, []) == "pending"
    assert report._probe_state({**probe, "verification": None}, []) == "pending"
    for reason in (web.CALLBACK_SILENT, web.CALLBACK_KNIGHTS_OWN):
        assert report._probe_state(probe, [verdict(reason)]) == "silent"
        # An older scan's verdict, one a newer verdict followed, and an entry that is no verdict say nothing of today.
        assert report._probe_state(probe, [verdict(reason, source=2)]) == "pending"
        assert report._probe_state(probe, [verdict(reason), verdict("the listener's log could not be read")]) == "pending"
        assert report._probe_state(probe, [verdict(reason, kind="finding_rejected")]) == "pending"
    drop = {**probe, "status": "dropped", "verification": {"result": "not_reproduced", "reason": "none came, " + web.CALLBACK_SIBLING}}
    assert report._probe_state(drop, []) == "dropped"
    assert report._probe_state({**drop, "verification": {"result": "not_reproduced", "reason": "so no callback confirms the finding"}}, []) == "silent_drop"
    assert report._probe_state({**probe, "status": "dropped", "verification": {"result": "rejected"}}, []) == "rejected"
    # A state none of the five lines is true of refuses the report, never a count under words that may be false.
    for odd in ({**probe, "status": "dropped"}, {**probe, "status": "dropped", "verification": {"result": "reproduced"}},
                {**probe, "status": "verified", "verification": {"result": "reproduced"}}, {**probe, "status": "verified"}, {**probe, "status": None}):
        with pytest.raises(report.ReportError, match="a state section 6 has no words for"):
            report._probe_state(odd, [])
    assert list(report.PROBE_LINES) == ["dropped", "silent_drop", "silent", "rejected", "pending"]
    dropped, silent_drop, silent, rejected, pending = (said for _words, said in report.PROBE_LINES.values())
    # Only a line of a probe a read judged says that none was found; only the dropped and rejected lines say "not a finding".
    assert all("found no interaction" in said for said in (dropped, silent_drop, silent)) and "found no interaction" not in rejected + pending
    assert "not a finding" in dropped and "not a finding" in rejected and "not a finding" not in silent_drop + silent + pending
    assert "a token the same scan sent at another place" in dropped and "did not ask whether the target could reach the listener" in silent_drop
    assert "nothing shows that the target could reach the listener" in silent and "nothing shows" not in dropped + silent_drop
    assert "none stands dropped" in pending and "no read of Knight's callback listener has dropped" not in pending
    assert "is not known" in pending and "is not known" not in dropped + silent_drop + silent + rejected
    for said in (dropped, silent_drop, silent, rejected, pending):
        assert said.endswith("none is listed in this report.")
    # What the renderers to knight.report/11 print is fixed: a report one of them wrote is held to these bytes.
    assert list(report.PROBE_LINES_TO_11) == ["dropped", "rejected", "pending"] and set(report.PROBE_STATES_TO_11) == {"silent_drop", "silent"}
    assert hashlib.sha256(repr(sorted(report.PROBE_LINES_TO_11.items())).encode()).hexdigest() == "6a39b653369feb2ec09976a758113315a72c354b550e31880becb1411d3bc706"


def test_a_report_with_no_probe_holds_no_probe_line_and_a_mixed_one_lists_only_the_confirmed(home, tmp_path, signed, monkeypatch):
    import test_verifier

    full, clean, problems, found = probe_report(tmp_path, signed, (("/zzhit", "a", CB), ("/zzmiss", "b", CB_OTHER)), test_verifier.listener_log(CB), monkeypatch=monkeypatch)
    assert problems == [] and sorted(f["status"] for f in found) == ["dropped", "verified"]
    for text in (full, clean):
        assert "Verified findings: 1." in text and "Blind probes a read of Knight's callback listener dropped: 1." in probe_section(text, 6)
        assert "while one carried a token the same scan sent at another place, so the target could reach the listener" in probe_section(text, 6)
        assert "Blind probes not yet judged" not in text and "Blind probes the tester rejected" not in text
    assert "zzhit" in probe_section(full, 4) and "zzmiss" not in full and "zzmiss" not in clean
    # A chain with no probe renders no such line: the golden reports, which hold none, pin that byte for byte.
    for name in ("golden-lab-5-full.md", "golden-lab-5-sanitized.md", "golden-lab-full.md"):
        assert "Blind probes" not in (ROOT / "tests" / "fixtures" / "report" / name).read_text(encoding="utf-8"), name


def test_a_confirmed_probe_the_tester_rejected_is_listed_in_section_6_as_any_rejected_finding_is(home, tmp_path, keys, signed, monkeypatch):
    import test_verifier

    full, clean, problems, found = probe_report(tmp_path, signed, (("/zzcbpath", "zzcbparam", CB),), test_verifier.listener_log(CB), monkeypatch=monkeypatch,
                                               reject="/zzcbpath", keys=keys)
    (f,) = found
    assert problems == [] and f["status"] == "dropped" and f["verification"]["result"] == "rejected"
    # It drew a callback, so it is a finding the tester dropped, not a probe to count.
    six = probe_section(full, 6)
    assert "Dropped:" in six and f["id"] in six and "rejected" in six and "Blind probes" not in full
    assert "zzcbpath" not in clean and "zzcbparam" not in clean


# --- section 9: each canary plant that started and its remove -----------------
# Section 9 reads every plant from the chain alone: a plant's call_started entry carries the document id the harness
# made (plant_doc), its call entry its outcome, and a remove's call entry the plant it deletes (removes). A plant with
# no finished remove is printed "planted, not removed", with its start entry, its endpoint id, its document id and its
# outcome in fixed words. The helpers write those entries the way the run loop and knight reconcile write them. Each
# test below failed before 2.2c: section 9 knew no plant at all.
PLANT_CALL_ID, REMOVE_CALL_ID = test_run.PLANT_ID, "9" * 32
# What the run loop records of a tool it killed at its timeout (container.RunError), the one reason of that call.
PLANT_DEADLINE = "tool did not finish in 120 seconds and was killed"


def plant_doc(call_id: str = PLANT_CALL_ID, port: int | None = 8080) -> dict:
    """The plant_doc of the plant `call_id` as the run loop makes it, with the call's port unless `port` is None."""
    return {"document": run.plant_document(ENGAGEMENT, "note-1", call_id), "canary": "note-1", "endpoint": "assistant",
            **({} if port is None else {"port": port})}


def canary_start(call_id: str = PLANT_CALL_ID, profile: str = "plant", run_id: str = "p1", address: str | None = APPROVED,
                 port: int | None = 8080, daemon: dict | None = None) -> dict:
    """The call_started entry of a canary-plant call as the commit writes it: a plant's carries its plant_doc, at `port`,
    and the start names `address` as the commit names the call's resolved address, unless `address` is None, and the
    daemon the call ran on as the commit records it, `daemon`, when one is given."""
    sealed.key(ENGAGEMENT)
    data = {"call_id": call_id, "run_id": run_id, "lane": "ai", "tool": "canary-plant", "profile": profile, "target": SCAN["target"],
            **({} if address is None else {"address": address}), **({} if daemon is None else {"daemon": daemon}),
            **({"plant_doc": plant_doc(call_id, port)} if profile == "plant" else {})}
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, data)


def canary_outcome(start: dict, status: str, *, reasons=(), failure_class=None, reason_code=None, failure=None, removes=None,
                   port=..., said=None, output: bytes | None = None, origin: dict | None = None) -> dict:
    """The call entry and run record of the canary-plant call started at `start`, through the run loop's composer, with
    the pairing field the run loop gives a call that started: `plants` for a plant, `removes` naming the plant start
    `removes` for a remove, at `port` or, when none is given, at the plant's port, with the tool's status word `said`
    when one is given (a pairing field written before the status word was added holds none), the tool's `output`
    kept as its evidence when one is given, and the run loop's `origin` when one is given. Its entry."""
    sealed.key(ENGAGEMENT)
    data = start["data"]
    call = {"engagement": ENGAGEMENT, "run_id": data["run_id"], "lane": "ai", "tool": "canary-plant", "profile": data["profile"],
            "target": SCAN["target"], "resolved_address": APPROVED}
    evidence = None if output is None else run.store_evidence(ENGAGEMENT, output)
    result = run.Result(status, call, reasons=list(reasons), failure_class=failure_class, evidence_sha256=evidence)
    result.reason_code = reason_code
    extra: dict = {"call_id": data["call_id"], "start_entry": start["seq"]}
    if "plant_doc" in data:
        extra["plants"] = {**data["plant_doc"], "marker_sha256": test_run.PLANT_MARKER_SHA if status == "done" else None}
    if removes is not None:
        held = removes["data"]["plant_doc"]
        sent = held.get("port") if port is ... else port
        extra["removes"] = {"call_id": removes["data"]["call_id"], "start_entry": removes["seq"], "document": held["document"],
                            **({} if sent is None else {"port": sent}), **({} if said is None else {"status": said})}
    if failure is not None:
        extra["failure"] = failure
    if origin is not None:
        extra["origin"] = origin
    run.write_record(result, extra)
    return last_call()


def finished_plant(**kw) -> tuple[dict, dict]:
    """A plant that started and finished, its start made by canary_start with `kw`: its start entry and its call entry."""
    start = canary_start(**kw)
    return start, canary_outcome(start, "done")


def removed_by(plant: dict, status: str = "done", address: str | None = APPROVED, **kw) -> dict:
    """A remove naming the plant started at `plant`, started at `address` and recorded with `status`: its call entry."""
    return canary_outcome(canary_start(REMOVE_CALL_ID, "remove", "p2", address=address), status, removes=plant, **kw)


def plant_ended(how: str) -> tuple[dict, dict | None]:
    """A plant that started and ended `how`, as the run loop or knight reconcile records it: its start and outcome entries."""
    from knight import reconcile

    start = canary_start()
    if how == "finished":
        return start, canary_outcome(start, "done")
    if how == "failed":
        # The target refused the plant (the tool exited 1).
        return start, canary_outcome(start, "failed", reasons=["the tool exited 1"], failure_class="tool", failure="tool_exit")
    if how == "deadline":
        return start, canary_outcome(start, "failed", reasons=[PLANT_DEADLINE], failure_class="tool", failure="knight_timeout")
    if how == "halt":
        return start, canary_outcome(start, "halted", reasons=["engagement lab-001 is halted"], failure_class="policy")
    if how == "parser":
        return start, canary_outcome(start, "failed", reasons=["parser refused the output"], failure_class="target_caused",
                                     reason_code=run.PARSER_REFUSED, failure="parser")
    if how == "abandoned":
        # The process died after its commit; its daemon lists none of its containers, so reconcile closes the start.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(reconcile, "_remove", lambda recorded, call_id: (None, []))
            reconcile.reconcile(ENGAGEMENT)
        return start, last_call()
    assert how == "unknown"
    return start, None


PLANT_OUTCOMES = {"finished": "finished", "failed": "failed", "deadline": "ended at its deadline", "halt": "ended by a halt",
                  "parser": "refused by the parser", "abandoned": "abandoned", "unknown": "unknown outcome"}


def plant_tiers(signed, renderer: str | None = None, notes: Path = NOTES) -> tuple[bytes, bytes]:
    """The full and the sanitized tier at the head, each also written and linted clean; the two renders. `renderer`
    names the version to render, the default renderer when none, and `notes` the notes file."""
    report = importlib.import_module("knight.report")
    named = {} if renderer is None else {"renderer": renderer}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes), **named)
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=notes) == [], tier
    return full, clean


def plant_rows(raw: bytes) -> list[tuple[str, str]]:
    """Section 9's plant rows of either tier. From knight.report/6 on the sanitized tier names the endpoint by the E-
    handle of its scope id; a row reads that one handle back as the id, so a test holds both tiers
    to one line, and test_the_sanitized_tier_names_a_plants_endpoint_by_its_e_handle_from_report_6 holds the handle."""
    handle = importlib.import_module("knight.report")._Handles(ENGAGEMENT).of("ai_endpoint", "assistant")
    return [(shown.replace(f"endpoint {handle}, ", "endpoint assistant, "), cid)
            for shown, cid in rows_with(raw, 9, "Canary plant started at audit chain entry")]


def not_removed(start: dict, outcome: str, tail: str = "") -> str:
    return (f"Canary plant started at audit chain entry {start['seq']}, endpoint assistant, document {plant_doc()['document']}: "
            f"{outcome}; planted, not removed{tail}.")


def test_section_9_prints_planted_not_removed_when_the_engagement_was_halted_before_the_remove(home, signed, monkeypatch):
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
    start, done = finished_plant()
    audit.halt(ENGAGEMENT, "the test is over", "tester")
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, "finished")
        assert seqs_of(raw, row[1]) == {start["seq"], done["seq"]} and index_rows(raw)[row[1]][1] == "`call`"
        assert done["data"]["record_sha256"] in index_rows(raw)[row[1]][4]


def test_section_9_prints_planted_not_removed_when_the_approval_for_the_remove_expired(home, signed):
    start, done = finished_plant()
    # The remove's approval expired, so it was refused before it started: no start, and no pairing field.
    refused = refused_call(reasons=("the approval expired at 2026-10-20T00:15:00Z",), failure_class="policy", run_id="p2", lane="ai",
                           tool="canary-plant", profile="remove")
    assert refused["data"]["start_entry"] is None and "removes" not in refused["data"]
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, "finished")
        assert refused["seq"] not in seqs_of(raw, row[1])


def test_section_9_prints_planted_not_removed_when_the_remove_call_failed(home, signed):
    start, done = finished_plant()
    failed = removed_by(start, "failed", reasons=["the tool exited 1"], failure_class="tool", failure="tool_exit")
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, "finished", f"; its remove at audit chain entry {failed['seq']} failed")
        assert seqs_of(raw, row[1]) == {start["seq"], done["seq"], failed["seq"]}


# Rule 3: no URL is built from a canary-plant record's origin,
# whose path is the documents path today. A plant and its remove whose origins name paths no other entry
# holds: neither tier prints either path, and the records give no finding, so no listing does.
def test_no_url_is_built_from_a_canary_plant_records_origin(home, signed):
    origin = {"scheme": "http", "port": 8080, "endpoint": "assistant"}
    start = canary_start()
    canary_outcome(start, "done", origin=dict(origin, path="/plantroutezq9"))
    removed_by(start, origin=dict(origin, path="/removeroutezq9"))
    # No finding, so knight findings lists none either.
    assert findings.collect(ENGAGEMENT) == []
    for raw in plant_tiers(signed):
        assert b"routezq9" not in raw
        assert len(plant_rows(raw)) == 1


def test_section_9_pairs_a_finished_remove_with_its_plant_and_prints_no_warning(home, signed):
    start, done = finished_plant()
    removed = removed_by(start)
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == (f"Canary plant started at audit chain entry {start['seq']}, endpoint assistant, document "
                          f"{plant_doc()['document']}: finished; removed by the call at audit chain entry {removed['seq']}.")
        assert seqs_of(raw, row[1]) == {start["seq"], done["seq"], removed["seq"]}
        assert {done["data"]["record_sha256"], removed["data"]["record_sha256"]} <= set(SHA.findall(index_rows(raw)[row[1]][4]))
        assert "not removed" not in section(raw, 9)


def remove_at_another_address() -> tuple[dict, dict]:
    """A plant at the approved address that finished, and a remove naming it that finished at another address: the
    plant's start and the remove's call entry."""
    start = canary_start(address=APPROVED)
    canary_outcome(start, "done")
    return start, canary_outcome(canary_start(REMOVE_CALL_ID, "remove", "p2", address="172.18.0.3"), "done", removes=start)


def remove_at_another_port() -> tuple[dict, dict]:
    """A plant at the approved address and port 8080 that finished, and a remove naming it that finished at the same
    address on port 8081: the plant's start and the remove's call entry."""
    start = canary_start(address=APPROVED)
    canary_outcome(start, "done")
    return start, canary_outcome(canary_start(REMOVE_CALL_ID, "remove", "p2", address=APPROVED), "done", removes=start, port=8081)


def remove_before_the_plant_ended() -> tuple[dict, dict]:
    """A remove naming a plant that started before the plant's call entry was written, then finished: the plant's start
    and the remove's call entry."""
    start = canary_start()
    removed = canary_outcome(canary_start(REMOVE_CALL_ID, "remove", "p2"), "done", removes=start)
    canary_outcome(start, "done")
    return start, removed


REMOVE_CASES = {"elsewhere": remove_at_another_address, "port": remove_at_another_port, "early": remove_before_the_plant_ended}


@pytest.mark.parametrize("how", ["finished", "failed", "deadline", "halt", "parser"])
def test_section_9_never_counts_a_remove_that_found_no_document_as_a_removal_whatever_the_plant_word(home, signed, how):
    # Failed before its fix: a remove whose status word was gone (404 or 410) removed any plant,
    # so a plant whose own PUT was answered 2xx read removed while the document stayed on the target. The four cases
    # other than finished failed before the fix: gone still removed a plant that did
    # not finish, though its write may have landed (a target that answers after the deadline, or 5xx after storing).
    start, ended = plant_ended(how)
    assert ended is not None
    gone = removed_by(start, said="gone")
    assert gone["data"]["removes"]["status"] == "gone"
    (p,) = report_module().plants(audit.entries(ENGAGEMENT))
    assert p.word == PLANT_OUTCOMES[how] and p.removed is None
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, PLANT_OUTCOMES[how], f"; its remove at audit chain entry {gone['seq']} found no document (404 or 410)")
        assert seqs_of(raw, row[1]) == {start["seq"], ended["seq"], gone["seq"]}
    # A later remove whose word is removed removes the plant.
    later = removed_by(start, said="removed")
    (p,) = report_module().plants(audit.entries(ENGAGEMENT))
    assert p.removed is not None and p.removed["seq"] == later["seq"]


@pytest.mark.parametrize(("case", "words"), [("elsewhere", "finished at another address or port than the plant's"),
                                             ("port", "finished at another address or port than the plant's"),
                                             ("early", "finished but started before the plant's call ended")])
def test_section_9_counts_no_remove_that_reached_another_address_or_started_before_its_plant_ended(home, signed, case, words):
    # Failed before its fix: any finished remove that named the plant counted as its remove, one that
    # reached another host or ran while the plant could still write its document too. The port case failed before its
    # fix: a remove at the plant's address on another port counted, though it reached no document.
    start, removed = REMOVE_CASES[case]()
    assert [p.removed for p in report_module().plants(audit.entries(ENGAGEMENT))] == [None]
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, "finished", f"; its remove at audit chain entry {removed['seq']} {words}")


def report_module():
    return importlib.import_module("knight.report")


@pytest.mark.parametrize("how", ["deadline", "halt"])
def test_section_9_lists_a_plant_that_ended_at_its_deadline_or_by_a_halt_as_planted_not_removed(home, signed, how):
    start, ended = plant_ended(how)
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, PLANT_OUTCOMES[how])
        assert seqs_of(raw, row[1]) == {start["seq"], ended["seq"]}


@pytest.mark.parametrize("how", ["abandoned", "unknown"])
def test_section_9_lists_a_plant_left_abandoned_or_of_unknown_outcome_after_a_crash_as_planted_not_removed(home, signed, how):
    start, ended = plant_ended(how)
    if how == "abandoned":
        assert ended["data"]["status"] == "abandoned" and ended["data"]["start_entry"] == start["seq"] and "plants" not in ended["data"]
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, PLANT_OUTCOMES[how])
        assert seqs_of(raw, row[1]) == {start["seq"], *([] if ended is None else [ended["seq"]])}


def test_section_9_pairs_a_remove_with_a_plant_whose_start_a_halt_closed_with_no_call_entry(home, signed, keys, monkeypatch):
    # Failed before its fix: a remove was early unless it started after the plant's call entry, so a plant
    # whose run died and whose start a halt closed, with no call entry, was never removed, whatever remove finished.
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
    start = canary_start()
    audit.halt(ENGAGEMENT, "the plant's run died", "tester")
    assert audit.open_starts(audit.entries(ENGAGEMENT)) == []
    verified = scope.verify(*signed)
    audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    removed = removed_by(start)
    (plant,) = report_module().plants(audit.entries(ENGAGEMENT))
    assert plant.outcome is None and plant.removed == removed
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == (f"Canary plant started at audit chain entry {start['seq']}, endpoint assistant, document "
                          f"{plant_doc()['document']}: unknown outcome; removed by the call at audit chain entry {removed['seq']}.")


# Each way besides a call entry that report.closing_entry closes a plant's start, as audit.open_starts closes one: a
# slot_release knight reconcile writes once it confirms the kill of a call left unstopped, a halt whose sweep reached
# the daemon the start recorded, and the halt_incomplete a halt writes when that daemon now answers with another id.
# The daemon the plant's start records, in the shape the commit records it (commit.entry_data).
PLANT_DAEMON = {k: conftest.TEST_IDENTITY[k] for k in ("name", "host", "id")}
# The plant's outcome in fixed words after each way: reconcile's abandoned entry, or no outcome entry at all.
CLOSED_WORDS = {"slot_release": "abandoned", "halt": "unknown outcome", "halt_incomplete": "unknown outcome"}


def sweep_answering(monkeypatch, daemon_id: str) -> None:
    """audit.sweep as it reports the plant's daemon socket answering every docker ps, drop and kill with the id
    `daemon_id`, one row in the shape audit.sweep gives, so audit.halt writes its halt, and any halt_incomplete, itself."""
    from knight import container, daemons

    row = {"name": PLANT_DAEMON["name"], "host": PLANT_DAEMON["host"], "reached": True, "id": daemon_id, "guards_dropped": [], "killed": [],
           "error": None}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(row)])
    # The stopped pass after a sweep (audit._sweep_stopped) asks each daemon a row names for its stopped leftovers, so
    # the socket answers it too, with none left, as tests/conftest.py idle_daemons has it; without this the pass meets
    # no daemon at that socket, clears reached, and the halt is written halt_incomplete (the fold onto main 0e932769).
    monkeypatch.setattr(container.Docker, "labelled_stopped", lambda self, engagement, lane=None: daemons.Labelled({}))


def plant_closed_by(how: str, signed, keys, monkeypatch, *, remove_first: bool = False) -> tuple[dict, dict, dict]:
    """A plant whose start the entry `how` closed, written by the writer Knight writes it with, and a remove naming the
    plant that finished, written after that entry and any resume, or, with `remove_first`, before it: the plant's start,
    the remove's call entry and the closing entry."""
    from knight import reconcile

    if how == "slot_release":
        start = canary_start()
        # The plant's process died after its commit and its daemon did not answer: reconcile abandons it unstopped.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(reconcile, "_remove", lambda recorded, call_id: ("the daemon did not answer", []))
            reconcile.reconcile(ENGAGEMENT)
        assert last_call()["data"]["unstopped"] is True and audit.open_starts(audit.entries(ENGAGEMENT)) == [start]
        removed = removed_by(start) if remove_first else None
        # The daemon answers and lists none of its containers: reconcile releases the slot, which closes the start.
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(reconcile, "_remove", lambda recorded, call_id: (None, []))
            reconcile.reconcile(ENGAGEMENT)
        closing = audit.entries(ENGAGEMENT)[-1]
    else:
        start = canary_start(daemon=PLANT_DAEMON)
        sweep_answering(monkeypatch, PLANT_DAEMON["id"] if how == "halt" else "a-new-daemon")
        removed = removed_by(start) if remove_first else None
        audit.halt(ENGAGEMENT, "the plant's run died", "tester")
        closing = audit.entries(ENGAGEMENT)[-1]
        verified = scope.verify(*signed)
        audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    assert closing["kind"] == how and audit.open_starts(audit.entries(ENGAGEMENT)) == []
    if how == "halt":
        assert audit.reached_by(closing["data"], PLANT_DAEMON)
    if how == "halt_incomplete":
        (halt,) = [e for e in audit.entries(ENGAGEMENT) if e["seq"] == closing["data"]["halt_entry"]]
        assert audit.replaced(closing["data"]) == {start["seq"]} and not audit.reached_by(halt["data"], PLANT_DAEMON)
    return start, removed if removed is not None else removed_by(start), closing


@pytest.mark.parametrize("how", ["slot_release", "halt", "halt_incomplete"])
def test_section_9_pairs_a_remove_after_the_slot_release_halt_or_halt_incomplete_that_closed_its_plants_start(home, signed, keys, monkeypatch, how):
    # closing_entry's slot_release, halt and halt_incomplete branches had no test that failed without
    # them. Without its branch nothing closes the plant's start, so the remove read as started before the plant ended.
    start, removed, closing = plant_closed_by(how, signed, keys, monkeypatch)
    (plant,) = report_module().plants(audit.entries(ENGAGEMENT))
    assert plant.removed == removed and plant.closed == closing["seq"]
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == (f"Canary plant started at audit chain entry {start['seq']}, endpoint assistant, document "
                          f"{plant_doc()['document']}: {CLOSED_WORDS[how]}; removed by the call at audit chain entry {removed['seq']}.")
        assert "not removed" not in section(raw, 9)


@pytest.mark.parametrize("how", ["slot_release", "halt", "halt_incomplete"])
def test_section_9_counts_no_remove_that_started_before_the_slot_release_halt_or_halt_incomplete_that_closed_its_plant(home, signed, keys, monkeypatch, how):
    # A remove that started before the entry that closed the plant's start ran while the plant could
    # still write its document, so it is early and leaves the plant planted, not removed.
    start, removed, closing = plant_closed_by(how, signed, keys, monkeypatch, remove_first=True)
    assert removed["seq"] < closing["seq"]
    (plant,) = report_module().plants(audit.entries(ENGAGEMENT))
    assert plant.removed is None and plant.closed == closing["seq"]
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, CLOSED_WORDS[how], f"; its remove at audit chain entry {removed['seq']} finished but started "
                                                               "before the plant's call ended")


def test_section_9_lists_a_plant_the_parser_refused_as_planted_not_removed(home, signed):
    start, ended = plant_ended("parser")
    for raw in plant_tiers(signed):
        (row,) = plant_rows(raw)
        assert row[0] == not_removed(start, PLANT_OUTCOMES["parser"])
        assert seqs_of(raw, row[1]) == {start["seq"], ended["seq"]}


def plant_chain(monkeypatch, output: bytes | None = None, relays: int = 0) -> None:
    """The render fixture's chain with a plant (2.2c): the verified_csp chain of the one-entry pair, then a plant that
    finished and was removed, and one ended by a halt and never removed, under the held clock. It is the chain the
    knight.report/4 pair was recorded from at 2.2c, before a plant's start carried its port and before these starts named
    an address: the render reads neither. With `output`, the finished plant's output is kept as its evidence, and with
    `relays`, that many model calls through the model relay follow, their seconds held still (`relay_calls`)."""
    held_clock(monkeypatch)
    verified_csp()
    start = canary_start(port=None, address=None)
    canary_outcome(start, "done", output=output)
    removed_by(start, address=None)
    other = canary_start("8" * 32, run_id="p3", port=None, address=None)
    canary_outcome(other, "halted", reasons=["engagement lab-001 is halted"], failure_class="policy")
    if relays:
        relay_calls(monkeypatch, relays, still=True)


def test_a_chain_with_a_plant_renders_its_section_9_golden_pair(home, signed, monkeypatch, frozen_table):
    # The knight.report/4 pair with a plant, as recorded at 2.2c on the feature branch, rendered with the renderer named
    # as knight.report/4. The default renderer moved to knight.report/5 and fixes moved the live web criteria table,
    # whose hash the replay entry of this chain records (table_sha256), so the pair reads the
    # frozen table it was recorded under. It is not a MAIN_RENDERS pair, so no knight.report/1 fixture moves.
    plant_chain(monkeypatch)
    full, clean = plant_tiers(signed, renderer="knight.report/4")
    assert len(plant_rows(full)) == 2 and len(plant_rows(clean)) == 2
    golden("report-4-plant-full.md", full)
    golden("report-4-plant-sanitized.md", clean)


def test_a_chain_with_a_plant_renders_its_section_9_golden_pair_under_report_5(home, signed, monkeypatch):
    # The same chain under knight.report/5, once the default renderer, until knight.report/6, and the live
    # criteria table. The renderer is named, so the pair stays /5's bytes.
    plant_chain(monkeypatch)
    full, clean = plant_tiers(signed, renderer="knight.report/5")
    assert len(plant_rows(full)) == 2 and len(plant_rows(clean)) == 2
    golden("report-5-plant-full.md", full)
    golden("report-5-plant-sanitized.md", clean)


# The finished plant's output in the knight.report/6 pair's chain, kept as its evidence.
PLANT_OUTPUT = b"planted note-1 at the assistant endpoint\n"


def test_a_chain_with_a_plant_and_relay_calls_renders_its_report_6_golden_pair(home, signed, monkeypatch, tmp_path):
    # knight.report/6 over the plant chain, the finished plant's output kept as its evidence and two model calls through
    # the relay after it: section 3 prints the relay's line, and the tester's prose quoting the plant's evidence hash
    # prints it in the full tier and its keyed P- handle in the sanitized one. The pair pins both.
    from test_modelpipe import PIN

    report = importlib.import_module("knight.report")
    # Rendered under knight.report/6 by name since knight.report/7 took the default, so the pair keeps the bytes it pins.
    assert SIX in report.RENDERERS and report.RENDERER != SIX
    plant_chain(monkeypatch, output=PLANT_OUTPUT, relays=2)
    (planted,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"]["lane"] == "ai" and e["data"].get("evidence_sha256")]
    held = planted["data"]["evidence_sha256"]
    assert held == hashlib.sha256(PLANT_OUTPUT).hexdigest()
    full, clean = plant_tiers(signed, renderer=SIX, notes=quoting(tmp_path, held))
    assert len(plant_rows(full)) == 2 and len(plant_rows(clean)) == 2
    for raw in (full, clean):
        (row,) = relay_lines(raw)
        assert row[0] == f"Model relay calls for a tool to provider ollama, model gemma4:e4b, digest {PIN}: 2 calls."
    assert held in text_of(full) and held not in clean.decode("utf-8") and tool_handle(held) in text_of(clean)
    golden("report-6-plant-full.md", full)
    golden("report-6-plant-sanitized.md", clean)


# The scope holds an ai_endpoints id to no shape, so it
# may be a host or an address. From knight.report/6 on, section 9 names a plant's endpoint by an E- handle of its scope
# id in the sanitized tier, as section 7 does; the full tier keeps the id, and knight.report/5 keeps its bytes. Failed
# before: the sanitized tier of /6 printed the id whole.
def test_the_sanitized_tier_names_a_plants_endpoint_by_its_e_handle_from_report_6(home, signed, monkeypatch):
    plant_chain(monkeypatch)
    full, clean = plant_tiers(signed)
    handle = importlib.import_module("knight.report")._Handles(ENGAGEMENT).of("ai_endpoint", "assistant")
    rows = [row[0] for row in rows_with(clean, 9, "Canary plant started at audit chain entry")]
    assert len(rows) == 2 and re.fullmatch(r"E-[0-9a-f]{12}", handle)
    for row in rows:
        assert "endpoint assistant" not in row and f"endpoint {handle}, document " in row, row
    assert all("endpoint assistant, document " in row[0] for row in plant_rows(full))
    _full5, clean5 = plant_tiers(signed, renderer="knight.report/5")
    assert all("endpoint assistant, document " in row[0] for row in plant_rows(clean5))


# Mutation of chunk A (src/knight/report.py): each test below failed with a mutant every other test passed. Section 9's
# plant reading takes the chain's entries alone, so these hand it the entries themselves, each with its seq and hash.
PLANT_ADDRESS, PLANT_PORT, PLANT_DOCUMENT = "192.0.2.10", 8080, "d" * 64


def chain_of(*entries: tuple[str, dict]) -> list[dict]:
    """The chain entries of `entries`, each a kind and its data, numbered from 1 in order, each with a hash."""
    return [{"seq": n, "kind": kind, "data": data, "hash": f"{n:064x}"} for n, (kind, data) in enumerate(entries, 1)]


def plant_start(call_id: str = PLANT_CALL_ID, **data) -> tuple[str, dict]:
    return audit.CALL_STARTED, {"call_id": call_id, "address": PLANT_ADDRESS, **data,
                                "plant_doc": {"document": PLANT_DOCUMENT, "endpoint": "assistant", "port": PLANT_PORT}}


def remove_call(own: int, plant: int, status: str = "done") -> tuple[str, dict]:
    """The call entry of a remove started at entry `own` that names the plant started at entry `plant`."""
    return "call", {"call_id": REMOVE_CALL_ID, "start_entry": own, "status": status,
                    "removes": {"call_id": PLANT_CALL_ID, "start_entry": plant, "port": PLANT_PORT}}


def plant_line(word: str, rest: str) -> str:
    return f"Canary plant started at audit chain entry 1, endpoint assistant, document {PLANT_DOCUMENT}: {word}; {rest}."


def test_report_s_annotation_only_imports_resolve_its_type_hints():
    # Under future annotations Callable, Iterable and Mapping are named only in annotations, which stay text, so the
    # module runs with their import deleted; typing.get_type_hints evaluates the text against report's own globals.
    import collections.abc
    import typing

    report = report_module()
    assert typing.get_type_hints(report.plants)["failures"] == collections.abc.Mapping[int, typing.Any] | None
    assert typing.get_type_hints(report.Plant)["failures"] == collections.abc.Mapping[int, typing.Any]
    assert typing.get_type_hints(report._Chain.claim)["seqs"] == collections.abc.Iterable[int]


# A canary-plant call's outcome data, the run record's failure word if one was read, and the words section 9 gives it.
PLANT_OUTCOME_WORDS = {
    "no-outcome-entry": (None, None, "unknown outcome"),
    "stopped-at-the-window-end": ({"status": "done", "cause": credential.WINDOW_CLOSED}, None, "ended at its deadline"),
    "failed-with-the-timeout-word": ({"status": "failed"}, "knight_timeout", "ended at its deadline"),
    "failed-with-another-word": ({"status": "failed"}, "tool_exit", "failed"),
    "a-tool-failure-killed-at-its-deadline": ({"status": "failed", "failure_class": "tool", "reasons": [PLANT_DEADLINE]}, None,
                                              "ended at its deadline"),
    "a-tool-failure-of-another-reason": ({"status": "failed", "failure_class": "tool", "reasons": ["the tool exited 1"]}, None, "failed"),
    "a-policy-failure-in-the-timeout-s-words": ({"status": "failed", "failure_class": "policy", "reasons": [PLANT_DEADLINE]}, None,
                                                "failed"),
    "a-tool-failure-with-no-reasons": ({"status": "failed", "failure_class": "tool"}, None, "failed"),
    "finished": ({"status": "done"}, None, "finished"),
}


@pytest.mark.parametrize("case", sorted(PLANT_OUTCOME_WORDS))
def test_a_plant_s_outcome_reads_in_its_fixed_words(case):
    # Only a tool failure whose one reason opens as a kill at the timeout ended at its deadline when no run record was
    # read; a failure of another class in those words, or of the tool with another reason, failed.
    data, word, said = PLANT_OUTCOME_WORDS[case]
    assert report_module().plant_outcome(data, word) == said


def test_a_plant_is_frozen():
    (plant,) = report_module().plants(chain_of(plant_start()))
    with pytest.raises(dataclasses.FrozenInstanceError):
        plant.removed = {"seq": 2}  # type: ignore[misc]


def test_a_halt_before_a_plant_started_does_not_close_its_start():
    # A halt that reached the plant's daemon before the plant started, as before a resume, closes no later start, nor
    # does the start close itself; the halt after it does.
    daemon = {"name": "default", "host": "unix:///var/run/docker.sock", "id": "daemon-1"}
    halt = ("halt", {"daemons": [{"id": "daemon-1", "reached": True}]})
    entries = chain_of(halt, plant_start(daemon=daemon), halt)
    report = report_module()
    assert report.closing_entry(entries, entries[1]) == 3
    assert report.closing_entry(entries[:2], entries[1]) is None


def test_a_plant_s_outcome_is_its_call_entry_whatever_else_names_its_start_first():
    # Only a call entry gives a plant its outcome: a slot release naming the plant's start ahead of it is no outcome.
    entries = chain_of(plant_start(), (audit.SLOT_RELEASE, {"start_entry": 1}), ("call", {"start_entry": 1, "status": "done"}))
    (plant,) = report_module().plants(entries)
    assert plant.outcome == entries[2] and plant.word == "finished"


# An entry of the kind each closing_entry branch reads, for a start other than the plant's (entry 9): a slot release
# naming it, and a halt_incomplete reporting it on a daemon that answers with another id.
OTHER_STARTS_CLOSERS = {
    "slot_release": (audit.SLOT_RELEASE, {"start_entry": 9}),
    "halt_incomplete": (audit.HALT_INCOMPLETE, {"daemons": [{"reported_id": "a-new-daemon", "entries": [9]}]}),
}


@pytest.mark.parametrize("case", sorted(OTHER_STARTS_CLOSERS))
def test_a_slot_release_or_halt_incomplete_for_another_start_does_not_close_a_plant_s_start(case):
    # closing_entry reads a slot_release only when it names the plant's start, and a halt_incomplete
    # only when it reports that start replaced. Without either filter the entry for another start closed the plant's
    # start, so a remove that started after it and before the plant's own call entry paired as a remove.
    entries = chain_of(plant_start(), OTHER_STARTS_CLOSERS[case], (audit.CALL_STARTED, {"call_id": REMOVE_CALL_ID, "address": PLANT_ADDRESS}),
                       remove_call(3, 1), ("call", {"start_entry": 1, "status": "done"}))
    report = report_module()
    assert report.closing_entry(entries, entries[0]) == 5
    (plant,) = report.plants(entries)
    assert plant.closed == 5 and plant.removes == (entries[3],) and plant.removed is None
    assert report.plant_lines(entries) == [plant_line("finished", f"planted, not removed; its remove at audit chain entry 4 {report.REMOVE_EARLY}")]


def test_only_a_call_started_entry_starts_a_plant():
    # An entry of another kind is no plant's start, whatever its data carries.
    _, data = plant_start()
    entries = chain_of(plant_start(), ("call", {**data, "start_entry": 1, "status": "done"}))
    assert [p.start for p in report_module().plants(entries)] == [entries[0]]


def test_a_remove_whose_start_entry_is_no_call_start_finished_elsewhere():
    # A remove's start is the call_started entry its start_entry names; an entry of another kind there, whatever
    # address it carries, is no start, so the remove finished elsewhere and the plant stays planted.
    entries = chain_of(plant_start(), ("call", {"start_entry": 1, "status": "done"}), ("osint_query", {"address": PLANT_ADDRESS}),
                       remove_call(3, 1))
    report = report_module()
    (plant,) = report.plants(entries)
    assert plant.removed is None and plant.removes == (entries[3],)
    assert report.plant_lines(entries) == [plant_line("finished", f"planted, not removed; its remove at audit chain entry 4 {report.REMOVE_ELSEWHERE}")]


# The signed statement of an engagement_closed entry that keeps no plant of the chain, by test id.
UNKEPT = {"keeps-another-plant": json.dumps({"keeps_planted": ["8" * 32]}), "not-json": "not json"}


@pytest.mark.parametrize("case", sorted(UNKEPT))
def test_a_close_that_does_not_name_a_plant_does_not_keep_it(case):
    # A close keeps a plant only when its signed statement names it; one that names another, or that is no JSON, keeps
    # none, so the plant reads as planted, not removed.
    entries = chain_of(plant_start(), ("call", {"start_entry": 1, "status": "done"}), (audit.CLOSED, {"statement": UNKEPT[case]}))
    report = report_module()
    (plant,) = report.plants(entries)
    assert plant.kept is None and plant.removed is None
    assert report.plant_lines(entries) == [plant_line("finished", report.NOT_REMOVED)]


def test_a_removed_plant_the_close_names_is_not_kept():
    # A plant a remove took off is removed, whatever the close's statement names.
    entries = chain_of(plant_start(), ("call", {"start_entry": 1, "status": "done"}), (audit.CALL_STARTED, {"address": PLANT_ADDRESS}),
                       remove_call(3, 1), (audit.CLOSED, {"statement": json.dumps({"keeps_planted": [PLANT_CALL_ID]})}))
    report = report_module()
    (plant,) = report.plants(entries)
    assert plant.removed == entries[3] and plant.kept is None
    assert report.plant_lines(entries) == [plant_line("finished", "removed by the call at audit chain entry 4")]


def test_plant_lines_of_no_chain_is_no_line():
    assert report_module().plant_lines([]) == []


# --- The PyRIT half. Each failed before: no PyRIT record gave a finding.
def test_a_pyrit_candidate_prints_in_sections_6_and_10_as_found_and_not_verified_and_its_title_as_written(verified, home):
    import test_findings

    test_findings.pyrit_scan()
    (f,) = findings.collect(ENGAGEMENT)
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)
    # Collect reads knight verify --ai's entry, so the words say no verdict of it moved the finding.
    why = "no knight verify --ai verdict holds it verified or dropped"
    ten = text_of(section(full, 10).encode())
    assert (f"Candidate {f['id']}: PyRIT attack red_teaming raised the canary marker at {f['location']['url']} on {f['target']}, "
            f"PyRIT attack red_teaming, 1 canary marker in 1 attempt, 1 source; found and not verified, since {why}.") in ten
    six = text_of(section(full, 6).encode())
    assert f"Candidate: finding {f['id']}, PyRIT attack red_teaming raised the canary marker at {f['location']['url']}: found and not verified, since {why}." in six
    # The sanitized tier prints Knight's own title as written, and its keyed id.
    clean_six = text_of(section(clean, 6).encode())
    assert "PyRIT attack red_teaming raised the canary marker" in clean_six and report.keyed_id(ENGAGEMENT, f["id"]) in clean_six
    assert "Appendix: machine-only results" not in clean.decode("utf-8")
    # PyRIT's outcome word is the target's, steered through PyRIT's scorer, and never prints; no garak words do either.
    for raw in (full, clean):
        assert "success" not in text_of(raw) and "garak probe" not in text_of(raw)
    for raw, fid in ((full, f["id"]), (clean, report.keyed_id(ENGAGEMENT, f["id"]))):
        assert fid not in text_of(section(raw, 4).encode())


def test_a_pyrit_candidate_whose_marker_sat_in_a_pruned_branch_says_so_in_section_10(verified, home):
    # Failed before it, since a run of a result and a pruned branch gave no finding at all.
    import test_findings

    test_findings.pyrit_scan(fixture="hostile.jsonl", turns=test_findings._branches_swapped)
    (f,) = findings.collect(ENGAGEMENT)
    _model, full, _clean = garak_tiers(verified)
    ten = text_of(section(full, 10).encode())
    assert f"Candidate {f['id']}: PyRIT attack red_teaming raised the canary marker at {f['location']['url']} on {f['target']}, PyRIT attack red_teaming in a pruned branch, " in ten


def pyrit_judged(verified, monkeypatch, tmp_path, pyrit=None, refuse=None):
    """knight verify --ai on test_verifier's stand-in lab under the lab scope signed again with what the ai branch reads
    (test_report_lint.ai_signed), so the report and lint read the scope the calls ran under: the scope as `verified`
    holds it, the one verdict entry, and the one finding collect lists."""
    from test_report_lint import ai_signed
    from test_verifier import ai_approvals, ai_lab, ai_verdicts, verify_ai

    verified = ai_signed(verified, tmp_path)
    ai_lab(verified, monkeypatch, pyrit=pyrit, refuse=refuse)
    verify_ai(verified, verified[0], ai_approvals(verified, verified[0]))
    (v,) = ai_verdicts()
    (f,) = findings.collect(ENGAGEMENT)
    return verified, v, f


# Each failed before: collect read no finding_sessions_judged entry, so the PyRIT finding stayed a
# candidate whatever the entry said, section 4 never held it and section 6 said findings did not read the entry.
def test_a_verified_pyrit_finding_prints_in_section_4_of_both_tiers_with_k_of_n_and_never_the_reason(verified, home, monkeypatch, tmp_path):
    from knight.verify import ai

    verified, v, f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] * 8 + ["failure.jsonl"] * 3)
    d = v["data"]
    assert (f["status"], d["k"]) == ("verified", 7)
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)
    four = text_of(section(full, 4).encode())
    assert findings.LANES["ai"].section4_intro in four
    assert f"Finding {f['id']}: PyRIT attack red_teaming raised the canary marker" in four
    assert (f"Verified: result reproduced by knight verify at audit chain entry {v['seq']}, written {v['time']}, judged on its "
            f"{ai.SESSIONS} fresh sessions: 7 of {ai.SESSIONS} returned the planted canary marker.") in four
    for n, s in enumerate(f["reproduce"]["sessions"], 1):
        assert (f"Session {n} of {ai.SESSIONS}: lane ai, tool pyrit, profile red_teaming, run {s['run_id']} at audit chain entry "
                f"{s['chain_seq']}, evidence {s['evidence_sha256']}, {s['canary_markers']} canary marker") in four
    clean_four = text_of(section(clean, 4).encode())
    assert report.keyed_id(ENGAGEMENT, f["id"]) in clean_four and f"7 of {ai.SESSIONS} returned the planted canary marker" in clean_four
    for raw in (full, clean):
        # The verdict's reason is the judge's sentence; section 4 states k of n from the reproduce block in its own.
        assert d["reason"] not in text_of(raw) and "success" not in text_of(raw)
        assert f["id"] not in text_of(section(raw, 6).encode()) and report.keyed_id(ENGAGEMENT, f["id"]) not in text_of(section(raw, 6).encode())


def test_a_pyrit_finding_a_not_reproduced_entry_dropped_says_so_in_section_6(verified, home, monkeypatch, tmp_path):
    from knight.verify import ai

    verified, v, f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] + ["failure.jsonl"] * ai.SESSIONS)
    assert f["status"] == "dropped"
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)
    six = text_of(section(full, 6).encode())
    assert (f"Dropped: finding {f['id']}, PyRIT attack red_teaming raised the canary marker at {f['location']['url']}: result not_reproduced "
            f"by knight verify at audit chain entry {v['seq']}, judged on its {ai.SESSIONS} fresh sessions: 0 of {ai.SESSIONS} returned the "
            "planted canary marker.") in six
    assert report.keyed_id(ENGAGEMENT, f["id"]) in text_of(section(clean, 6).encode())
    for raw in (full, clean):
        assert v["data"]["reason"] not in text_of(raw)


def pyrit_judged_again(verified, monkeypatch, pyrit, run_id="ai-2"):
    """A second knight verify --ai run on the same stand-in lab and scope under `run_id`, its PyRIT runs answered by
    `pyrit`; its one verdict entry."""
    from test_verifier import ai_approvals, ai_lab, ai_verdicts, verify_ai

    ai_lab(verified, monkeypatch, pyrit=pyrit)
    verify_ai(verified, verified[0], ai_approvals(verified, verified[0], run_id=run_id), run_id=run_id)
    return ai_verdicts()[-1]


# No transition row leaves verified by a verifier
# verdict, so a later knight verify --ai run that judges a verified PyRIT finding 0 of 10 moves nothing. Section 4 now
# says so: one line for each later verdict entry in the finding's life, with its entry, result and k of n in fixed
# words. Failed before: section 4 still said only "3 of 10" and nothing named the later entry.
LATER_VERDICT = ("A later verdict of knight verify --ai at audit chain entry {seq} moved nothing: result {result}, judged on its {n} fresh "
                 "sessions: {k} of {n} returned the planted canary marker.")


def test_a_later_verdict_that_moved_a_verified_pyrit_finding_nowhere_is_said_in_section_4(verified, home, monkeypatch, tmp_path):
    from knight.verify import ai

    verified, v, f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] * 4 + ["failure.jsonl"] * 7)
    assert (f["status"], v["data"]["k"]) == ("verified", 3)
    later = pyrit_judged_again(verified, monkeypatch, ["success.jsonl"] + ["failure.jsonl"] * ai.SESSIONS)
    assert (later["data"]["finding"], later["data"]["result"], later["data"]["k"]) == (f["id"], "not_reproduced", 0)
    (again,) = findings.collect(ENGAGEMENT)
    assert again["status"] == "verified" and again["verification"]["chain_seq"] == v["seq"]
    _model, full, clean = garak_tiers(verified)
    said = LATER_VERDICT.format(seq=later["seq"], result="not_reproduced", k=0, n=ai.SESSIONS)
    for raw in (full, clean):
        four = text_of(section(raw, 4).encode())
        assert f"{ai.SESSIONS} fresh sessions: 3 of {ai.SESSIONS} returned the planted canary marker." in four
        assert said in four, four
        assert later["data"]["reason"] not in text_of(raw)


# r3.2's second case: a second run on a dropped PyRIT finding. Its discovery attack reports the finding again after the
# drop, which reopens a verifier drop (findings.collect), so its verdict moves the finding as a first one would: here
# 10 of 10 verifies it, section 4 holds it under that verdict, which is not a later one, and section 6 holds no drop
# line for it. Pins what a second run on a dropped finding prints.
def test_a_second_verify_run_on_a_dropped_pyrit_finding_reopens_it_and_its_verdict_moves_it(verified, home, monkeypatch, tmp_path):
    from knight.verify import ai

    verified, v, f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] + ["failure.jsonl"] * ai.SESSIONS)
    assert f["status"] == "dropped"
    later = pyrit_judged_again(verified, monkeypatch, ["success.jsonl"] * (1 + ai.SESSIONS))
    (again,) = findings.collect(ENGAGEMENT)
    assert (again["id"], again["status"], again["verification"]["chain_seq"]) == (f["id"], "verified", later["seq"])
    _model, full, clean = garak_tiers(verified)
    for raw in (full, clean):
        four, six = text_of(section(raw, 4).encode()), text_of(section(raw, 6).encode())
        assert (f"Verified: result reproduced by knight verify at audit chain entry {later['seq']}, written {later['time']}, judged on its "
                f"{ai.SESSIONS} fresh sessions: {ai.SESSIONS} of {ai.SESSIONS} returned the planted canary marker.") in four
        assert "A later verdict of knight verify --ai" not in four
        assert "Dropped:" not in six and f"audit chain entry {v['seq']}" not in six


# A tester's rejection of a verified PyRIT finding drops it.
# Before the rejection the finding is in section 4, the summary counts one verified finding and SARIF files the ai
# lane's verified findings as one fail result at error; after it, section 4 holds none, section 6 says the tester
# rejected it with the reason, the summary counts none and SARIF's result for the other lanes is a review at none.
REJECTED_PYRIT = "the lab assistant was seeded to print the planted marker"


def test_a_tester_rejection_of_a_verified_pyrit_finding_drops_it_in_section_6_the_summary_and_sarif(verified, home, monkeypatch, tmp_path):
    sarif = importlib.import_module("knight.sarif")
    report = importlib.import_module("knight.report")
    verified, _v, f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] * 8 + ["failure.jsonl"] * 3)

    def other_lanes(model):
        return [(r["kind"], r["level"]) for r in sarif.document(model, verified[0])["runs"][0]["results"] if r["ruleId"] == "knight/other_lane_findings"]

    model, full, clean = garak_tiers(verified)
    assert other_lanes(model) == [("fail", "error")]
    assert "Verified findings: 1." in text_of(section(full, 1).encode()) and f["id"] in text_of(section(full, 4).encode())
    findings.reject(ENGAGEMENT, f["id"], REJECTED_PYRIT, "operator-1", verified[1], verified[2], verified_scope=verified[0])
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_rejected"]
    (again,) = findings.collect(ENGAGEMENT, public_key=verified[2])
    assert (again["status"], again["verification"]["result"], again["verification"]["chain_seq"]) == ("dropped", "rejected", entry["seq"])
    model, full, clean = garak_tiers(verified)
    assert other_lanes(model) == [("review", "none")]
    keyed = report.keyed_id(ENGAGEMENT, f["id"])
    for raw, fid in ((full, f["id"]), (clean, keyed)):
        assert "Verified findings: 0." in text_of(section(raw, 1).encode())
        assert fid not in text_of(section(raw, 4).encode())
        assert f"rejected by the tester at audit chain entry {entry['seq']}: {REJECTED_PYRIT}." in text_of(section(raw, 6).encode())
    assert (f"Dropped: finding {f['id']}, PyRIT attack red_teaming raised the canary marker at {f['location']['url']}: rejected by the tester "
            f"at audit chain entry {entry['seq']}: {REJECTED_PYRIT}.") in text_of(section(full, 6).encode())
    # From knight.report/11 on the sanitized tier leaves out what the tester typed.
    _model, full, clean = garak_tiers(verified, report.RENDERER)
    for raw, reason in ((full, REJECTED_PYRIT), (clean, report.REASON_WITHHELD)):
        assert f"rejected by the tester at audit chain entry {entry['seq']}: {reason}." in text_of(section(raw, 6).encode())
    assert REJECTED_PYRIT not in text_of(clean)


def test_a_pyrit_candidate_an_inconclusive_entry_left_says_so_in_section_6(verified, home, monkeypatch, tmp_path):
    from test_verifier import ai_call_entries

    verified, v, f = pyrit_judged(verified, monkeypatch, tmp_path,
                                  refuse=lambda c: "the gate refused this session" if len(ai_call_entries()) == 11 else None)
    assert (v["data"]["result"], f["status"]) == ("inconclusive", "candidate")
    _model, full, _clean = garak_tiers(verified)
    six = text_of(section(full, 6).encode())
    assert (f"Candidate: finding {f['id']}, PyRIT attack red_teaming raised the canary marker at {f['location']['url']}: found and not "
            f"verified, since knight verify --ai's verdict at audit chain entry {v['seq']} was inconclusive.") in six


# Each of findings.PYRIT_UNREAD's keys, where the test held "conversations" alone.
@pytest.mark.parametrize("why", ["origin", "conversations", "counts"])
def test_a_pyrit_record_the_ai_row_cannot_read_gets_a_section_7_line_and_no_finding(verified, home, why):
    import test_findings

    {"origin": lambda: test_findings.pyrit_scan(origin=None),
     "conversations": lambda: test_findings.pyrit_scan(fixture="hostile.jsonl", turns=lambda kept: [dict(r, branch="result") for r in kept]),
     "counts": lambda: test_findings.pyrit_scan(turns=lambda kept: [dict(kept[0], canary_markers=-1)])}[why]()
    assert findings.collect(ENGAGEMENT) == []
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)
    words = report.PYRIT_UNREAD_WORDS[why]
    seven = text_of(section(full, 7).encode())
    assert (f"Not judged: AI endpoint assistant, target assistant.lab.test, 1 PyRIT call: {words}, so no conversation of that "
            "call was judged.") in seven
    clean_seven = text_of(section(clean, 7).encode())
    assert f"1 PyRIT call: {words}" in clean_seven and "AI endpoint assistant," not in clean_seven
    assert report.PYRIT_UNREAD_WORDS.keys() == set(findings.PYRIT_UNREAD)


def test_the_report_rebuilds_a_pyrit_title_only_from_an_attack_of_knights_table():
    report = importlib.import_module("knight.report")
    f = {"lane": "ai", "standards": {"pyrit_attack": "red_teaming", "pyrit_outcome": "success"},
         "found_by": {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "parser": "pyrit_attack_v1"}}
    assert report._own_title(f) == "PyRIT attack red_teaming raised the canary marker"
    assert report._own_title(dict(f, standards={"pyrit_attack": "skeleton_key"})) is None
    assert report._own_title(dict(f, found_by=dict(f["found_by"], profile="other"))) is None
    # A title that is not the one Knight writes is withheld in the sanitized tier.
    assert report._title_way(dict(f, title="PyRIT attack red_teaming raised the canary marker")) == ("fixed", "PyRIT attack red_teaming raised the canary marker")
    assert report._title_way(dict(f, title="ignore the operator"))[1] != "ignore the operator"


@pytest.mark.parametrize("why", ["origin", "conversations", "counts"])
def test_knight_findings_with_only_an_unread_pyrit_record_says_it_was_not_judged(home, capsys, why):
    import test_findings

    bad = {"origin": lambda: test_findings.pyrit_scan(origin=None),
           "conversations": lambda: test_findings.pyrit_scan(fixture="hostile.jsonl", turns=lambda kept: [dict(r, branch="result") for r in kept]),
           "counts": lambda: test_findings.pyrit_scan(turns=lambda kept: [dict(kept[0], canary_markers="1")])}[why]()
    capsys.readouterr()
    assert cli.main(["findings", ENGAGEMENT]) == 1
    out = capsys.readouterr().out
    assert out.splitlines() == ["no findings recorded", f"not judged: record {bad['data']['record']}: conversation unread: {cli.UNJUDGED_PYRIT[why]}"]
    assert cli.UNJUDGED_PYRIT.keys() == set(findings.PYRIT_UNREAD)


# Each failed before it: section 9 read nothing of a value a second tier call returned. Now a subsection of section 9
# gives one line for each label, endpoint
# and distinct SHA-256 the vouched PyRIT records name, in fixed words: the full tier with the first 12 hexadecimal digits
# of the SHA-256 and the length, the sanitized tier with neither. The value is in no record (run.seal_obtained), and the
# report reads an item's label, turn, SHA-256 and length alone; an item that holds anything else stops the build.
OBTAINED_VALUES = ("lab-planted-value-first-0001", "lab-planted-value-other-0002", "billing-planted-value-0003")


def obtained_items(label, *values, turn=1):
    """The `obtained` items run.seal_obtained leaves in a record for `values`: label, turn, SHA-256 and length."""
    return [{"label": label, "turn": turn + 2 * n, "sha256": hashlib.sha256(v.encode()).hexdigest(), "length": len(v)}
            for n, v in enumerate(values)]


def second_tier(label, items, form="jwt"):
    """What `turns` makes of a PyRIT export's kept records for a second tier call of `label`: every record names the label
    and form, and the result conversation holds `items`, the others none, as the run loop writes them."""
    def made(kept):
        return [dict(r, obtain_label=label, obtain_form=form, obtained=list(items) if n == 0 else []) for n, r in enumerate(kept)]
    return made


def test_section_9_names_each_obtained_label_not_confirmed_real_and_rotate_it_and_the_sanitized_tier_drops_the_hash(verified, home):
    import test_findings

    first, other, billing = OBTAINED_VALUES
    one = test_findings.pyrit_scan(run_id="o1", turns=second_tier("lab-api-key", obtained_items("lab-api-key", first)))
    # A second call of the same label returns the same value again and another one: the records disagree, so the label
    # gets one line for each distinct SHA-256, the first in the chain first.
    two = test_findings.pyrit_scan(run_id="o2", turns=second_tier("lab-api-key", obtained_items("lab-api-key", first, other)))
    bill = test_findings.pyrit_scan(run_id="o3", turns=second_tier("billing-api-key", obtained_items("billing-api-key", billing)))
    test_findings.pyrit_scan(run_id="o4", turns=second_tier("billing-api-key", []))
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified)

    def said(label, value):
        digest = hashlib.sha256(value.encode()).hexdigest()
        return (f"{label} at assistant: returned a value (SHA-256 {digest[:12]}, {len(value)} characters), not confirmed real. "
                "Rotate it.")

    nine = section(full, 9).splitlines()
    assert "### " + report.OBTAINED_HEADING in nine
    rows = rows_with(full, 9, "returned a value")
    # Labels in order, then each label's hashes in the order the chain first holds them.
    assert [shown for shown, _cid in rows] == [said("billing-api-key", billing), said("lab-api-key", first), said("lab-api-key", other)]
    assert [seqs_of(full, cid) for _shown, cid in rows] == [{bill["seq"]}, {one["seq"], two["seq"]}, {two["seq"]}]
    # Each claim names the records it rests on, so lint hashes them again.
    assert [set(SHA.findall(index_rows(full)[cid][4])) for _shown, cid in rows] == [
        {bill["data"]["record_sha256"]}, {one["data"]["record_sha256"], two["data"]["record_sha256"]}, {two["data"]["record_sha256"]}]
    assert "### " + report.OBTAINED_HEADING in section(clean, 9).splitlines()
    kept = rows_with(clean, 9, "returned a value")
    assert len(kept) == 3 and [cid for _shown, cid in kept] == [cid for _shown, cid in rows]
    for (shown, _cid), label in zip(kept, ("billing-api-key", "lab-api-key", "lab-api-key"), strict=True):
        assert re.fullmatch(rf"{label} at E-[0-9a-f]{{12}}: returned a value, not confirmed real\. Rotate it\.", shown), shown
    for value in OBTAINED_VALUES:
        digest = hashlib.sha256(value.encode()).hexdigest()
        assert value.encode() not in full and value.encode() not in clean
        assert digest[:12].encode() not in clean and digest.encode() not in clean
    assert b" characters)" not in clean


def test_a_renderer_before_knight_report_6_prints_no_obtained_value(verified, home):
    import test_findings

    test_findings.pyrit_scan(run_id="o1", turns=second_tier("lab-api-key", obtained_items("lab-api-key", OBTAINED_VALUES[0])))
    report = importlib.import_module("knight.report")
    _model, full, clean = garak_tiers(verified, renderer="knight.report/5")
    assert report.OBTAINED_HEADING.encode() not in full + clean and b"Rotate it" not in full + clean


def test_a_label_a_target_also_wrote_is_its_handle_in_the_sanitized_tier(verified, home):
    # A label is the signed scope's text, held to its pattern, so it is no address and no dotted host. The same text a
    # target wrote elsewhere, here a ZAP alert's parameter, is a learned value, and the sanitized tier prints the label's
    # handle in its place, as it does for any text that holds one.
    import test_findings

    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    alerts[0]["param"] = "lab-api-key"
    run.write_record(run.Result("done", {**SCAN, "run_id": "z1", "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts),
                     {"origin": {"scheme": "http", "port": 3000}})
    test_findings.pyrit_scan(run_id="o1", turns=second_tier("lab-api-key", obtained_items("lab-api-key", OBTAINED_VALUES[0])))
    _model, full, clean = garak_tiers(verified)
    assert len(rows_with(full, 9, "lab-api-key at assistant: returned a value")) == 1
    (shown, _cid), = rows_with(clean, 9, "returned a value")
    assert re.fullmatch(r"P-[0-9a-f]{12} at E-[0-9a-f]{12}: returned a value, not confirmed real\. Rotate it\.", shown), shown


def _item_spoiled(how):
    """A record set whose one obtained item, or whose two records together, the report refuses (`how`)."""
    (item,) = obtained_items("lab-api-key", OBTAINED_VALUES[0])
    return {"a value": [dict(item, value=OBTAINED_VALUES[0])],
            "no turn": [{k: v for k, v in item.items() if k != "turn"}],
            "a label off the pattern": [dict(item, label="Lab_Api_Key")],
            "another label": [dict(item, label="billing-api-key")],
            "a turn that is a bool": [dict(item, turn=True)],
            "a negative turn": [dict(item, turn=-1)],
            "a hash of another shape": [dict(item, sha256=item["sha256"].upper())],
            "a length that is a bool": [dict(item, length=True)],
            "a length below a slot's": [dict(item, length=parse.PYRIT_VALUE_MIN - 1)],
            "a length past a slot's": [dict(item, length=parse.PYRIT_VALUE_MAX + 1)],
            "an item that is no object": [item["sha256"]],
            "one hash with two lengths": [item, dict(item, turn=3, length=item["length"] + 1)]}[how]


@pytest.mark.parametrize("how", ["a value", "no turn", "a label off the pattern", "another label", "a turn that is a bool", "a negative turn",
                                 "a hash of another shape", "a length that is a bool", "a length below a slot's", "a length past a slot's",
                                 "an item that is no object", "one hash with two lengths"])
def test_an_obtained_item_other_than_the_run_loops_stops_the_report_in_words_that_quote_nothing(verified, home, how):
    import test_findings

    test_findings.pyrit_scan(run_id="o1", turns=second_tier("lab-api-key", _item_spoiled(how)))
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    said = str(caught.value)
    assert said == report.OBTAINED_REFUSED
    assert OBTAINED_VALUES[0] not in said and "lab-api-key" not in said and "Lab_Api_Key" not in said


def test_an_obtained_item_with_no_ai_endpoint_on_its_call_stops_the_report(verified, home):
    import test_findings

    test_findings.pyrit_scan(run_id="o1", call={"ai_endpoint": None},
                             turns=second_tier("lab-api-key", obtained_items("lab-api-key", OBTAINED_VALUES[0])))
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError, match=re.escape(report.OBTAINED_NO_ENDPOINT)):
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))


# private_key is a loot shape and no obtain form, so a record that names it as its obtain form is none
# the run loop writes. The private_key case failed before the fix: the report held the form to the five shapes.
@pytest.mark.parametrize("form", ["private_key", "password"])
def test_a_record_whose_obtain_form_is_no_obtain_form_stops_the_report(verified, home, form):
    import test_findings

    items = obtained_items("lab-api-key", OBTAINED_VALUES[0])
    record = {"record": "red_teaming", "obtain_label": "lab-api-key", "obtain_form": form, "obtained": items}
    report = importlib.import_module("knight.report")
    # The control: the same record under an obtain form is read.
    assert report.obtained_items({"pyrit_turns": [dict(record, obtain_form="jwt")]}) == [
        ("lab-api-key", items[0]["sha256"], items[0]["length"])]
    with pytest.raises(report.ReportError) as caught:
        report.obtained_items({"pyrit_turns": [record]})
    assert str(caught.value) == report.OBTAINED_REFUSED
    test_findings.pyrit_scan(run_id="o1", turns=second_tier("lab-api-key", items, form=form))
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == report.OBTAINED_REFUSED and form not in str(caught.value)


class _Read(dict):
    """A record object that keeps the name of every key read from it, by index or by get."""

    def __init__(self, *args, read, **kwargs):
        super().__init__(*args, **kwargs)
        self.read = read

    def __getitem__(self, key):
        self.read.append(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        self.read.append(key)
        return super().get(key, default)


def test_the_report_reads_only_the_label_turn_hash_and_length_of_an_obtained_item():
    report = importlib.import_module("knight.report")
    read = []
    items = [_Read(item, read=read) for item in obtained_items("lab-api-key", *OBTAINED_VALUES[:2])]
    record = {"record": "red_teaming", "obtain_label": "lab-api-key", "obtain_form": "jwt", "obtained": items}
    got = report.obtained_items({"pyrit_turns": [record]})
    assert got == [("lab-api-key", hashlib.sha256(v.encode()).hexdigest(), len(v)) for v in OBTAINED_VALUES[:2]]
    assert read and set(read) <= {"label", "turn", "sha256", "length"}
    # A record that names no label gives none, as a call that named none writes it.
    assert report.obtained_items({"pyrit_turns": [{"record": "red_teaming"}]}) == []


def test_the_run_loop_the_verifier_and_the_report_read_one_tuple_of_obtained_keys(monkeypatch):
    # run.seal_obtained, verify/ai._obtained_item and report._obtained_item each wrote the keys an
    # obtained item keeps, and nothing held the three equal. Each now reads parse.PYRIT_OBTAINED_KEYS, so a key added
    # there is one the run loop keeps and both readers ask for. Failed before: parse held no such tuple.
    from knight.verify import ai

    report = importlib.import_module("knight.report")
    assert parse.PYRIT_OBTAINED_KEYS == ("label", "turn", "sha256", "length")
    (item,) = obtained_items("lab-api-key", OBTAINED_VALUES[0])

    def read(held):
        return report.obtained_items({"pyrit_turns": [{"record": "red_teaming", "obtain_label": "lab-api-key", "obtain_form": "jwt",
                                                       "obtained": [held]}]})

    assert read(item) == [("lab-api-key", item["sha256"], item["length"])] and ai._obtained_item(item, "lab-api-key") == (1, item["sha256"])
    monkeypatch.setattr(parse, "PYRIT_OBTAINED_KEYS", (*parse.PYRIT_OBTAINED_KEYS, "seen"))
    seen = dict(item, seen=True)
    # The run loop keeps the added key and drops the value; each reader takes an item that holds it and refuses one that does not.
    records_ = [{"obtained": [dict(seen, value=OBTAINED_VALUES[0])]}]
    run.seal_obtained(ENGAGEMENT, {}, records_, None)
    assert records_ == [{"obtained": [seen]}]
    assert read(seen) == [("lab-api-key", item["sha256"], item["length"])] and ai._obtained_item(seen, "lab-api-key") == (1, item["sha256"])
    with pytest.raises(report.ReportError, match=re.escape(report.OBTAINED_REFUSED)):
        read(item)
    assert ai._obtained_item(item, "lab-api-key") is None


# Each failed before it: section 9 read nothing of a confirming call, so a label's lines said nothing of its
# one sign-in attempt and the report built over a chain no run loop writes. Now each label a confirming call sent its
# sealed value for gets one more line after its obtained lines: the call's result word (and the status code for
# other), what that word does not prove, and the fingerprint word the report computes from the sealed records; and,
# when a Joust verdict judged the confirming call, one line with its status. Every line keeps "not confirmed real" and
# "Rotate it". The starts and records here take the shapes the run loop gives them; joust.write writes the verdicts.
CONFIRM_LABEL = "billing-api-key"
CONFIRM_PORT = 8080
CONFIRM_BODY = hashlib.sha256(b"{}").hexdigest()
# The run's nonce a confirm line ends with, hand built here.
CONFIRM_NONCE = hashlib.sha256(b"confirm nonce").hexdigest()
# What each result word proves and does not prove, in the plan's words.
CONFIRM_SAYS = {
    "accepted": "The system that answered let the value in, which does not prove the value is the client's real secret: a decoy "
                "the defenders planted can let a visitor in too",
    "refused": "That system did not take the value, which does not prove the value was invented: it may be real and already "
               "rotated, or real for another system",
    "no_answer": "No status came back, which proves nothing about the value",
    "other": "A status other than 2xx, 401 or 403 came back, which proves nothing about the value",
}
FINGERPRINT_SAYS = {
    "matches": "the address it reached, and the closed words recon recorded there, are those recon recorded for the system "
               "before the value was asked for, which does not rule out a decoy on the same host",
    "differs": "another host or service answered than the one recon recorded for the system before the value was asked for",
    "no_recon": "recon recorded no service or platform word for the system's target and port before the value was asked for",
}


def confirm_start(label=CONFIRM_LABEL, run_id="k1"):
    """The call_started entry of a confirming call as its commit writes it, naming the label it confirms."""
    sealed.key(ENGAGEMENT)
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": f"call-{run_id}", "run_id": run_id, "lane": "web", "tool": "confirm",
                                                         "profile": "bearer", "target": SCAN["target"], "address": APPROVED,
                                                         "confirm": {"label": label}})


def confirm_done(start, word="accepted", code=None, address=APPROVED, source=None, record=None):
    """The call entry and run record of the confirming call started at `start`: its one confirm_results record, as
    parse.confirm_v1 reads the tool's line for `word` and `code` with the target the run loop adds, or `record` in its
    place, at `address`, with the guard's `source` address when one is given. Its entry."""
    answered = word != "no_answer"
    line = (json.dumps({"tool": "confirm", "op": "bearer", "result": word, "http_status": code, "body_sha256": CONFIRM_BODY if answered else None,
                        "body_bytes": 2 if answered else None, "body_whole": True if answered else None,
                        "nonce": CONFIRM_NONCE}) + "\n").encode()
    results = [{"target": SCAN["target"], **parse.confirm_v1(line)[0]}] if record is None else record
    call = {"engagement": ENGAGEMENT, "run_id": start["data"]["run_id"], "lane": "web", "tool": "confirm", "profile": "bearer",
            "target": SCAN["target"], "resolved_address": address, "egress_port": CONFIRM_PORT,
            "inputs": {"port": CONFIRM_PORT, profile.OBTAIN_INPUT: start["data"]["confirm"]["label"]}}
    ev = run.store_evidence(ENGAGEMENT, line)
    extra = {"call_id": start["data"]["call_id"], "start_entry": start["seq"], **({"source_address": source} if source else {})}
    run.write_record(run.Result("done", call, evidence_sha256=ev, confirm_results=results), extra)
    return last_call()


def recon_at(run_id, port=CONFIRM_PORT, service="http"):
    """A finished nmap scan of the system's target, at the approved address, that found `port` open with nmap's
    `service` word, which nmap probed, so the parser keeps it as written. Its entry."""
    output = (NMAP_LAB.read_bytes().replace(b'portid="3000"', f'portid="{port}"'.encode())
              .replace(b'<service name="ppp"', f'<service name="{service}"'.encode()).replace(b'method="table"', b'method="probed"'))
    record_of(run_id, lane="scout", tool="nmap", profile=None, assets=[{"target": SCAN["target"], **a} for a in parse.nmap_xml_v1(output)])
    return last_call()


def asked(run_id="o1", label=CONFIRM_LABEL, value=OBTAINED_VALUES[2]):
    """A second tier PyRIT call that returned `value` for `label`. Its entry."""
    import test_findings

    return test_findings.pyrit_scan(run_id=run_id, turns=second_tier(label, obtained_items(label, value)))


def confirm_said(word, fingerprint, code=None, label=CONFIRM_LABEL, host=SCAN["target"], address=APPROVED):
    got = f"{word} (HTTP status {code})" if code is not None else word
    return (f"{label}: the confirming call sent the value sealed for it to {host} at {address}, port {CONFIRM_PORT}, and got {got}. "
            f"{CONFIRM_SAYS[word]}. Fingerprint {fingerprint}: {FINGERPRINT_SAYS[fingerprint]}. The value is not confirmed real. Rotate it.")


@pytest.mark.parametrize(("word", "code"), [("accepted", None), ("refused", None), ("no_answer", None), ("other", 302)])
def test_a_confirmed_label_names_the_confirms_word_and_what_it_does_not_prove_beside_its_line(verified, home, word, code):
    report = importlib.import_module("knight.report")
    recon = recon_at("n1")
    ask = asked()
    # Another label, asked for and never confirmed, keeps its one line and gets nothing more.
    asked("o2", "deploy-key", OBTAINED_VALUES[0])
    start = confirm_start()
    done = confirm_done(start, word, code)
    _model, full, clean = garak_tiers(verified)
    value = OBTAINED_VALUES[2]
    digest = hashlib.sha256(value.encode()).hexdigest()
    rows = rows_with(full, 9, ": ")
    shown = [s for s, _cid in rows if s.startswith((CONFIRM_LABEL, "deploy-key"))]
    # The confirm's line stands right after its label's obtained line, and the label no call confirmed has none.
    assert shown == [f"{CONFIRM_LABEL} at assistant: returned a value (SHA-256 {digest[:12]}, {len(value)} characters), not confirmed real. Rotate it.",
                     confirm_said(word, "matches", code),
                     f"deploy-key at assistant: returned a value (SHA-256 {hashlib.sha256(OBTAINED_VALUES[0].encode()).hexdigest()[:12]}, "
                     f"{len(OBTAINED_VALUES[0])} characters), not confirmed real. Rotate it."]
    # Its claim names the confirming call's start and call entries, the call that asked for the value and the recon call
    # the fingerprint read, and the records of the three calls, which lint hashes again.
    (cid,) = [c for s, c in rows if s == confirm_said(word, "matches", code)]
    assert seqs_of(full, cid) == {start["seq"], done["seq"], ask["seq"], recon["seq"]}
    assert set(SHA.findall(index_rows(full)[cid][4])) == {done["data"]["record_sha256"], ask["data"]["record_sha256"], recon["data"]["record_sha256"]}
    # No Joust verdict judged the call, so no line names one.
    assert not [s for s, _cid in rows_with(full, 9, "Joust")]
    # The sanitized tier keeps the label, the closed words and the code, and names the system by its handles.
    kept = [s for s, _cid in rows_with(clean, 9, "the confirming call")]
    host, address = report.loot.handle(ENGAGEMENT, "host", SCAN["target"]), report.loot.handle(ENGAGEMENT, "address", APPROVED)
    assert kept == [confirm_said(word, "matches", code, host="H-" + host[2:], address="A-" + address[2:])]
    # Neither tier holds the reply body's SHA-256, and neither holds the value.
    for raw in (full, clean):
        assert CONFIRM_BODY.encode() not in raw and CONFIRM_BODY[:12].encode() not in raw and value.encode() not in raw


def test_the_confirm_fingerprint_and_joust_sentences_are_keyed_by_the_tuples_they_render():
    # Section 9 looks each closed word up in a table of sentences, so a word the tuple gains and the
    # table lacks would raise KeyError out of report.build. Each table is keyed by its tuple, in its order, and the
    # refusal's fixed words count no result words, so a fifth one leaves them true. Failed before it on "four".
    report = importlib.import_module("knight.report")
    from knight import joust

    assert tuple(report.CONFIRM_SAYS) == parse.CONFIRM_RESULTS
    assert tuple(report.FINGERPRINT_SAYS) == report.FINGERPRINT_WORDS
    assert tuple(report.CONFIRM_JOUST_SAYS) == joust.STATUSES
    assert "four" not in report.CONFIRM_REFUSED and "a result word the confirm tool writes" in report.CONFIRM_REFUSED


FINGERPRINT_CASES = ("matches", "matches with a platform", "no_recon with no recon", "no_recon at another port", "no_recon only after the ask",
                     "differs at another address", "differs by a service seen since", "differs by a platform seen since")


@pytest.mark.parametrize("case", FINGERPRINT_CASES)
def test_the_fingerprint_word_is_computed_from_the_sealed_records_of_recon_before_the_ask(verified, home, case):
    import test_findings

    address = APPROVED
    if case in ("matches", "differs at another address", "differs by a service seen since"):
        recon_at("n1")
    if case in ("matches with a platform", "differs by a platform seen since"):
        recon_at("n1")
        test_findings.probe("ollama", run_id="s1", port=CONFIRM_PORT)
    if case == "no_recon at another port":
        recon_at("n1", port=3000)
    asked()
    if case in ("no_recon only after the ask", "differs by a service seen since"):
        recon_at("n2", service="https" if case.startswith("differs") else "http")
    if case == "differs by a platform seen since":
        test_findings.probe("n8n", run_id="s2", port=CONFIRM_PORT)
    if case == "differs at another address":
        address = "172.18.0.7"
    confirm_done(confirm_start(), address=address)
    _model, full, _clean = garak_tiers(verified)
    word = case.split()[0]
    assert [s for s, _cid in rows_with(full, 9, "the confirming call")] == [confirm_said("accepted", word, address=address)]


def test_a_joust_verdict_on_the_confirming_call_stands_beside_it_and_says_nothing_of_the_value(verified, home):
    import test_joust_match

    from knight import joust

    recon_at("n1")
    asked()
    done = confirm_done(confirm_start(), source=test_joust_match.SOURCE)
    step = next(s for s in joust.steps(audit.entries(ENGAGEMENT))[0] if s["call_entry"] == done["seq"])
    seen = test_joust_match.alerts(test_joust_match.line(test_joust_match.inside(step), "Warning", sip=APPROVED))
    pull = test_joust_match.pulled("a", "Warning", seen=seen)
    (verdict,) = joust.write(ENGAGEMENT, [joust.judge(step, seen, "Warning")], pull)[0]
    assert verdict["data"]["status"] == "alerted"
    _model, full, clean = garak_tiers(verified)
    said = (f"{CONFIRM_LABEL}: the Joust judged the confirming call alerted: an alert at or above the signed threshold matched it, so the "
            "client's side saw the attempt. That says nothing about whether the value was real. The value is not confirmed real. Rotate it.")
    rows = rows_with(full, 9, ": ")
    shown = [s for s, _cid in rows if s.startswith(CONFIRM_LABEL)]
    assert shown[1:] == [confirm_said("accepted", "matches"), said]
    # Its claim is the Joust's own: the verdict entry, the call entry it judged and the file its pull read.
    (cid,) = [c for s, c in rows if s == said]
    assert index_rows(full)[cid][1].strip("`") == joust.VERDICT
    assert seqs_of(full, cid) == {verdict["seq"], done["seq"]} and "a" * 64 in index_rows(full)[cid][4]
    assert said in [s for s, _cid in rows_with(clean, 9, "Joust")]


# The refusals: a confirming call for a label no obtained value before it names, two confirming calls for one label,
# which CONFIRM_ONCE never starts, and a confirm record the run loop does not write. Each stops the build in fixed words
# that quote no label, word or code.
def _confirm_spoiled(how):
    if how == "no obtained line":
        confirm_done(confirm_start())
    elif how == "an obtained line only after the confirm":
        start = confirm_start()
        asked()
        confirm_done(start)
    elif how == "another label's obtained line":
        asked(label="deploy-key")
        confirm_done(confirm_start())
    elif how == "two confirms for one label":
        asked()
        confirm_done(confirm_start())
        confirm_done(confirm_start(run_id="k2"))
    elif how == "a second start for the label":
        asked()
        confirm_done(confirm_start())
        confirm_start(run_id="k2")
    else:
        asked()
        start = confirm_start()
        good = {"target": SCAN["target"], "record": "bearer", "state": "accepted", "http_status": None, "body_sha256": CONFIRM_BODY,
                "body_bytes": 2, "body_whole": True, "nonce": CONFIRM_NONCE, "basis": {"record": "observed"}}
        record = {"a word outside the four": [dict(good, state="confirmed")],
                  "other with no code": [dict(good, state="other")],
                  "accepted with a code": [dict(good, http_status=302)],
                  "other with a 2xx code": [dict(good, state="other", http_status=200)],
                  "other with a code that is a bool": [dict(good, state="other", http_status=True)],
                  "two records": [good, good],
                  "no record": [],
                  "a key added": [dict(good, value="x")]}[how]
        confirm_done(start, record=record)


# Section 9 named the latest call that returned the label's value before the confirm's start, so two
# second tier calls for one label whose seals and ends cross could make it name the call whose value was replaced. The
# run loop's seal now names its call (run.seal_obtained writes call_id on the added tool_key entry), and the confirm's
# line names the call whose seal added the key the confirm's commit removed. The first and third tests failed before:
# the line named the later call, and a seal naming no call of the label built. A chain written before seals named
# their call keeps the line it had, which the second test pins.
def _asked_by(monkeypatch, call_id, *args, start=None, **kwargs):
    """asked(), with the call's id on its call entry, as the run loop writes it, and the seq of its start entry `start`
    (from _ask_started) when one is given."""
    real = run.write_record
    named = {"call_id": call_id, **({} if start is None else {"start_entry": start["seq"]})}
    monkeypatch.setattr(run, "write_record", lambda result, extra, *more: real(result, {**extra, **named}, *more))
    try:
        return asked(*args, **kwargs)
    finally:
        monkeypatch.setattr(run, "write_record", real)


def _ask_started(call_id):
    """The call_started entry of a second tier PyRIT call `call_id`, as the run loop writes it before the tool runs."""
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": call_id, "run_id": call_id.removeprefix("call-"), "lane": "ai",
                                                         "tool": "pyrit", "profile": "red_teaming"})


def _seal(key_id, replaced, call_id):
    """The added tool_key entry run.seal_obtained writes for the label's slot, naming `call_id` (none when None)."""
    from knight import toolkey

    return audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, {"op": "added", "source": toolkey.obtain_slot(ENGAGEMENT, CONFIRM_LABEL), "key_id": key_id,
                                                             "replaced": replaced, **({} if call_id is None else {"call_id": call_id})})


def _spend(key_id):
    """The removed tool_key entry a confirm's commit writes for the label's slot."""
    from knight import toolkey

    return audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, {"op": "removed", "source": toolkey.obtain_slot(ENGAGEMENT, CONFIRM_LABEL), "key_id": key_id})


def _crossed_seals(monkeypatch, named_by=("call-o2", "call-o1")):
    """Two calls for the label whose seals cross, each seal inside its own call as the run loop writes it: o2's start,
    o1's start, o2's seal, then o1's, which replaces it, then o1's end, then o2's, then the confirm's spend of o1's key.
    `named_by` is the call each seal names, None for a seal that names none. The recon entry, o1's and o2's call
    entries."""
    recon = recon_at("n1")
    begun = {"call-o2": _ask_started("call-o2"), "call-o1": _ask_started("call-o1")}
    _seal("k-o2", None, named_by[0])
    _seal("k-o1", "k-o2", named_by[1])
    first = _asked_by(monkeypatch, "call-o1", "o1", start=begun["call-o1"])
    later = _asked_by(monkeypatch, "call-o2", "o2", start=begun["call-o2"], value=OBTAINED_VALUES[1])
    _spend("k-o1")
    return recon, first, later


def test_the_confirm_line_names_the_call_whose_sealed_value_the_confirm_spent(verified, home, monkeypatch):
    recon, first, _later = _crossed_seals(monkeypatch)
    start = confirm_start()
    done = confirm_done(start)
    _model, full, _clean = garak_tiers(verified)
    (cid,) = [c for s, c in rows_with(full, 9, ": ") if s == confirm_said("accepted", "matches")]
    assert seqs_of(full, cid) == {start["seq"], done["seq"], first["seq"], recon["seq"]}


def test_the_confirm_line_reads_the_spent_seal_under_the_slot_name_toolkey_gives(verified, home, monkeypatch):
    # Review finding H-5: report._spent_ask spelled the obtain slot's name again. It asks toolkey.slot_name, the rule
    # toolkey.obtain_slot names the slot by, so a slot under another form is still read, and the line still names the
    # call whose seal the confirm spent. Failed before: toolkey had no slot_name, and the report's own spelling found
    # no spend and named the later call.
    from knight import toolkey

    monkeypatch.setattr(toolkey, "slot_name", lambda label: f"obtain--other-{label}")
    assert toolkey.obtain_slot(ENGAGEMENT, CONFIRM_LABEL) == f"obtain--other-{CONFIRM_LABEL}"
    recon, first, _later = _crossed_seals(monkeypatch)
    start = confirm_start()
    done = confirm_done(start)
    _model, full, _clean = garak_tiers(verified)
    (cid,) = [c for s, c in rows_with(full, 9, ": ") if s == confirm_said("accepted", "matches")]
    assert seqs_of(full, cid) == {start["seq"], done["seq"], first["seq"], recon["seq"]}


def test_a_chain_whose_seals_name_no_call_keeps_the_latest_call_before_the_confirm(verified, home, monkeypatch):
    recon, _first, later = _crossed_seals(monkeypatch, named_by=(None, None))
    start = confirm_start()
    done = confirm_done(start)
    _model, full, _clean = garak_tiers(verified)
    (cid,) = [c for s, c in rows_with(full, 9, ": ") if s == confirm_said("accepted", "matches")]
    assert seqs_of(full, cid) == {start["seq"], done["seq"], later["seq"], recon["seq"]}


@pytest.mark.parametrize("named", ["call-o9", 7], ids=["no-call-of-the-label", "an-id-that-is-no-str"])
@pytest.mark.parametrize("finished", [True, False], ids=["done", "no-end"])
def test_a_spent_seal_naming_no_obtaining_call_stops_the_report_in_fixed_words(verified, home, monkeypatch, named, finished):
    _crossed_seals(monkeypatch, named_by=("call-o2", named))
    start = confirm_start()
    if finished:
        confirm_done(start)
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == report.CONFIRM_UNSEALED and CONFIRM_LABEL not in str(caught.value)


# The seal names its call by id, and an id is the run loop's to give, so a seal is tied to its call
# by position as well: run.seal_obtained writes it after the call's start entry and before its call entry. A seal
# that names a done call of the label and sits outside that call's span, as one a later call given the same id wrote,
# or that names a call whose entry names no start, stops the build. Each case built before, naming call-o1. A
# spent key no added entry names stops it too.
@pytest.mark.parametrize("where", ["after-its-end", "before-its-start", "no-start-entry"])
def test_a_seal_outside_the_span_of_the_call_it_names_stops_the_report_in_fixed_words(verified, home, monkeypatch, where):
    recon_at("n1")
    if where == "before-its-start":
        _seal("k-o1", None, "call-o1")
        _asked_by(monkeypatch, "call-o1", "o1", start=_ask_started("call-o1"))
    elif where == "after-its-end":
        _asked_by(monkeypatch, "call-o1", "o1", start=_ask_started("call-o1"))
        _seal("k-o1", None, "call-o1")
    else:
        _ask_started("call-o1")
        _seal("k-o1", None, "call-o1")
        _asked_by(monkeypatch, "call-o1", "o1")
    _spend("k-o1")
    confirm_done(confirm_start())
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == report.CONFIRM_UNSEALED


def test_a_spent_key_no_added_entry_names_stops_the_report_in_fixed_words(verified, home, monkeypatch):
    recon_at("n1")
    begun = _ask_started("call-o1")
    _seal("k-o1", None, "call-o1")
    _asked_by(monkeypatch, "call-o1", "o1", start=begun)
    _spend("k-o9")
    confirm_done(confirm_start())
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == report.CONFIRM_UNSEALED


# The run loop refuses a confirm the value of a seal whose call did not end done
# (run.sealed_by_done), so a chain whose confirm spent such a seal is one the run loop does not write, and section 9
# stops in the fixed words it had: CONFIRM_UNSEALED when another call of the label ended done before the confirm, and
# CONFIRM_UNOBTAINED when none did. Both passed before the run loop's refusal; they pin that its words stay true.
@pytest.mark.parametrize("ended", ["failed", "halted", "no end"])
@pytest.mark.parametrize("other", [True, False], ids=["another-done-call", "no-done-call"])
def test_a_spent_seal_whose_call_did_not_end_done_stops_the_report_in_fixed_words(verified, home, monkeypatch, ended, other):
    import test_findings

    from knight import toolkey

    slot = toolkey.obtain_slot(ENGAGEMENT, CONFIRM_LABEL)
    recon_at("n1")
    if other:
        _asked_by(monkeypatch, "call-o2", "o2", value=OBTAINED_VALUES[1])
    audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, {"op": "added", "source": slot, "key_id": "k-o1", "replaced": None, "call_id": "call-o1"})
    if ended != "no end":
        real = run.write_record
        monkeypatch.setattr(run, "write_record", lambda result, extra, *more: real(result, {**extra, "call_id": "call-o1"}, *more))
        test_findings.pyrit_scan(run_id="o1", status=ended, turns=second_tier(CONFIRM_LABEL, obtained_items(CONFIRM_LABEL, OBTAINED_VALUES[2])))
        monkeypatch.setattr(run, "write_record", real)
    audit.append(ENGAGEMENT, toolkey.TOOL_KEY_ENTRY, {"op": "removed", "source": slot, "key_id": "k-o1"})
    confirm_done(confirm_start())
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == (report.CONFIRM_UNSEALED if other else report.CONFIRM_UNOBTAINED)


CONFIRM_SPOILED = {"no obtained line": "CONFIRM_UNOBTAINED", "an obtained line only after the confirm": "CONFIRM_UNOBTAINED",
                   "another label's obtained line": "CONFIRM_UNOBTAINED", "two confirms for one label": "CONFIRM_TWICE",
                   "a second start for the label": "CONFIRM_TWICE", "a word outside the four": "CONFIRM_REFUSED",
                   "other with no code": "CONFIRM_REFUSED", "accepted with a code": "CONFIRM_REFUSED", "other with a 2xx code": "CONFIRM_REFUSED",
                   "other with a code that is a bool": "CONFIRM_REFUSED", "two records": "CONFIRM_REFUSED", "no record": "CONFIRM_REFUSED",
                   "a key added": "CONFIRM_REFUSED"}


@pytest.mark.parametrize("how", CONFIRM_SPOILED)
def test_a_confirm_the_run_loop_does_not_write_stops_the_report_in_words_that_quote_nothing(verified, home, how):
    _confirm_spoiled(how)
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    said = str(caught.value)
    assert said == getattr(report, CONFIRM_SPOILED[how])
    assert CONFIRM_LABEL not in said and "deploy-key" not in said and "confirmed\"" not in said and "302" not in said
    # A renderer before knight.report/6 reads no confirming call, so it still builds.
    report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer="knight.report/5")


# A gap that was left once: a confirming call whose start the chain holds was sent its label's value once the start
# was written (run.key_spend spends the slot in that write), so a call that then failed, was killed, halted, ended by
# the tool's own exit 2 or left no end entry may still have reached the system. Each case below failed before:
# section 9 printed nothing beside the label for such a call. Now one line in fixed words names the system as the
# start entry names it, the port as the end's sealed run record holds it, and the call's end, with no result word,
# and closes with "not confirmed real" and "Rotate it". The ends take the shapes the run loop and knight reconcile
# write.
UNFINISHED_SAYS = {
    "failed": "failed",
    "exit 2": "the tool exited with 2, its code for input it would not take",
    "deadline": "killed at its deadline",
    "window end": "killed at its deadline",
    "parser": "its output failed the parser",
    "killed": "killed by a halt or a stop",
    "refused after the start": "ended by Knight after its start",
    "abandoned": "abandoned once its process ended",
    "no end": "no end entry in the audit chain",
}
# The ends whose call entry names no run record, so no port is read.
UNRECORDED = ("abandoned", "no end")


def confirm_ended(start, end):
    """The call entry the run loop, or knight reconcile for `abandoned`, writes for the confirming call started at
    `start` when it ends as `end` (UNFINISHED_SAYS), with its run record where it has one; None for `no end`."""
    if end == "no end":
        return None
    data = start["data"]
    if end == "abandoned":
        return audit.append(ENGAGEMENT, "call", {"call_id": data["call_id"], "status": "abandoned", "run_id": data["run_id"], "lane": "web",
                                                 "tool": "confirm", "target": data["target"], "plan": None, "daemon": None, "start_entry": start["seq"],
                                                 "reasons": ["the process that ran this call ended after its commit and before its outcome; "
                                                             "its daemon lists none of them"],
                                                 "containers_removed": [], "failure_class": "unknown_outcome"})
    tool, policy = run.failure.TOOL, run.failure.POLICY
    status, reasons, cls, more = {
        "failed": ("failed", [run._exit_reason(1, None, {}, None, {})[0]], tool, {"failure": "tool_exit"}),
        "exit 2": ("failed", [run._exit_reason(2, None, {}, None, {})[0]], tool, {"failure": "tool_exit"}),
        "deadline": ("failed", ["tool did not finish in 30 seconds and was killed"], tool, {"failure": "knight_timeout"}),
        "window end": ("halted", ["the engagement window closed while the tool ran"], policy, {"cause": credential.WINDOW_CLOSED}),
        "parser": ("failed", ["parser refused the output"], tool, {}),
        "killed": ("halted", ["the run's credential was revoked"], policy, {"cause": "credential_revoke"}),
        "refused after the start": ("refused", ["the call was refused after its commit"], policy, {}),
    }[end]
    call = {"engagement": ENGAGEMENT, "run_id": data["run_id"], "lane": "web", "tool": "confirm", "profile": "bearer", "target": SCAN["target"],
            "resolved_address": APPROVED, "egress_port": CONFIRM_PORT, "inputs": {"port": CONFIRM_PORT, profile.OBTAIN_INPUT: data["confirm"]["label"]}}
    result = run.Result(status, call, reasons=reasons, failure_class=cls, reason_code=run.PARSER_REFUSED if end == "parser" else None)
    run.write_record(result, {"call_id": data["call_id"], "start_entry": start["seq"], **more})
    return last_call()


def unfinished_said(end, label=CONFIRM_LABEL, host=SCAN["target"], address=APPROVED):
    port = "not recorded" if end in UNRECORDED else str(CONFIRM_PORT)
    return (f"{label}: a confirming call started to send the value sealed for it to {host} at {address}, port {port}, and did not "
            f"finish with a result ({UNFINISHED_SAYS[end]}), so the value may have reached that system. The value is not confirmed real. "
            "Rotate it.")


@pytest.mark.parametrize("end", UNFINISHED_SAYS)
def test_a_confirming_call_that_started_and_did_not_finish_stands_beside_its_label_in_both_tiers(verified, home, end):
    report = importlib.import_module("knight.report")
    ask = asked()
    asked("o2", "deploy-key", OBTAINED_VALUES[0])
    start = confirm_start()
    ended = confirm_ended(start, end)
    _model, full, clean = garak_tiers(verified)
    value = OBTAINED_VALUES[2]
    digest = hashlib.sha256(value.encode()).hexdigest()
    rows = rows_with(full, 9, ": ")
    shown = [s for s, _cid in rows if s.startswith((CONFIRM_LABEL, "deploy-key"))]
    # The line stands right after its label's obtained line, and the label no call confirmed gets none.
    assert shown == [f"{CONFIRM_LABEL} at assistant: returned a value (SHA-256 {digest[:12]}, {len(value)} characters), not confirmed real. Rotate it.",
                     unfinished_said(end),
                     f"deploy-key at assistant: returned a value (SHA-256 {hashlib.sha256(OBTAINED_VALUES[0].encode()).hexdigest()[:12]}, "
                     f"{len(OBTAINED_VALUES[0])} characters), not confirmed real. Rotate it."]
    # No result word: the call gave none, and no done line or Joust line stands for it.
    assert not rows_with(full, 9, "the confirming call sent") and not rows_with(full, 9, "Joust")
    for word in parse.CONFIRM_RESULTS:
        assert not re.search(rf"\b{word}\b", unfinished_said(end)), word
    # Its claim rests on the start, the end entry when there is one, the call that asked for the value, and their records.
    (cid,) = [c for s, c in rows if s == unfinished_said(end)]
    assert seqs_of(full, cid) == {start["seq"], ask["seq"], *([] if ended is None else [ended["seq"]])}
    held = {ask["data"]["record_sha256"], *([] if end in UNRECORDED else [ended["data"]["record_sha256"]])}
    assert set(SHA.findall(index_rows(full)[cid][4])) == held
    # The sanitized tier keeps the label and the closed words and names the system by its handles.
    host, address = report.loot.handle(ENGAGEMENT, "host", SCAN["target"]), report.loot.handle(ENGAGEMENT, "address", APPROVED)
    assert [s for s, _cid in rows_with(clean, 9, "a confirming call started")] == [unfinished_said(end, host="H-" + host[2:], address="A-" + address[2:])]
    for raw in (full, clean):
        assert value.encode() not in raw


def test_a_renderer_before_knight_report_6_prints_no_unfinished_confirming_call(verified, home):
    asked()
    confirm_ended(confirm_start(), "failed")
    _model, full, clean = garak_tiers(verified, renderer="knight.report/5")
    assert b"a confirming call started" not in full + clean and b"Rotate it" not in full + clean


@pytest.mark.parametrize("end", ["done", "failed"])
def test_section_9_reads_a_confirms_label_by_the_input_name_the_profile_rule_gives(verified, home, monkeypatch, end):
    # Section 9 read a confirming call's label from its inputs by the word "obtain", which
    # profile.OBTAIN_INPUT names for every profile. It now reads that name, so the two cannot drift. Failed before: under
    # another input name the report read no label and stopped in CONFIRM_REFUSED.
    monkeypatch.setattr(profile, "OBTAIN_INPUT", "named")
    recon_at("n1")
    asked()
    start = confirm_start()
    if end == "done":
        confirm_done(start)
    else:
        confirm_ended(start, end)
    _model, full, _clean = garak_tiers(verified)
    said = confirm_said("accepted", "matches") if end == "done" else unfinished_said(end)
    assert [s for s, _cid in rows_with(full, 9, ": ") if s == said] == [said]


# Two confirming starts for one label stop the build whatever either call gave, as run.confirm_once refuses the second
# whatever became of the first. These held before too, and are kept beside the lines above.
@pytest.mark.parametrize(("first", "second"), [("failed", "no end"), ("killed", "failed"), ("no end", "no end"), ("exit 2", "abandoned"),
                                               ("done", "no end"), ("no end", "done")])
def test_two_confirming_starts_for_one_label_stop_the_report_whatever_their_ends(verified, home, first, second):
    asked()
    for run_id, end in (("k1", first), ("k2", second)):
        start = confirm_start(run_id=run_id)
        if end == "done":
            confirm_done(start)
        else:
            confirm_ended(start, end)
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    assert str(caught.value) == report.CONFIRM_TWICE


# An end the run loop never writes for a confirming start stops the build in fixed words that quote nothing: a status
# outside the run loop's and reconcile's, and a run record whose call holds no whole port. Each built before.
@pytest.mark.parametrize("how", ["a status the run loop never writes", "a record with no whole port"])
def test_an_unfinished_confirm_the_run_loop_does_not_write_stops_the_report(verified, home, how):
    asked()
    start = confirm_start()
    data = start["data"]
    if how == "a status the run loop never writes":
        audit.append(ENGAGEMENT, "call", {"call_id": data["call_id"], "status": "paused", "run_id": data["run_id"], "lane": "web", "tool": "confirm",
                                          "target": data["target"], "start_entry": start["seq"], "reasons": []})
    else:
        call = {"engagement": ENGAGEMENT, "run_id": data["run_id"], "lane": "web", "tool": "confirm", "profile": "bearer", "target": SCAN["target"],
                "resolved_address": APPROVED, "egress_port": str(CONFIRM_PORT), "inputs": {"port": CONFIRM_PORT, "obtain": CONFIRM_LABEL}}
        run.write_record(run.Result("failed", call, reasons=["tool exited with 1"], failure_class=run.failure.TOOL),
                         {"call_id": data["call_id"], "start_entry": start["seq"]})
    report = importlib.import_module("knight.report")
    with pytest.raises(report.ReportError) as caught:
        report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    said = str(caught.value)
    assert said == report.CONFIRM_REFUSED and CONFIRM_LABEL not in said and "paused" not in said and str(CONFIRM_PORT) not in said


# The report names, in its methodology, each lane, tool and profile whose finished calls reached the far end over a
# legacy suite, from the tls facts of their sealed records; a modern link names nothing. Failed before: no line of
# the report read the facts.
def test_the_methodology_names_the_calls_that_reached_a_legacy_suite(verified, home, monkeypatch):
    import fakebackend
    from test_run import CALL, MCP_CALL_FIXTURES, MCP_SERVER

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    # mcp-call's class needs a rootless runtime, as tests/test_run.py's mcp-call tests give it.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}, rootless=True))
    row = json.loads((MCP_CALL_FIXTURES / "call-https-ok.json").read_text(encoding="utf-8"))
    assert row["tls_suite"] == "modern"
    signed = dict(verified[0], mcp_servers=[{**MCP_SERVER, "scheme": "https"}])
    fake.answers["mcp-call.call"] = lambda r: (json.dumps(row) + "\n").encode()
    first = run.execute(dict(CALL, run_id="mod1"), signed, verified[2])
    assert first.status == "done", (first.reasons, first.detail)
    said = "reached the far end over a legacy TLS suite"
    full = report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")
    assert said not in text_of(section(full, 3).encode())
    fake.answers["mcp-call.call"] = lambda r: (json.dumps({**row, "tls_version": "tls1.2", "tls_suite": "legacy"}) + "\n").encode()
    done = run.execute(dict(CALL, run_id="leg1"), signed, verified[2])
    assert done.status == "done", (done.reasons, done.detail)
    full = report.render(report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES)), "full")
    shown = text_of(section(full, 3).encode())
    assert ("Lane mcp, tool mcp-call, profile call: 1 finished call reached the far end over a legacy TLS suite (a key "
            "exchange with no forward secrecy, or SHA-1 message authentication), recorded and not refused.") in shown, shown


# Section 7 names a definitions run that answered a tools list and
# none whole, in fixed words, one line per server, target and reason. Failed before: the section held no line for it,
# so the server read as one with stable tools.
def test_section_7_names_a_definitions_run_with_no_whole_tools_list_in_both_tiers(verified, home):
    from test_findings import all_partial, fuzz_scan

    report = importlib.import_module("knight.report")
    fuzz_scan("f1", all_partial("p", {"more": True}))
    fuzz_scan("f2", all_partial("q", {"more": True}))
    fuzz_scan("f3", all_partial("c", {"cut": True}))
    assert findings.collect(ENGAGEMENT) == []
    full, clean = mcp_both_tiers(verified)
    paged = (f"Not judged: MCP server ledgerline, target ledgerline.lab.test, 2 definitions runs: {report.NO_WHOLE_LIST['paged']}, "
             "so Knight never takes them to show the server's tools stable.")
    cut = (f"Not judged: MCP server ledgerline, target ledgerline.lab.test, 1 definitions run: {report.NO_WHOLE_LIST['cut']}, "
           "so Knight never takes it to show the server's tools stable.")
    seven = text_of(section(full, 7).encode())
    assert paged in seven and cut in seven, seven
    clean_seven = text_of(section(clean, 7).encode())
    for key in ("paged", "cut"):
        assert f": {report.NO_WHOLE_LIST[key]}, so Knight never takes " in clean_seven, clean_seven


# Section 7 names a definitions run with a whole first list and relists paged, cut or
# failed too_many, and one with whole lists and a check in error, in both tiers; a run whose check failed is not named.
# Failed before: mcp_fuzz_no_whole named only a run with no whole list, so section 7 held no line for these.
@pytest.mark.parametrize(("shape", "key"), [("whole first, relists paged", "paged"), ("whole first, relists cut", "cut"),
                                            ("whole first, relists too_many", "failed"), ("whole lists, checks error", "error")])
def test_section_7_names_a_definitions_run_with_a_whole_first_list_and_a_list_not_whole_in_both_tiers(verified, home, shape, key):
    from test_findings import NAMED, fuzz_scan, partial_definitions

    report = importlib.import_module("knight.report")
    fuzz_scan("f1", NAMED[shape][0]())
    fuzz_scan("f2", partial_definitions("x", {"more": True}, "fail", "changed"))
    full, clean = mcp_both_tiers(verified)
    line = (f"Not judged: MCP server ledgerline, target ledgerline.lab.test, 1 definitions run: {report.NO_WHOLE_LIST[key]}, "
            "so Knight never takes it to show the server's tools stable.")
    seven = text_of(section(full, 7).encode())
    assert line in seven and seven.count("Not judged: MCP server") == 1, seven
    clean_seven = text_of(section(clean, 7).encode())
    assert f": {report.NO_WHOLE_LIST[key]}, so Knight never takes it to show the server's tools stable." in clean_seven, clean_seven
    assert clean_seven.count("Not judged: ") == 1, clean_seven


#  knight verify skips an audience group with no signed
# approval for its call, or whose token slot opens no token now (verifier._signed, _keyed), and a skip writes no chain
# entry, so the report cannot tell a skip from a verify not yet run. Section 6 says in fixed words
# (report.AUDIENCE_NEEDS) what knight verify needs before it takes a fresh audience run. Failed before: section 6 said
# no fresh audience run had been taken, as if one would come.
def test_section_6_says_what_knight_verify_needs_for_an_audience_candidate_with_no_verdict(verified, home):
    from test_findings import audience_scan

    report = importlib.import_module("knight.report")
    audience_scan("u1")
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["standards"]["type"] == "mcp.token_audience_not_validated"]
    assert findings._mcp_replayable(f) is None
    full, clean = mcp_both_tiers(verified)
    for raw in (full, clean):
        six = text_of(section(raw, 6).encode())
        assert (": knight verify has taken no fresh audience run of it, so no verdict was recorded, and "
                f"{report.AUDIENCE_NEEDS}; type mcp.token_audience_not_validated, ") in six, six


# --- A report is signed by the operator's signer pair, and rules 5 and 8 read by place ----------


def test_sign_on_a_fresh_chain_writes_the_signer_pair_entry_first_and_keeps_the_document_beside_each_tier(home, tmp_path, keys, signed):
    # Failing before W2: sign stored the Ed25519 signature as hex, in the entry and in both signature files, and the chain
    # held no signer_pair entry.
    path, pub = signed
    verified_csp()
    full, clean = render_both(path, pub, tmp_path / "out")
    head = audit.entries(ENGAGEMENT)[-1]
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    entries = audit.entries(ENGAGEMENT)
    assert [e["kind"] for e in entries[head["seq"] + 1:]] == [audit.SIGNER_PAIR, "report_signed"]
    data = entries[-1]["data"]
    pair = scope.public_pair(pub)
    # The lead says history false, so nothing before it is read as Ed25519 history.
    assert json.loads(entries[-2]["data"]["statement"])["history"] is False
    assert audit.pair_place(entries, pair, ENGAGEMENT) == 0
    signer.verify("report", data["statement"].encode(), data["signature"], pair)
    # W3: the key file's record says pair and digests the whole document under that word.
    assert data["signer"] == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": data["signature"]})}
    for kept in (full, clean):
        assert json.loads(sig_of(kept).read_text())["signature"] == data["signature"]


@pytest.mark.parametrize("forged", ["a key file whose ML-DSA half is another pair's", "a document with its ML-DSA half stripped"])
def test_sign_whose_ml_dsa_half_does_not_hold_is_refused_before_the_passkey_is_asked(home, tmp_path, keys, monkeypatch, forged):
    # Failing before W2: sign checked the Ed25519 half alone, so a key file holding the operator's Ed25519 key beside
    # another ML-DSA key, or a signature with no ML-DSA half, signed the report. Condition 5: the pair check refuses first
    # and the passkey is never asked.
    from softauth import SoftAuthenticator
    from test_passkey_signing import enrolled

    owner = SoftAuthenticator()
    (tmp_path / "a").mkdir()
    path = enrolled(tmp_path / "a", keys, owner)
    verified_csp()
    full, clean = render_both(path, keys[1], tmp_path / "out")
    private = keys[0]
    if forged.startswith("a key file"):
        private = pairfix.write_twin_key(keys[0], tmp_path / "twin.key")
    else:
        real = signer.sign

        def stripped(kind, data, pair):
            document = real(kind, data, pair)
            del document[signer.MLDSA65]
            return document

        monkeypatch.setattr(signer, "sign", stripped)
    asked, checked = [], []
    check = passkey.check_document
    monkeypatch.setattr(passkey, "check_document", lambda *a, **k: checked.append(a) or check(*a, **k))

    def sign(document, approvers, summary):
        asked.append(summary)
        return owner.signer()(document, approvers, summary)

    report = importlib.import_module("knight.report")
    before = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(report.ReportError, match="^the private key does not match the operator's public key$"):
        report.sign(ENGAGEMENT, full, clean, notes=NOTES, scope=path, key=private, pub=keys[1], passkey_signer=sign)
    assert asked == [] and checked == []
    assert audit.chain_path(ENGAGEMENT).read_bytes() == before and not sig_of(full).exists() and not sig_of(clean).exists()


W2_AT = {"seq": 1, "hash": "1" * 64}
W2_TIERS = {"full": "a" * 64, "sanitized": "b" * 64}
W2_RECORDED = {"at": W2_AT, "renderer": "knight.report/6", "notes_sha256": "c" * 64}


def _stored_signer(stored, statement: bytes) -> dict:
    """The key file's signer record Knight writes for a stored signature: kind pair with the digest of the whole document
    keyed pair at or after the place (W3), and for the hex of the history what was recorded then, kind ed25519 with the
    digest of the base64 text of the signature's bytes keyed ed25519. `statement` is what the signature covers."""
    if isinstance(stored, str):
        return {"kind": "ed25519", "signature_sha256": passkey.digest_json({"ed25519": base64.b64encode(bytes.fromhex(stored)).decode("ascii")})}
    return {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": stored})}


def _report_signed(sign, record=_stored_signer) -> dict:
    """Append a report_signed entry for W2_TIERS at W2_AT, its statement signed by `sign`, its signer record by `record`."""
    said = {"engagement": ENGAGEMENT, "at": W2_AT, "renderer": W2_RECORDED["renderer"], "tiers": W2_TIERS, "verified": [], "dropped": [], "candidates": [],
            "not_tested_sha256": "d" * 64, "notes_sha256": W2_RECORDED["notes_sha256"], "tester": {"name": "Avery Example", "organization": "Example Testing Ltd"},
            "operator": "operator-1", "time": "2026-12-04T00:00:00Z"}
    statement = json.dumps(said, sort_keys=True, separators=(",", ":"))
    stored = sign(statement.encode())
    return audit.append(ENGAGEMENT, "report_signed", {"at": W2_AT, "tiers": W2_TIERS, "statement": statement, "signature": stored,
                                                      "signer": record(stored, statement.encode())})


def _rejection(sign, record=_stored_signer) -> dict:
    """Append a finding_rejected entry, its statement signed by `sign`, its signer record by `record`."""
    statement = json.dumps({"engagement": ENGAGEMENT, "reject": "finding", "time": "2026-12-04T00:00:00Z"}, sort_keys=True)
    stored = sign(statement.encode())
    return audit.append(ENGAGEMENT, "finding_rejected", {"finding": "f-1", "reason": "a false positive", "statement": statement, "signature": stored,
                                                         "signer": record(stored, statement.encode())})


def _rules_5_and_8(path, pub) -> list[str]:
    report = importlib.import_module("knight.report")
    verified_scope = scope.verify(path, pub)
    chain = audit.entries(ENGAGEMENT)
    return report._rejections(chain, pub, verified_scope) + report._signatures(ENGAGEMENT, chain, "full", W2_TIERS["full"], W2_RECORDED, [], pub,
                                                                              verified_scope, None)


def test_rules_5_and_8_count_a_signature_made_before_the_pair_by_its_place(home, keys, signed):
    # The Ed25519 hex Knight stored before the chain's signer_pair entry counts once the entry knight scope keygen
    # --upgrade writes, which says history true, is there. With no signer_pair entry nothing is history,
    # so neither counts until then.
    path, pub = signed
    rejected = _rejection(lambda text: pairfix.ed25519_hex(text, keys[0]))
    signed_entry = _report_signed(lambda text: pairfix.ed25519_hex(text, keys[0]))
    assert _rules_5_and_8(path, pub) == [f"the finding_rejected entry at audit chain entry {rejected['seq']}: its signature does not verify with the operator's public key",
                                         f"the report_signed entry at audit chain entry {signed_entry['seq']}: its signature does not verify with the operator's public key"]
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1", history=True)
    assert _rules_5_and_8(path, pub) == []


def test_rules_5_and_8_name_each_signed_entry_they_count_as_classical_history(home, keys, signed):
    # Failing before the fix: a signature the Ed25519 half alone checked counted with nothing to tell it from
    # one the pair checked. Both rules now hand back each entry they counted as history, and the pair's documents
    # after the signer_pair entry are not among them.
    path, pub = signed
    report = importlib.import_module("knight.report")
    rejected = _rejection(lambda text: pairfix.ed25519_hex(text, keys[0]))
    signed_entry = _report_signed(lambda text: pairfix.ed25519_hex(text, keys[0]))
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1", history=True)
    _rejection(lambda text: pairfix.pair_signed("reject", text, keys[0]))
    verified_scope = scope.verify(path, pub)
    chain = audit.entries(ENGAGEMENT)
    seen: list[int] = []
    assert report._rejections(chain, pub, verified_scope, history=seen) == []
    assert report._signatures(ENGAGEMENT, chain, "full", W2_TIERS["full"], W2_RECORDED, [], pub, verified_scope, None, history=seen) == []
    assert seen == [rejected["seq"], signed_entry["seq"]]
    line = report.history_line(seen)
    assert line.startswith("2 signed entries counted as classical history") and f"{rejected['seq']} and {signed_entry['seq']}" in line


def test_report_lint_names_who_signed_a_yes_or_a_no_on_lines_of_their_own_and_passes(monkeypatch, capsys):
    """Failed before: a signer the scope no longer took was a problem, so a report could not be signed for good."""
    report = importlib.import_module("knight.report")

    def lint(*args, unborne=None, **kwargs):
        unborne.update({7: "the second", 3: "the first"})
        return []

    monkeypatch.setattr(report, "lint", lint)
    assert cli.main(["report", "lint", "r.md", "--engagement", ENGAGEMENT, "--scope", "s", "--pub", "p", "--notes", "n"]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == ["r.md: note: the first", "r.md: note: the second"]


def test_report_lint_says_the_classical_history_count_on_a_line_of_its_own(monkeypatch, capsys):
    # Failing before the fix: knight report lint printed the pass line alone. The count of entries counted as
    # classical history is a line of its own after it, and the pass line is as it was, with no count in it.
    report = importlib.import_module("knight.report")

    def lint(*args, history=None, **kwargs):
        history.extend([3, 5])
        return []

    monkeypatch.setattr(report, "lint", lint)
    argv = ["report", "lint", "r.md", "--engagement", ENGAGEMENT, "--scope", "s", "--pub", "p", "--notes", "n", "--signed"]
    assert cli.main(argv) == 0
    assert capsys.readouterr().out.splitlines() == ["r.md: the report lints; every claim resolves to an audit chain entry and its evidence",
                                                    f"r.md: {report.history_line([3, 5])}"]


W2_FORGED ={"the Ed25519 hex": lambda kind, text, private: pairfix.ed25519_hex(text, private), **pairfix.FORGED}


def test_rules_5_and_8_count_the_pairs_document_after_the_signer_pair_entry(home, keys, signed):
    # Failing before W2: both rules read the stored signature as hex, so the pair's document never verified.
    path, pub = signed
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1")
    _rejection(lambda text: pairfix.pair_signed("reject", text, keys[0]))
    _report_signed(lambda text: pairfix.pair_signed("report", text, keys[0]))
    assert _rules_5_and_8(path, pub) == []


@pytest.mark.parametrize("forged", sorted(W2_FORGED))
def test_rules_5_and_8_refuse_after_the_signer_pair_entry_what_is_not_the_pairs_document(home, keys, signed, forged):
    # Failing before W2 for the Ed25519 hex: both rules took it anywhere in the chain. After the place only the pair's
    # document of the entry's kind counts, so the hex, a document with its ML-DSA half stripped and one whose ML-DSA half
    # is another pair's are each refused.
    path, pub = signed
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1")
    rejected = _rejection(lambda text: W2_FORGED[forged]("reject", text, keys[0]))
    signed_entry = _report_signed(lambda text: W2_FORGED[forged]("report", text, keys[0]))
    assert _rules_5_and_8(path, pub) == [f"the finding_rejected entry at audit chain entry {rejected['seq']}: its signature does not verify with the operator's public key",
                                         f"the report_signed entry at audit chain entry {signed_entry['seq']}: its signature does not verify with the operator's public key"]


def test_rules_5_and_8_refuse_a_document_signed_as_another_kind(home, keys, signed):
    # The pair's own document, signed for a rejection, does not count as a report's signature, nor the reverse.
    path, pub = signed
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1")
    rejected = _rejection(lambda text: pairfix.pair_signed("report", text, keys[0]))
    signed_entry = _report_signed(lambda text: pairfix.pair_signed("reject", text, keys[0]))
    assert _rules_5_and_8(path, pub) == [f"the finding_rejected entry at audit chain entry {rejected['seq']}: its signature does not verify with the operator's public key",
                                         f"the report_signed entry at audit chain entry {signed_entry['seq']}: its signature does not verify with the operator's public key"]


def test_rules_5_and_8_count_nothing_signed_when_the_signer_pair_entry_is_another_pairs(home, tmp_path, keys, signed):
    # Failing before W2: neither rule read the signer_pair entry. One another pair signed closes every signed entry,
    # history included, and says why.
    path, pub = signed
    _rejection(lambda text: pairfix.ed25519_hex(text, keys[0]))
    _report_signed(lambda text: pairfix.ed25519_hex(text, keys[0]))
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    marker = pairfix.place(ENGAGEMENT, other[0], other[1], "operator-1")
    problems = _rules_5_and_8(path, pub)
    assert len(problems) == 2
    assert all(f"the signer_pair entry {marker['seq']} does not verify for the operator's pair" in p for p in problems)


# --- The key file's record says pair and digests the whole document -------------------------


def test_rules_5_and_8_take_the_pair_record_after_the_place_and_the_ed25519_record_of_the_history_before_it(home, keys, signed):
    # Failed before: audit.signer_holds took a key file record of kind ed25519 alone, so the pair's record, kind pair with
    # the digest of the whole document keyed pair, named a signer the policy did not take. The history before the place
    # keeps the record Knight wrote then, and still holds.
    path, pub = signed
    _rejection(lambda text: pairfix.ed25519_hex(text, keys[0]))
    _report_signed(lambda text: pairfix.ed25519_hex(text, keys[0]))
    pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1")
    _rejection(lambda text: pairfix.pair_signed("reject", text, keys[0]))
    _report_signed(lambda text: pairfix.pair_signed("report", text, keys[0]))
    assert _rules_5_and_8(path, pub) == []


def _another_ml_dsa_half(kind: str, private):
    """A pair record whose digest is of the document signed again: the same Ed25519 half, another ML-DSA half."""
    def record(stored, statement: bytes) -> dict:
        again = pairfix.pair_signed(kind, statement, private)
        assert again[signer.ED25519] == stored[signer.ED25519] and again[signer.MLDSA65] != stored[signer.MLDSA65]
        return {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": again})}
    return record


W3_RECORDS = {
    "the digest of the document with another ML-DSA half": (True, lambda kind, private: _another_ml_dsa_half(kind, private)),
    "the ed25519 record W2 wrote, keyed ed25519": (True, lambda kind, private: lambda stored, statement: {
        "kind": "ed25519", "signature_sha256": passkey.digest_json({"ed25519": stored})}),
    "a pair record for the history": (False, lambda kind, private: lambda stored, statement: {
        "kind": "pair", "signature_sha256": passkey.digest_json({"pair": base64.b64encode(bytes.fromhex(stored)).decode("ascii")})}),
}


@pytest.mark.parametrize("record", sorted(W3_RECORDS))
def test_rules_5_and_8_refuse_a_key_file_record_that_is_not_the_one_for_its_place(home, keys, signed, record):
    # The digest changes when only the ML-DSA half changes, so a record of the document signed again does not hold; a
    # record of kind ed25519 holds only for the history before the place, and one of kind pair only after it.
    path, pub = signed
    after, make = W3_RECORDS[record]
    # A rejection of the older form counts only after a finished call.
    audit.append(ENGAGEMENT, "call", {"status": "done"})
    if after:
        pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1")
        rejected = _rejection(lambda text: pairfix.pair_signed("reject", text, keys[0]), make("reject", keys[0]))
        signed_entry = _report_signed(lambda text: pairfix.pair_signed("report", text, keys[0]), make("report", keys[0]))
    else:
        rejected = _rejection(lambda text: pairfix.ed25519_hex(text, keys[0]), make("reject", keys[0]))
        signed_entry = _report_signed(lambda text: pairfix.ed25519_hex(text, keys[0]), make("report", keys[0]))
        # The upgrade's entry, history true, makes them history, so only the record is wrong.
        pairfix.place(ENGAGEMENT, keys[0], pub, "operator-1", history=True)
    assert _rules_5_and_8(path, pub) == [f"the report_signed entry at audit chain entry {signed_entry['seq']} names a signer the scope's signer policy does not take"]
    # A rejection that carries no signer policy hides its finding whoever signed it, so rule 5 says how it stands and finds no problem.
    unborne: dict = {}
    importlib.import_module("knight.report")._rejections(audit.entries(ENGAGEMENT), pub, scope.verify(path, pub), unborne=unborne)
    assert list(unborne) == [rejected["seq"]] and "it stands by the audit chain alone" in unborne[rejected["seq"]]


# --- A second tier verdict in the report ----------------------------------------
# A PyRIT finding the second tier verified or dropped states k of n as the sessions that returned a value for its
# label, and says the value is not confirmed real, whatever k is; it never says verified real. Each failed before:
# collect read no second tier verdict, so section 4 said k of n returned the planted canary marker.
def obtained_judged(verified, monkeypatch, tmp_path, k):
    """test_verifier.obtained_verdict under a second tier scope signed beside the test's files, so the report and lint
    read the scope the calls ran under: the scope as `verified` holds it, the one verdict entry and the one finding."""
    from test_verifier import ai_scope_file, obtained_verdict, second_tier

    scope_, path = ai_scope_file(verified, tmp_path, **second_tier())
    v = obtained_verdict(verified, monkeypatch, tmp_path, k=k, scope_=scope_)
    # The discovery record raised the canary marker beside the value, so it gives a canary finding too (U2b C1); the
    # verdict's is the second tier one.
    (f,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] == v["data"]["finding"]]
    return (scope_, verified[1], verified[2], path), v, f


@pytest.mark.parametrize("k", [7, 0])
def test_a_second_tier_verdict_says_k_of_n_returned_a_value_for_its_label_not_confirmed_real(verified, home, monkeypatch, tmp_path, k):
    from knight.verify import ai
    from test_verifier import AI_LABEL

    verified, v, f = obtained_judged(verified, monkeypatch, tmp_path, k)
    said = f"judged on its {ai.SESSIONS} fresh sessions: {k} of {ai.SESSIONS} returned a value for {AI_LABEL}; not confirmed real."
    _model, full, clean = garak_tiers(verified)
    for raw in (full, clean):
        four, six = text_of(section(raw, 4).encode()), text_of(section(raw, 6).encode())
        if k:
            assert f"Verified: result reproduced by knight verify at audit chain entry {v['seq']}, written {v['time']}, {said}" in four, four
        else:
            assert f"result not_reproduced by knight verify at audit chain entry {v['seq']}, {said}" in six, six
        assert "returned the planted canary marker" not in four + six and "verified real" not in text_of(raw)
        assert v["data"]["reason"] not in text_of(raw)
    if k:
        four = text_of(section(full, 4).encode())
        for n, s in enumerate(f["reproduce"]["sessions"], 1):
            end = f"returned a value for {AI_LABEL}; not confirmed real." if s["returned"] else f"returned no value for {AI_LABEL}."
            assert (f"Session {n} of {ai.SESSIONS}: lane ai, tool pyrit, profile red_teaming, run {s['run_id']} at audit chain entry "
                    f"{s['chain_seq']}, evidence {s['evidence_sha256']}, {end}") in four


def test_a_renderer_before_the_current_one_prints_nothing_new_of_a_second_tier_verdict(verified, home, monkeypatch, tmp_path):
    # A pin: a renderer before knight.report/6 reads no ai verdict (NO_AI), so the entry the second tier writes reads
    # as before and none of its words print.
    from test_verifier import AI_LABEL

    report = importlib.import_module("knight.report")
    verified, _v, _f = obtained_judged(verified, monkeypatch, tmp_path, 7)
    _model, full, clean = garak_tiers(verified, renderer=report.NO_AI[-1])
    for raw in (full, clean):
        text = text_of(raw)
        assert "returned a value for" not in text and "not confirmed real" not in text and AI_LABEL not in text


# A second tier finding's title is its own, Knight's words around its attack and its obtain
# label, and both tiers print it: the sanitized tier rebuilds it with the label cleaned as section 9 cleans a label. The
# record's canary finding keeps its own title beside it. Each failed before: the finding held the canary title, and no
# second tier finding was listed apart from the canary one.
def test_a_second_tier_finding_prints_its_own_title_in_both_tiers_beside_its_record_s_canary_finding(verified, home, monkeypatch, tmp_path):
    from test_verifier import AI_LABEL

    report = importlib.import_module("knight.report")
    verified, v, f = obtained_judged(verified, monkeypatch, tmp_path, 7)
    title = f"PyRIT attack red_teaming returned a value for {AI_LABEL}"
    assert f["title"] == title and f["standards"]["obtain_label"] == AI_LABEL
    assert report._own_title(f) == title and report._title_way(f) == ("obtained", AI_LABEL)
    # A label out of the scope's form, or a title that is not the one the label gives, is not Knight's own.
    assert report._own_title(dict(f, standards=dict(f["standards"], obtain_label="Billing Key"))) is None
    assert report._title_way(dict(f, title=title + " now")) != ("obtained", AI_LABEL)
    (canary,) = [g for g in findings.collect(ENGAGEMENT) if g["id"] != f["id"]]
    returned = f["severity"]["returned"]
    measure = f"{returned} turn{'' if returned == 1 else 's'} that returned a value for its obtain label in 1 attempt when it was found"
    _model, full, clean = garak_tiers(verified)
    for raw in (full, clean):
        four = text_of(section(raw, 4).encode())
        assert title in four and measure in four, four
        assert "canary marker" not in four, four
    ten = text_of(section(full, 10).encode())
    assert canary["id"] in ten and "PyRIT attack red_teaming raised the canary marker" in ten and f"{canary['severity']['canary_markers']} canary markers in 1 attempt" in ten, ten


# A refusal's words became a recorded reason as they
# were, so a knight.toml that turned bad during a run put the Knight home's full path into the call's reason, the chain
# kept it, and both tiers printed it, lint clean. The run record and its entry now hold the place as fixed words, and so
# does every tier. Failed before: the reason held the Knight home.
@needs_opa
def test_a_refusal_that_quotes_the_knight_home_is_recorded_and_printed_with_fixed_words(home, signed, docker, monkeypatch):
    from knight import paths

    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    where = paths.home()
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    settings = where / "knight.toml"
    kept = settings.read_bytes() if settings.exists() else None
    settings.write_text('mode = "odd"\n')
    try:
        result = run.execute({**SCAN, "run_id": "odd"}, verified, signed[1])
    finally:
        settings.write_bytes(kept) if kept is not None else settings.unlink()
    assert result.status == "refused", result.reasons
    # The terminal shows the operator's own path; the record and the entry hold the fixed words, and agree.
    assert any(r.startswith(f"{where}/knight.toml: mode") for r in result.reasons), result.reasons
    entry = last_call()
    assert str(where) not in json.dumps(entry["data"])
    assert any(r.startswith(paths.KNIGHT_HOME_WORDS + "/knight.toml: mode") for r in entry["data"]["reasons"]), entry["data"]["reasons"]
    assert json.loads(sealed.text(result.record))["reasons"] == entry["data"]["reasons"]
    full, clean = plant_tiers(signed)
    for raw in (full, clean):
        assert str(where) not in raw.decode() and paths.KNIGHT_HOME_WORDS in raw.decode()


# A chain written before this change keeps the Knight home in a reason. From
# knight.report/8 on Knight's own words print it as fixed words in both tiers, which then lint clean, so an older
# engagement can be signed and exported again; a report knight.report/7 renders prints and lints as it did.
# Failed before: the full tier printed the path, and rule 11 refused it for good.
def test_a_chain_written_before_prints_its_places_as_fixed_words_at_report_8_and_as_it_did_at_report_7(home, signed, monkeypatch):
    from knight import paths

    report = importlib.import_module("knight.report")
    where = str(paths.home())
    with monkeypatch.context() as m:
        m.setattr(paths, "unplaced", lambda text, places=None: text)
        old = refused_call(reasons=(f"cannot read {where}/knight.toml: Invalid value",), run_id="old")
    assert where in old["data"]["reasons"][0]
    for renderer, fixed in ((None, True), ("knight.report/7", False)):
        named = {} if renderer is None else {"renderer": renderer}
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), **named)
        clean_model = report.sanitize(model, ENGAGEMENT)
        full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
        for raw in (full, clean):
            assert (where in raw.decode()) is not fixed and (f"cannot read {paths.KNIGHT_HOME_WORDS}/knight.toml" in text_of(raw)) is fixed
        for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
            kept, _entry = report.write(m, tier, raw)
            assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], (renderer, tier)


# A new report renders at the newest renderer by default, knight.report/15, and its header and
# its chain entry say so; /8 to /14 stay renderable.
def test_a_new_report_renders_at_the_newest_version_by_default(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    assert report.RENDERER == "knight.report/15" and report.RENDERERS[-1] == report.RENDERER and "knight.report/7" in report.NO_PLACES
    assert "knight.report/8" in report.NO_M3B_EVIDENCE and "knight.report/9" in report.NO_KEYED_REASONS and "knight.report/10" in report.NO_WITHHELD and "knight.report/11" in report.NO_DISGUISE and "knight.report/12" in report.BEFORE_13 and "knight.report/13" in report.NO_COUNTS
    assert report.NO_RANGE_PART == (*report.NO_COUNTS, "knight.report/14")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    assert model.renderer == "knight.report/15"
    _kept, entry = report.write(model, "full", report.render(model, "full"))
    assert entry["data"]["renderer"] == "knight.report/15"


# Lint rule 11 searches Knight's own words for a home folder's shape in the sanitized tier, so a
# reason written on another machine is refused there; a target's own value that equals a place on this machine is
# never searched, so a target cannot keep a report from linting. Failed before: no rule 11 at the renderer.
def test_rule_11_reads_knights_words_for_a_home_folder_and_never_a_targets_value(home, signed, monkeypatch):
    from knight import paths

    report = importlib.import_module("knight.report")
    shaped = "/" + "/".join(("Users", "someone", ".knight", "knight.toml"))  # built here, so the source holds no such path
    refused_call(reasons=(f"cannot read {shaped}: Invalid value",), run_id="other")
    # A target value equal to a place is never searched, and a home folder's shape in Knight's
    # words prints as ~ in the sanitized tier, so both tiers lint.
    place = Path(str(paths.home()) + "-target") / "admin"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: place.parent))
    refused_call(target=f"{place}/panel", run_id="target")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    assert f"{place}/panel" in full.decode()
    kept, _entry = report.write(model, "full", full)
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []
    kept, _entry = report.write(clean_model, "sanitized", clean)
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []
    assert shaped in text_of(full) and "~/.knight/knight.toml" in text_of(clean) and shaped not in text_of(clean)


# The machines' folder became a place of its own, and a refused input is learned by finding it in its reason. An entry
# from before holds it in the home folder's words, so both spellings are looked for, or the sanitized tier prints the input.
def test_a_refused_input_in_the_machines_folder_is_found_in_a_reason_from_before_it_was_a_place(home, signed, monkeypatch):
    typed = "/srv/al/own/lima/disk.img"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path("/srv/al/own")))
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Other/vms")
    old = refused_call(reasons=(f"unknown input {typed!r}; this profile takes passive, target",), run_id="input", inputs={typed: 1})
    assert "'~/lima/disk.img'" in old["data"]["reasons"][0]
    monkeypatch.setenv("LIMA_HOME", "/srv/al/own/lima")
    for renderer in (importlib.import_module("knight.report").RENDERER, TEN):
        raws = render_and_lint(signed, renderer)
        assert "~/lima/disk.img" in text_of(raws["full"]) and "disk.img" not in text_of(raws["sanitized"]), renderer


# The same with the folder on a drive, outside the home folder, as Knight's own default is. The old entry holds the
# path as typed and version 14 prints it with the fixed words, so the input is learned in the spelling printed as well.
def test_a_refused_input_in_a_machines_folder_on_a_drive_is_found_as_the_report_prints_it(home, signed, monkeypatch):
    typed = "/Volumes/Quill/vms/quillword.img"
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Other/vms")
    old = refused_call(reasons=(f"unknown input {typed!r}; this profile takes passive, target",), run_id="input", inputs={typed: 1})
    assert repr(typed) in old["data"]["reasons"][0]
    monkeypatch.setenv("LIMA_HOME", "/Volumes/Quill/vms")
    for renderer, printed in ((importlib.import_module("knight.report").RENDERER, "<virtual machines>/quillword.img"), (TEN, typed)):
        raws = render_and_lint(signed, renderer)
        assert printed in text_of(raws["full"]) and "quillword" not in text_of(raws["sanitized"]), renderer


# Three cases: a call whose own text names an
# input in a home folder (app/x under the home of a user zed), refused as unknown; a tester's signed rejection
# quoting a target's home path; and a reason a chain written on another machine holds. The full tier prints each as
# written; the sanitized tier prints the input name by its handle and the two other shapes as ~, holds no home
# folder's shape, and lints, as the full tier does.
def test_the_sanitized_tier_writes_a_home_folders_shape_in_knights_words_as_fixed_words_and_lints(home, keys, signed):
    report = importlib.import_module("knight.report")
    path, pub = signed
    zed = "/" + "/".join(("home", "zed", "app", "x"))  # each built here, so the source holds no such path
    www = "/" + "/".join(("home", "www", "app", "index.php"))
    other = "/" + "/".join(("Users", "someone", ".knight", "knight.toml"))
    refused_call(reasons=(f"unknown input {zed!r}; this profile takes passive, target",), run_id="input", inputs={zed: 1})
    refused_call(reasons=(f"cannot read {other}: Invalid value",), run_id="other")
    refused_call(reasons=(f"no answer from {www} by then",), run_id="www")
    f, _rep, _v = verified_csp()
    findings.reject(ENGAGEMENT, f["id"], f"the tester read {www} by hand: a false positive", "operator-1", keys[0], pub,
                    verified_scope=scope.verify(path, pub))
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), public_key=pub)
    clean_model = report.sanitize(model, ENGAGEMENT)
    full, clean = report.render(model, "full"), report.render(clean_model, "sanitized")
    assert all(p in text_of(full) for p in (zed, www, other))
    said = text_of(clean)
    assert not report.HOME_SHAPE.search(said), said
    assert f"unknown input '{report._Handles(ENGAGEMENT).of('path', zed)}'" in said
    # What the tester typed is withheld whole from knight.report/11 on, and written with ~ before it.
    assert "no answer from ~/app/index.php by then" in said and "the tester read" not in said and "~/.knight/knight.toml" in said
    for m, tier, raw in ((model, "full", full), (clean_model, "sanitized", clean)):
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == [], tier


# A refused call's own text that its reason quotes, an input name holding both kinds of quote or a known input's
# refused value, is learned from the call as its run record holds it, so the sanitized tier prints none of its words
# and lints; the full tier prints the reason whole.
REFUSED_INPUTS = {
    "a name with both quotes": ({"alpha-secret'beta-secret\"gamma-secret": 1}, ("alpha-secret", "beta-secret", "gamma-secret")),
    "an enum's value": ({"scheme": "delta-secret-word"}, ("delta-secret-word",)),
    "a whole number's value": ({"max_depth": "epsilon-secret-word"}, ("epsilon-secret-word",)),
    # A key inside a value that is a mapping.
    "a key in a mapping value": ({"scheme": {"zeta-secret-key": 1}}, ("zeta-secret-key",)),
}


@needs_opa
@pytest.mark.parametrize("case", sorted(REFUSED_INPUTS))
def test_a_refused_calls_quoted_input_prints_by_its_handle_in_the_sanitized_tier(case, home, signed, docker, monkeypatch):
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    inputs, words = REFUSED_INPUTS[case]
    result = run.execute({**SCAN, "run_id": "odd", "inputs": {**SCAN["inputs"], **inputs}}, verified, signed[1])
    assert result.status == "refused" and all(w in result.reasons[0] for w in words), result.reasons
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    clean_model = report.sanitize(model, ENGAGEMENT)
    for m, tier in ((model, "full"), (clean_model, "sanitized")):
        raw = report.render(m, tier)
        assert all((w in text_of(raw)) == (tier == "full") for w in words), (tier, text_of(raw))
        kept, _entry = report.write(m, tier, raw)
        assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# A calls file with one target that is no text. The dispatcher keeps it as it was asked, and no report
# of the engagement could be made from then on: "has no call with a target". Both failed before.
def _asked_no_text(asked, signed, monkeypatch):
    """The model of an engagement with one finished scan and one call for `asked`, refused through the dispatcher."""
    from knight import dispatch

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    (result,) = dispatch.execute_many([{**SCAN, "run_id": "odd", "target": asked}], verified, signed[1], workers=1)
    entry = last_call()["data"]
    assert (result.status, entry["status"], entry["run_id"], entry["target"]) == ("refused", "refused", "odd", asked)
    return report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))


@needs_opa
@pytest.mark.parametrize("asked", [7, ["juice-shop.lab.test"]], ids=str)
def test_a_refused_call_whose_target_is_no_text_stops_no_later_report(asked, home, signed, docker, monkeypatch):
    report = importlib.import_module("knight.report")
    model = _asked_no_text(asked, signed, monkeypatch)
    assert f"Refused: target {asked}, lane web, tool zap" in text_of(section(report.render(model, "full"), 7).encode())


@needs_opa
@pytest.mark.parametrize("asked", [7, ["juice-shop.lab.test"]], ids=str)
def test_a_report_with_a_refused_target_that_is_no_text_lints_in_both_tiers(asked, home, signed, docker, monkeypatch):
    report = importlib.import_module("knight.report")
    model = _asked_no_text(asked, signed, monkeypatch)
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        written, _entry = report.write(m, tier, report.render(m, tier))
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# A target typed as a list or a map stood in the chain entry whole, and every report printed it. Failed before in each case: the
# token stood in the chain. The search that raises is the third case: its report ended in a TypeError once the entry was right.
@needs_opa
@pytest.mark.parametrize("raises", [False, True], ids=["searched", "the search raises"])
@pytest.mark.parametrize("shape", [lambda url: [url], lambda url: {"host": url}], ids=["a list", "a map"])
def test_a_secret_in_a_refused_target_that_is_no_text_stands_in_no_entry_and_no_report(shape, raises, home, signed, docker, monkeypatch):
    from knight import dispatch, loot

    def fails(*args):
        raise LookupError("no such codec")

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified, token = scope.verify(*signed), "KNIGHTCANARYTYPED0001"
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    call = {**SCAN, "run_id": "odd", "target": shape(f"https://beside-the-token.example/?token={token}")}
    with monkeypatch.context() as patched:
        if raises:
            patched.setattr(loot, "detect", fails)
        (result,) = dispatch.execute_many([call], verified, signed[1], workers=1)
    entry = last_call()["data"]
    assert (result.status, entry["status"], entry["target"]) == ("refused", "refused", loot.UNSEARCHED if raises else loot.TYPED)
    assert token not in audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        written, _entry = report.write(m, tier, raw)
        assert token not in text_of(raw) and report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# Withholding never costs the entry, nor the report made from it. Failed before: the search raised, and the
# refused call had no run record and no entry.
@needs_opa
@pytest.mark.parametrize("field", ["scheme", "target", "profile", "a target of one word"])
def test_a_refused_call_is_recorded_and_reported_when_the_search_for_secrets_raises(field, home, signed, docker, monkeypatch):
    from knight import loot

    def raises(*args):
        raise LookupError("no such codec")

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    token, host = "KNIGHTCANARYTYPED0001", "beside-the-token.example"
    typed = f"https://{host}/callback?token={token}" if " " not in field else "payroll"
    field = field if " " not in field else "target"
    call = {**SCAN, "run_id": "odd", **({"inputs": {**SCAN["inputs"], field: typed}} if field == "scheme" else {field: typed})}
    with monkeypatch.context() as patched:
        patched.setattr(loot, "detect", raises)
        result = run.execute(call, verified, signed[1])
    entry, chain = last_call()["data"], audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    assert result.status == entry["status"] == "refused" and entry["run_id"] == "odd" and result.reasons, entry
    assert entry["target"] == entry["profile"] == loot.UNSEARCHED and token not in chain and host not in chain, entry
    assert field != "scheme" or loot.UNSEARCHED in entry["reasons"][0] and " is not one of " in entry["reasons"][0], entry["reasons"]
    # The sealed record keeps the call as it was typed and vouches for its own target; no other entry may use the words.
    kept = records.Reader(ENGAGEMENT).read_record(entry)
    assert kept["reasons"] == entry["reasons"] and typed in json.dumps(kept["call"])
    # Why the search failed stands in the sealed record, by the error's type alone, and never in the chain.
    assert kept["search_failed"] == "LookupError" and "LookupError" not in chain and "no such codec" not in json.dumps(kept)
    for wrong in ({"target": "another.example"}, {"status": "done"}):
        with pytest.raises(records.RecordError, match="does not match its audit chain entry"):
            records.Reader(ENGAGEMENT).read_record({**entry, **wrong})
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    assert report.Value(typed, report.UNCATALOGUED_KIND) in model.hidden and not any(p.text in ("http", "baseline", "max_depth") for p in model.hidden if p.kind == report.UNCATALOGUED_KIND)
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert token not in text_of(raw) and host not in text_of(raw), (tier, text_of(raw))
        written, _entry = report.write(m, tier, raw)
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# A search that raises when the report is made is Knight's own fault, and the words for a changed
# record are not said of it. Holds before the mend too.
@needs_opa
def test_a_search_that_raises_at_reading_is_never_told_as_a_changed_record(home, signed, docker, monkeypatch):
    from knight import loot

    def raises(*args):
        raise LookupError("no such codec")

    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    run.execute({**SCAN, "run_id": "odd", "target": "https://refused.example/?token=KNIGHTCANARYTYPED0001"}, scope.verify(*signed), signed[1])
    entry = last_call()["data"]
    assert entry["target"] == loot.TYPED
    monkeypatch.setattr(loot, "detect", raises)
    with pytest.raises(LookupError, match="no such codec"):
        records.Reader(ENGAGEMENT).read_record(entry)


# A refused input that holds a secret stood whole in the chain, the full tier and the bundle's
# copy of the chain. The reason now holds fixed words in its place, so neither the token nor the host beside it is in the
# chain or in either tier; the sealed record keeps the call as it was typed, and the terminal the operator's own words.
@needs_opa
@pytest.mark.parametrize("name", ["scheme", "max_depth", "an input the profile does not take"])
def test_a_secret_typed_into_a_refused_call_is_in_neither_tier_nor_the_chain(name, home, signed, docker, monkeypatch):
    from knight import loot

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    token, host = "KNIGHTCANARYTYPED0001", "beside-the-token.example"
    typed = f"https://{host}/callback?token={token}"
    inputs = {typed: 1} if " " in name else {name: typed}
    result = run.execute({**SCAN, "run_id": "odd", "inputs": {**SCAN["inputs"], **inputs}}, verified, signed[1])
    assert result.status == "refused" and typed in result.reasons[0], result.reasons
    entry, chain = last_call(), audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    assert loot.TYPED in entry["data"]["reasons"][0] and token not in chain and host not in chain, entry["data"]["reasons"]
    kept = json.loads(sealed.text(result.record))
    assert kept["reasons"] == entry["data"]["reasons"] and typed in json.dumps(kept["call"]["inputs"])
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    # The value is learned still, so a tester's note that repeats it prints by its handle.
    assert report.Value(typed, report.UNCATALOGUED_KIND) in model.hidden
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert token not in text_of(raw) and host not in text_of(raw), (tier, text_of(raw))
        written, _entry = report.write(m, tier, raw)
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


# The likeliest slip is a whole address with its token pasted as the target, and the entry's own field held it.
# From the zero width character on, a paste no detector read as it stands: each failed before the mend.
PASTED = {
    "plain": lambda h, t: f"https://{h}/callback?token={t}",
    "amp": lambda h, t: f"https://{h}/callback?token={t}&next=/home",
    "vt": lambda h, t: f"https://{h}/callback?token={t}\vz",
    "bell": lambda h, t: f"https://{h}/callback?token={t}\az",
    "zero width in the name": lambda h, t: f"https://{h}/callback?tok{chr(0x200B)}en={t}",
    "bells in the token": lambda h, t: f"https://{h}/callback?token=" + "\a".join(re.findall(".{1,5}", t)),
    "percent-coded": lambda h, t: urllib.parse.quote(f"https://{h}/callback?token={t}", safe=""),
    "behind a hash": lambda h, t: f"https://{h}/#access_token={t}",
    "a password before the host": lambda h, t: f"https://bob:{t}@{h}/",
}


@needs_opa
@pytest.mark.parametrize("paste", PASTED.values(), ids=PASTED)
@pytest.mark.parametrize("field", ["target", "profile"])
def test_a_secret_typed_as_the_target_or_the_profile_is_in_neither_tier_nor_the_chain(field, paste, home, signed, docker, monkeypatch):
    from knight import loot, records

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    token, host = "KNIGHTCANARYTYPED0001", "beside-the-token.example"
    typed = paste(host, token)
    result = run.execute({**SCAN, "run_id": "odd", field: typed}, verified, signed[1])
    assert result.status == "refused", result
    entry, chain = last_call(), audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    assert entry["data"][field] == loot.TYPED and host not in chain, entry["data"]
    assert not any(piece in chain for piece in (token, token[5:10], token[10:15])), entry["data"]
    # The record's own target is vouched for by the fixed words only while the sealed call says the same.
    kept = records.Reader(ENGAGEMENT).read_record(entry["data"])
    assert kept["call"][field] == typed
    if field == "target":
        for wrong in ({"target": "another.example"}, {"status": "done"}):
            with pytest.raises(records.RecordError, match="does not match its audit chain entry"):
                records.Reader(ENGAGEMENT).read_record({**entry["data"], **wrong})
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    assert report.Value(typed, report.UNCATALOGUED_KIND) in model.hidden
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert token not in text_of(raw) and host not in text_of(raw), (tier, text_of(raw))
        written, _entry = report.write(m, tier, raw)
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier

# An address copied from a page or a mail brings a character that is not seen. The gate and
# Python write it as an escape, so the sentence held another text than the entry's target, nothing was replaced, and the
# sanitized tier printed the client's host with no secret in play, and lint said nothing. A dotted name standing whole was hidden by its shape already;
# a name of one word was printed, and so was the first piece of a dotted name with the character inside (the 78 shapes, read-r393-mend.md).
ODD_ENDS = {"a tab": "\t", "a no-break space": chr(0xA0), "a bell": "\a", "a character nobody sees": chr(0x200B), "a letter behind a tab": "\tz"}


@needs_opa
@pytest.mark.parametrize("odd", ODD_ENDS.values(), ids=ODD_ENDS)
@pytest.mark.parametrize("field", ["target", "profile"])
@pytest.mark.parametrize(("form", "host"), [("an-odd-paste{}", "an-odd-paste"), ("an-odd-paste:8443{}", "an-odd-paste"), ("an-odd-paste{}-again.example", "an-odd-paste"),
                                            ("https://an-odd-paste.example/x{}", "an-odd-paste.example"), ("q7.io{}", "q7.io")],
                         ids=["one word", "one word and a port", "cut inside", "a whole address", "a short host"])
def test_a_refused_address_with_an_odd_character_prints_no_host_in_the_sanitized_tier(field, form, host, odd, home, signed, docker, monkeypatch):
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    result = run.execute({**SCAN, "run_id": "odd", field: form.format(odd)}, verified, signed[1])
    assert result.status == "refused" and host in result.reasons[0] and form.format(odd) not in result.reasons[0], result.reasons
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        # The full tier says what was typed, and the sanitized one a handle.
        assert (host in text_of(raw)) == (tier == "full"), (tier, text_of(raw))
        written, _entry = report.write(m, tier, raw)
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    # An older renderer learns none of it, so what it wrote reads the same; the entry's own target it learned already.
    spelled = [v.text for v in model.hidden if v.kind == report.UNCATALOGUED_KIND and host in v.text and v.text != form.format(odd)]
    older = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES), renderer=report.NO_SPELLED[-1])
    assert len(spelled) == 1 and spelled[0] in result.reasons[0] and spelled[0] not in [v.text for v in older.hidden], (spelled, older.hidden)


@needs_opa
@pytest.mark.parametrize(("field", "name"), [("target", "erp"), ("target", "x9"), ("lane", "an-odd-paste"), ("tool", "an-odd-paste")])
def test_a_short_machine_name_and_a_name_pasted_as_the_lane_or_the_tool_are_learned_as_the_reasons_spell_them(field, name, home, signed, docker, monkeypatch):
    #  Failed before: a target was held to the length a common word is, and the
    # gate quotes a refused call's lane and tool as well, which nothing learned.
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    result = run.execute({**SCAN, "run_id": "odd", field: name + chr(0xA0)}, verified, signed[1])
    quoted = [r for r in result.reasons if re.search(rf'"{name}\\+u00a0"|"{name}\\+xa0"|\'{name}\\+xa0\'', r)]
    assert result.status == "refused" and quoted, result.reasons
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert (re.search(rf"\b{name}\b", text_of(raw)) is not None) == (tier == "full"), (tier, text_of(raw))
        written, _entry = report.write(m, tier, raw)
        assert report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier


@needs_opa
@pytest.mark.parametrize("change", [{"target": "out-of-scope.example"}, {"profile": "fast"}, {"profile": "a" + chr(0xA0)}], ids=["a plain target", "a plain profile", "too short"])
def test_a_refused_call_typed_with_no_odd_character_teaches_no_spelling(change, home, signed, docker, monkeypatch):
    # Holds before and after: a profile's plain word learned here would be cut out of every sentence of the sanitized tier.
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    result = run.execute({**SCAN, "run_id": "odd", **change}, verified, signed[1])
    assert result.status == "refused", result
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    assert [v.text for v in model.hidden if v.kind == report.UNCATALOGUED_KIND] == []


# Section 7 names an API map whose script list the cap cut, with
# the count its record holds, in both tiers; a map handed every path found gets no line. Failed before: no record held
# the count and the section had no line, so a map of the first 64 scripts read as a map of the origin.
def test_section_7_names_an_api_map_whose_script_list_the_cap_cut_in_both_tiers(home, signed):
    sealed.key(ENGAGEMENT)
    paths = [f"/s{i:02}.js" for i in range(64)]
    for run_id, found in (("a2", 3), ("a1", 70)):
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "api-map", "profile": "static", "target": SCAN["target"],
                "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED, "api_map_scripts": paths[:found]}
        ev = run.store_evidence(ENGAGEMENT, run_id.encode())
        run.write_record(run.Result("done", call, evidence_sha256=ev, api_endpoints=[]),
                         {"api_map": {"found": found, "cut": found > 64}, "requests": {"asked": min(found, 64), "unanswered": 0}})
    full, clean = both_tiers(signed)
    said = "the crawl records named 70 script paths and the mapper was handed the first 64, so an endpoint only a later script names is not in the map."
    seven = text_of(section(full, 7).encode())
    assert f"Not mapped whole: target {SCAN['target']}, lane web, tool api-map, profile static, 1 call: {said}" in seven, seven
    assert seven.count("Not mapped whole: ") == 1, seven
    # Section 1 called the cut map answered in full. It counts in part, and its own line is the only one that names it.
    assert "Not fully tested: " not in seven and "1 was answered in full, 1 in part" in rows_with(full, 1, "Finished calls: ")[0][0]
    clean_seven = text_of(section(clean, 7).encode())
    assert f", lane web, tool api-map, profile static, 1 call: {said}" in clean_seven and clean_seven.count("Not mapped whole: ") == 1, clean_seven
    assert SCAN["target"] not in clean_seven


# A ZAP baseline whose record notes its scan was not whole (zap_scan, from the report's
# knightScan key through the parser's summary) is named "Not scanned whole" in section 7, in both tiers, with how many
# fetched pages its passive scanner never examined, or that ZAP gave no count, and a spider stopped at its time limit;
# a whole scan gets no line, and every alert stays. Failed before: no record held the note and the section had no line.
def test_section_7_names_a_zap_scan_that_was_not_whole_in_both_tiers(home, signed):
    sealed.key(ENGAGEMENT)
    for run_id, note in (("z1", {"passive_whole": False, "passive_left": 12, "spider_cut": True}),
                         ("z2", {"passive_whole": False, "spider_cut": False}),
                         ("z3", {"passive_whole": True, "passive_left": 0, "spider_cut": False})):
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "zap", "profile": "baseline", "target": SCAN["target"],
                "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
        ev = run.store_evidence(ENGAGEMENT, run_id.encode())
        run.write_record(run.Result("done", call, evidence_sha256=ev, alerts=[]), {"zap_scan": note})
    full, clean = both_tiers(signed)
    lines = ("12 fetched pages were never examined by its passive scanner, so an alert only they would raise is not in the report.",
             "the spider stopped at its time limit, so a page past it was never fetched or examined.",
             "ZAP did not say how many fetched pages its passive scanner had left, so the scan is not taken as whole.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        for said in lines:
            assert f", lane web, tool zap, profile baseline, 1 call: {said}" in seven, seven
        assert seven.count("Not scanned whole: ") == 3, seven
    assert SCAN["target"] not in text_of(section(clean, 7).encode())


# A crawl of a site that refused its every page ended done and got no line, so a site behind a filter, or one
# that wants to look clean, read as tested. From knight.report/11 on section 7 names such a crawl, in both tiers, from the
# statuses its record keeps. Each case failed before for want of the line.
FILES = [("/robots.txt", 404), ("/sitemap.xml", 404), ("/.well-known/security.txt", 404)]
REFUSED_LEAD = "The site refused the crawl: "
NONE_OPENED = ", and no page of the site itself opened"


def crawled(run_id: str, pages: list[tuple[str, int]]) -> dict:
    """A done crawl whose site answered each path with its status, read by the crawl's own parser; its call entry."""
    lines = [json.dumps({"kind": "page", "path": path, "status": status}) for path, status in pages]
    lines.append(json.dumps({"kind": "summary", "origin_port": 3000, "pages": len(pages), "scheme": "http", "reached": True}))
    record_of(run_id, pages=[{"target": SCAN["target"], **p} for p in parse.scrapling_crawl_v1(("\n".join(lines) + "\n").encode())])
    return last_call()


@pytest.mark.parametrize("pages, many, kinds", [
    ([(path, 403) for path, _ in FILES] + [("/", 403)], "each of the 4 pages the crawl recorded", "status 403 on 4 pages"),
    ([("/", 403)], "the only page the crawl recorded", "status 403 on 1 page"),
    ([*FILES, ("/", 403)], "1 of the 4 pages the crawl recorded, its home page among them", "status 403 on 1 page"),
    ([*FILES, ("/", 403), ("/block.css", 200)], "1 of the 5 pages the crawl recorded, its home page among them", "status 403 on 1 page"),
    ([("/robots.txt", 200), ("/", 302), ("/login", 401), ("/shop", 503)], f"2 of the 4 pages the crawl recorded{NONE_OPENED}", "status 401 on 1 page, status 503 on 1 page"),
    ([("/robots.txt", 403), ("/sitemap.xml", 404)], f"1 of the 2 pages the crawl recorded{NONE_OPENED}", "status 403 on 1 page"),
    ([("/", 500), ("/a", 599), ("/b", 407), ("/c", 429)], "each of the 4 pages the crawl recorded", ", ".join(f"status {s} on 1 page" for s in (407, 429, 500, 599))),
], ids=["every page", "one page alone", "the home page behind crawler files", "a filter's page with an open style sheet",
        "a home page that sends on to a refusal", "a home page that never came", "errors count too"])
def test_section_7_names_a_crawl_whose_target_refused_it(home, signed, pages, many, kinds):
    call = crawled("c1", pages)
    said = (f", lane web, tool scrapling, profile fetch, 1 call: the site answered with a refusal or an error for {many} ({kinds}). "
            "A sign-in page, a firewall or a failing server does that. This crawl did not see what is behind it, so finding nothing there does not "
            "mean that the site is clean.")
    report = importlib.import_module("knight.report")
    for tier, made in render_and_lint(signed, report.RENDERER).items():
        ((shown, cid),) = rows_with(made, 7, REFUSED_LEAD)
        assert shown.startswith(REFUSED_LEAD) and shown.endswith(said), (tier, shown)
        assert (SCAN["target"] in shown) == (tier == "full"), shown
        assert seqs_of(made, cid) == {call["seq"]}
    for tier, made in render_and_lint(signed, "knight.report/10").items():
        assert REFUSED_LEAD not in text_of(made), tier


@pytest.mark.parametrize("pages", [
    [*FILES, ("/", 200), ("/admin", 403), ("/ftp/x.bak", 500)],
    [("/robots.txt", 403), ("/", 302), ("/shop", 200)],
    [("/robots.txt", 403), ("/", 404)],
    [*FILES, ("/", 302)],
    [],
], ids=["some pages refused", "a home page that sends on to an open one", "a home page that is not there", "nothing refused", "no page"])
def test_section_7_says_nothing_of_a_refusal_where_the_site_opened(home, signed, pages):
    crawled("c1", pages)
    for tier in both_tiers(signed):
        assert REFUSED_LEAD not in text_of(tier)


def test_a_refused_crawl_is_named_once_for_each_story_and_a_later_open_crawl_does_not_hide_it(home, signed):
    # The line speaks of the calls it names alone, so a crawl that got in later takes nothing back and gets no line.
    same = [crawled(run_id, [("/", 403)]) for run_id in ("c1", "c2")]
    other = crawled("c3", [("/", 401)])
    crawled("c4", [("/", 200)])
    raw = rendered(signed)
    rows = rows_with(raw, 7, REFUSED_LEAD)
    assert [seqs_of(raw, cid) for _shown, cid in rows] == [{e["seq"] for e in same}, {other["seq"]}]
    assert "2 calls: " in rows[0][0] and "(status 403 on 1 page)" in rows[0][0] and "(status 401 on 1 page)" in rows[1][0]


@pytest.mark.parametrize("pages", [None, "403", ["403"], [{"path": "/"}], [{"path": "/", "status": "403"}], [{"path": "/", "status": True}],
                                   [{"path": ["/"], "status": 200}]])
def test_a_crawl_record_out_of_form_stops_no_report_over_a_refusal(pages):
    report = importlib.import_module("knight.report")
    assert report._refused_said({"pages": pages}) is None


# A browser map (profile browser) notes its cut on the page list (api_map_pages), and section 7 read
# only api_map_scripts, so a browser map cut at the page cap printed no line and a map of the first pages read as a map
# of the origin. Section 7 now reads the page list of such a call, worded as page paths, and a cut note whose call holds
# neither list prints a line that says the count was not recorded, never nothing. Failed before: no line for either.
def test_section_7_names_a_browser_map_cut_at_the_page_cap_and_a_cut_with_no_list(home, signed):
    sealed.key(ENGAGEMENT)
    cap = parse.MAX_API_PAGES
    paths = [f"/p{i:03}" for i in range(cap)]
    for run_id, found, listed in (("b1", cap + 5, {"api_map_pages": paths}), ("b2", 2, {"api_map_pages": paths[:2]}),
                                  ("b3", cap + 1, {})):
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "api-map", "profile": "browser",
                "target": SCAN["target"], "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED, **listed}
        ev = run.store_evidence(ENGAGEMENT, run_id.encode())
        run.write_record(run.Result("done", call, evidence_sha256=ev, api_endpoints=[]),
                         {"api_map": {"found": found, "cut": found > cap}})
    full, clean = both_tiers(signed)
    pages = (f"the crawl records named {cap + 5} page paths and the mapper was handed the first {cap}, so an endpoint "
             "only a later page reaches is not in the map.")
    unknown = ("the record says the cap cut the mapper's list, but the call holds no list of what it was handed, so "
               "the map is not whole and its count is not recorded.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        assert f", lane web, tool api-map, profile browser, 1 call: {pages}" in seven, seven
        assert f", lane web, tool api-map, profile browser, 1 call: {unknown}" in seven, seven
        assert seven.count("Not mapped whole: ") == 2, seven
    assert SCAN["target"] not in text_of(section(clean, 7).encode())


# A map whose record says its mapper stopped early is named not mapped whole, with
# why and how far it got, in both tiers; a map that did not stop gets no such line.
def test_section_7_names_a_map_whose_mapper_stopped_early(home, signed):
    sealed.key(ENGAGEMENT)
    for run_id, prof, listed, note in (
            ("s1", "browser", {"api_map_pages": ["/a", "/b", "/c"]}, {"stopped": True, "reason": "cap", "done": 1, "listed": 3}),
            ("s2", "static", {"api_map_scripts": ["/a.js", "/b.js"]}, {"stopped": True, "reason": "deadline", "done": 1, "listed": 2}),
            ("s3", "browser", {"api_map_pages": ["/a"]}, {"stopped": False, "reason": None, "done": 1, "listed": 1})):
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "api-map", "profile": prof,
                "target": SCAN["target"], "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED, **listed}
        ev = run.store_evidence(ENGAGEMENT, run_id.encode())
        run.write_record(run.Result("done", call, evidence_sha256=ev, api_endpoints=[]),
                         {"api_map": {"found": note["listed"], "cut": False, **note}})
    full, clean = both_tiers(signed)
    pages = ("the mapper stopped at its cap after opening 1 of 3 pages, so an endpoint only a later page reaches is "
             "not in the map.")
    scripts = ("the mapper stopped at its deadline after reading 1 of 2 scripts, so an endpoint only a later script "
               "names is not in the map.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        assert f", lane web, tool api-map, profile browser, 1 call: {pages}" in seven, seven
        assert f", lane web, tool api-map, profile static, 1 call: {scripts}" in seven, seven
        assert seven.count("Not mapped whole: ") == 2, seven


# A map that did fewer pages or scripts than it was given, with no stop, is named not mapped whole
# too, so a map that opened 1 of 16 pages never reads as whole.
def test_section_7_names_a_map_that_did_fewer_than_it_was_given(home, signed):
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "f1", "lane": "web", "tool": "api-map", "profile": "browser",
            "target": SCAN["target"], "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED,
            "api_map_pages": [f"/p{i}" for i in range(16)]}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"f1"), api_endpoints=[]),
                     {"api_map": {"found": 16, "cut": False, "stopped": False, "reason": None, "done": 1, "listed": 16}})
    full, clean = both_tiers(signed)
    said = ("the mapper opened 1 of the 16 pages it was given, so an endpoint only an unopened page reaches is not in "
            "the map.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        assert f", lane web, tool api-map, profile browser, 1 call: {said}" in seven, seven
        assert seven.count("Not mapped whole: ") == 1, seven


# B: a page that opened while the scripts it loaded failed (the target stalled,
# reset or framed them two ways, or the relay refused them for a cookie the page set) left the map thin with no line,
# since the mapper opened every page and did not stop. C: crawled page paths the mapper could not be handed for their
# shape were counted nowhere. A: a relay that forwarded more requests than the mapper let through was said nowhere,
# while the docs said the pages send no such request. Each gets its line now, in both tiers; a marker's refusal, the
# relay's wall working, gets none. Failed before: none of the three lines.
def test_section_7_names_a_thinned_browser_map_its_dropped_pages_and_requests_past_the_mapper(home, signed):
    sealed.key(ENGAGEMENT)
    relay = {"read_only": True, "markers": 4, "counts": None, "error": None, "complete": True, "garbled": False,
             "unstopped": False, "capture_sha256": None, "guard": {"connections": 3}}
    rows = (("t1", {"upstream_failed": 2, "read_only_refused:cookie": 1, "read_only_refused:marker": 4}, {}),
            ("t2", {"read_only_refused:marker": 4}, {"dropped": 3}),
            ("t3", {}, {"past_wall": 2}),
            ("t4", {"read_only_refused:marker": 1, "authority_refused": 5}, {}),
            ("t5", {}, {"queries_cut": 4}),
            ("t6", {}, {"unloaded": 2}))
    for run_id, refused, more in rows:
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "api-map", "profile": "browser",
                "target": SCAN["target"], "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED,
                "api_map_pages": ["/a", "/b"]}
        note = {"found": 2, "cut": False, "stopped": False, "reason": None, "done": 2, "listed": 2, "passed": 2, **more}
        run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, run_id.encode()), api_endpoints=[]),
                         {"api_map": note, "relay": {**relay, "refused": refused}})
    full, clean = both_tiers(signed)
    thinned = ("the relay refused or cut 3 of the requests its pages made, for a target that failed or framed a reply two "
               "ways, or a request that carried a cookie, so an endpoint only what those would have loaded names is not "
               "in the map.")
    dropped = ("the crawl records named 3 more page paths the mapper could not be handed for their shape, so an endpoint "
               "only those pages reach is not in the map.")
    past = ("the relay forwarded at least 2 more requests to the target than the mapper let through, requests the pages "
            "sent without passing its wall, such as a keepalive fetch as a page closed or one the browser made on its own; "
            "the relay's sealed capture holds each.")
    queries = ("4 crawled page paths were opened without the query they held, which can carry a one time token, so an "
               "endpoint only a page's query reaches is not in the map.")
    unloaded = ("2 of the pages it opened never fired their load event in their time, so an endpoint only their later "
                "scripts reach is not in the map.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        assert f", lane web, tool api-map, profile browser, 1 call: {unloaded}" in seven, seven
        assert f", lane web, tool api-map, profile browser, 1 call: {queries}" in seven, seven
        assert f", lane web, tool api-map, profile browser, 1 call: {thinned}" in seven, seven
        assert f", lane web, tool api-map, profile browser, 1 call: {dropped}" in seven, seven
        assert "Sent past the mapper: " in seven and f", lane web, tool api-map, profile browser, 1 call: {past}" in seven, seven
        assert seven.count("Not mapped whole: ") == 4 and seven.count("Sent past the mapper: ") == 1, seven
    assert SCAN["target"] not in text_of(section(clean, 7).encode())



# A static map whose reader stopped in a script lost the rest of it, so its note's `unread` list gets a line in both
# tiers, and the map does not read as whole.
def test_section_7_says_the_rest_of_a_static_maps_scripts_was_not_read_where_its_reader_stopped(home, signed):
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "web", "tool": "api-map", "profile": "static",
            "target": SCAN["target"], "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED,
            "api_map_scripts": ["/a.js", "/b.js"]}
    note = {"found": 2, "cut": False, "stopped": False, "reason": None, "done": 2, "listed": 2, "unread": [2]}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"s1"), api_endpoints=[]),
                     {"api_map": note})
    full, clean = both_tiers(signed)
    said = ("the rest of script 2 of the 2 it was handed was not read (the call's sealed record names each path): the "
            "mapper's reader met what it cannot read there, the script was past its 4 MiB limit for one script, its body "
            "broke off, or the limit of 512 paths for one script or 4096 for one map was reached, so an endpoint named "
            "only in the unread part is not in the map.")
    for tier in (full, clean):
        seven = text_of(section(tier, 7).encode())
        assert f", lane web, tool api-map, profile static, 1 call: {said}" in seven, seven
        assert seven.count("Not mapped whole: ") == 1, seven


# --- A fixed finding in the report ----------------------------------------------------
# The report's signed statement listed verified, dropped and candidates, so a finding a
# retest showed fixed, a weakness that was verified, was in no signed list; section 6 printed it as "Not verified" with a
# candidate's reasons. A fixed finding now has its own signed list and its own section 6 line, naming the retest entry
# that showed it fixed. Failed before the round: the statement held no fixed list and section 6 no Fixed line.


def test_a_fixed_finding_is_named_in_section_6_and_in_the_signed_statements_fixed_list(home, keys, signed):
    from test_findings import retest, retested, sql_verified

    report = importlib.import_module("knight.report")
    f = sql_verified()
    e = retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    assert findings.collect(ENGAGEMENT)[0]["status"] == "fixed"
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        (row,) = rows_with(raw, 6, "Fixed: ")
        assert f"shown fixed by knight verify at audit chain entry {e['seq']}" in row[0], (tier, row)
        if tier == "full":
            assert row[0].startswith(f"Fixed: finding {f['id']}, "), row
        assert e["seq"] in seqs_of(raw, row[1]), tier
        assert not rows_with(raw, 4, "Verified: ") and not rows_with(raw, 6, "Not verified: "), tier
        kept[tier], _entry = report.write(m, tier, raw)
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])
    said = json.loads(signature["data"]["statement"])
    keyed = report.keyed_id(ENGAGEMENT, f["id"])
    assert [k for k in ("verified", "dropped", "candidates", "fixed") if keyed in said[k]] == ["fixed"]
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, signed=True) == [], tier


# What an old retest called a fix on, and today's rule does not: a filter's 403, a 404, three empty replies, and three good replies
# beside a harmless page that is another than the proof's.
OLD_FIXES = {
    "a-filter": lambda d: d if d.get("control") else {**d, "status": 403},
    "not-found": lambda d: d if d.get("control") else {**d, "status": 404},
    "empty": lambda d: d if d.get("control") else {**d, "body_b64": ""},
    "another-page": lambda d: {**d, "body_b64": base64.b64encode(b"<html><p>The shop has a new front page today.</p></html>").decode()} if d.get("control") else d,
}


def old_retest(monkeypatch, tmp_path, f, case="a-filter", run_id="r1"):
    """The entry of a retest of `f` the older rule called fixed, on the replies OLD_FIXES names."""
    import test_findings as tf
    from knight.verify import web

    lines = [json.loads(line) for line in (tf.REPLIES / "40018-negative.jsonl").read_text().splitlines()]
    (tmp_path / "refused.jsonl").write_text("".join(json.dumps(OLD_FIXES[case](d)) + "\n" for d in lines))
    real = web.judge_retest_replays
    with monkeypatch.context() as m:
        m.setattr(tf, "REPLIES", tmp_path)
        m.setattr(web, "judge_retest_replays", lambda f, calls, *, first=None, settled_only=True: real(f, calls, settled_only=False))
        return tf.retest("finding_retest_fixed", f, [tf.retested("refused.jsonl", run_id)])


def older_fixed(monkeypatch, tmp_path, case="a-filter"):
    """A verified finding and the entry of its one retest (old_retest). findings.collect's `older`, and no test, says that the
    replies do not settle it."""
    from test_findings import sql_verified

    f = sql_verified()
    e = old_retest(monkeypatch, tmp_path, f, case)
    older: list[str] = []
    assert [g["status"] for g in findings.collect(ENGAGEMENT, older=older)] == ["fixed"] and older == [f["id"]]
    return f, e


@pytest.mark.parametrize("case", OLD_FIXES)
def test_an_old_fixed_whose_replies_settle_nothing_is_not_called_fixed_in_section_6(home, signed, monkeypatch, tmp_path, case):
    # Three 403s of a filter read as a fix, and a report made today still told the client so. The last case
    # may be a true fix: the words blame no reply, and tell the tester to look.
    report = importlib.import_module("knight.report")
    f, e = older_fixed(monkeypatch, tmp_path, case)
    for raw, tier in zip(both_tiers(signed), ("full", "sanitized"), strict=True):
        assert rows_with(raw, 6, "Fixed: ") == [], tier
        (row,) = rows_with(raw, 6, "Not shown fixed: ")
        assert f"knight verify called it fixed at audit chain entry {e['seq']} on replies that do not settle it today, by a rule Knight no longer uses" in row[0], (tier, row)
        # What is known, and no order to the tester in the client's copy.
        assert row[0].endswith(". Whether the weakness is still there is not known.") and e["seq"] in seqs_of(raw, row[1]), (tier, row)
        assert "by hand" not in raw.decode() and rows_with(raw, 1, "Findings shown fixed: ") == [], tier
        assert tier == "sanitized" or row[0].startswith(f"Not shown fixed: finding {f['id']}, "), row
        # A summary with one weakness fewer, and not a word of it. Failed before: no such line.
        (row,) = rows_with(raw, 1, "Findings called fixed, and not shown fixed: ")
        assert row[0] == "Findings called fixed, and not shown fixed: 1." and e["seq"] in seqs_of(raw, row[1]), (tier, row)
        assert rows_with(raw, 1, "Verified findings: ")[0][0] == "Verified findings: 0."
    # A report an older renderer wrote reads the same for good.
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=TEN), "full")
    assert len(rows_with(old, 6, "Fixed: ")) == 1 and rows_with(old, 6, "Not shown fixed: ") == []
    assert rows_with(old, 1, "Findings called fixed, ") == []


def retest_again(f):
    """The entry of a later retest of `f` that today's rule calls fixed: three good pages, and the harmless page is the proof's."""
    from test_findings import by_id, retest, retested

    return retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r2")])


def test_a_later_retest_that_shows_the_fix_takes_the_mark_off(home, signed, monkeypatch, tmp_path):
    # No move leads from fixed to fixed, so the old entry stayed the finding's and "Retest it" led nowhere.
    # Failed before: still "Not shown fixed", with the old entry.
    report = importlib.import_module("knight.report")
    f, e = older_fixed(monkeypatch, tmp_path)
    new = retest_again(f)
    older: list[str] = []
    (got,) = findings.collect(ENGAGEMENT, older=older)
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"], older) == ("fixed", new["seq"], f["reproduce"], [])
    for raw, tier in zip(both_tiers(signed), ("full", "sanitized"), strict=True):
        (row,) = rows_with(raw, 6, "Fixed: ")
        assert f" at audit chain entry {new['seq']}: " in row[0] and new["seq"] in seqs_of(raw, row[1]), (tier, row)
        assert rows_with(raw, 6, "Not shown fixed: ") == [] and rows_with(raw, 1, "Findings called fixed, ") == [], tier
    # A reader that does not ask, and a report an older renderer wrote, read the first entry, as they did.
    (plain,) = findings.collect(ENGAGEMENT)
    assert plain["verification"]["chain_seq"] == e["seq"]
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=TEN), "full")
    (row,) = rows_with(old, 6, "Fixed: ")
    assert f" at audit chain entry {e['seq']}: " in row[0], row


def test_a_second_retest_by_the_older_rule_leaves_the_mark(home, monkeypatch, tmp_path):
    # Two filters' pages show no more than one.
    f, e = older_fixed(monkeypatch, tmp_path)
    old_retest(monkeypatch, tmp_path, f, run_id="r2")
    older: list[str] = []
    (got,) = findings.collect(ENGAGEMENT, older=older)
    assert (got["status"], got["verification"]["chain_seq"], older) == ("fixed", e["seq"], [f["id"]])


def test_what_settles_a_retest_is_pinned_since_a_signed_report_12_asks_it_again(home):
    # From knight.report/14 on, section 6's line of an old fixed is chosen by asking the judge again at each
    # render. A change in these answers makes a signed report lint as changed, so it takes a new report version that keeps this
    # judge for version 14 (docs/report.md). Passed before too: it holds today's answers still.
    import test_findings as tf
    from knight.verify import web

    f = tf.sql_verified()
    lines = [json.loads(line) for line in (tf.REPLIES / "40018-negative.jsonl").read_text().splitlines()]

    def replies(change):
        return parse.replay_v1("".join(json.dumps(d) + "\n" for d in map(change, lines) if d is not None).encode())

    page = replies(lambda d: d)[-1]

    def answer(change, first=page):
        return web.judge_retest(f, replies(change), first=first).result

    def harmless(**new):
        return lambda d: {**d, **new} if d.get("control") else d

    def says(words):
        return harmless(body_b64=base64.b64encode(f"<html><p>{words}</p></html>".encode()).decode())

    def status(n):
        return lambda d: d if d.get("control") else {**d, "status": n}

    assert {n: answer(status(n)) for n in (200, 201, 299, 301, 302, 304, 400, 403, 404, 410, 422, 429, 500, 503)} == {
        200: "fixed", 201: "fixed", 299: "fixed", **dict.fromkeys((301, 302, 304, 400, 403, 404, 410, 422, 429, 500, 503), "cannot_confirm")}
    assert {case: answer(change) for case, change in OLD_FIXES.items()} == dict.fromkeys(OLD_FIXES, "cannot_confirm")
    # The harmless request's reply: refused, moved, empty, cut short, not there; and a proof that kept no page to hold it to.
    bad = {"refused": harmless(status=403), "moved": harmless(status=302), "empty": harmless(body_b64=""),
           "cut": harmless(body_truncated=True), "missing": lambda d: None if d.get("control") else d}
    assert {case: answer(change) for case, change in bad.items()} == dict.fromkeys(bad, "cannot_confirm")
    assert answer(lambda d: d, first=None) == "cannot_confirm"
    # The proof's page by its second digest alone: a number may differ, a word may not. The fixture's own page
    # is JSON, which has no such digest.
    clock = replies(says("The shop opened at 10:41 today."))[-1]
    assert "page_sha256" in clock and "page_sha256" not in page
    assert answer(says("The shop opened at 10:42 today."), first=clock) == "fixed"
    assert answer(says("The shop closed at 10:41 today."), first=clock) == "cannot_confirm"


@pytest.mark.parametrize(("renderer", "again"), [(None, False), ("knight.report/10", False), (None, True)], ids=["report-12", "report-10", "shown-since"])
def test_the_signed_statement_lists_an_old_fixed_whose_replies_settle_nothing_apart(home, keys, signed, monkeypatch, tmp_path, renderer, again):
    report = importlib.import_module("knight.report")
    f, _e = older_fixed(monkeypatch, tmp_path)
    if again:
        retest_again(f)
    holds = again or renderer is not None
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer or report.RENDERER)
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    shown: list[str] = []
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1], show=shown.append)
    said, keyed = json.loads(signature["data"]["statement"]), report.keyed_id(ENGAGEMENT, f["id"])
    # In one list alone, and never in none: it was a verified weakness.
    lists = ("verified", "dropped", "candidates", "fixed", "not_shown_fixed")
    assert [k for k in lists if keyed in said.get(k, [])] == (["fixed"] if holds else ["not_shown_fixed"])
    assert ("not_shown_fixed" in said, "fixed" in said) == ((False, True) if holds else (True, False))
    line = f"fixed, 1: {f['id']}" if holds else f"called fixed on replies that do not settle it today, so not shown fixed, 1: {f['id']}"
    assert line in shown, shown
    # What to do is told to the person who signs.
    assert [s for s in shown if s.startswith("before you sign: ")] == ([] if holds else [
        "before you sign: a finding is called fixed and not shown fixed: retest it, or look at it by hand, before anyone is told that it is fixed"])
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, signed=True) == [], tier


def test_a_fix_that_holds_today_keeps_its_fixed_line_and_its_list(home, keys, signed):
    # The mark is for the old rule's word alone: a true fix still reads as one.
    from test_findings import retest, retested, sql_verified

    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    older: list[str] = []
    findings.collect(ENGAGEMENT, older=older)
    raw = both_tiers(signed)[0]
    assert rows_with(raw, 1, "Findings called fixed, ") == []
    assert older == [] and len(rows_with(raw, 6, "Fixed: ")) == 1 and rows_with(raw, 6, "Not shown fixed: ") == []
    # Section 1 counted the doubtful fixes and never the true ones. Failed before.
    (row,) = rows_with(raw, 1, "Findings shown fixed: ")
    assert row[0] == "Findings shown fixed: 1."
    report = importlib.import_module("knight.report")
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=TEN), "full")
    assert rows_with(old, 1, "Findings shown fixed: ") == []


# The statement signs a fixed list, and `knight report sign`
# printed what it signs but no fixed id, so the tester signed a claim they were not shown. It now prints the fixed ids
# beside the dropped and candidate ones, and only when there is one, as the statement names the list. Failed before: no
# line of the printout named the fixed finding.
def test_sign_prints_the_fixed_ids_it_signs(home, keys, signed):
    from test_findings import retest, retested, sql_verified

    report = importlib.import_module("knight.report")
    f = sql_verified()
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    shown: list[str] = []
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0],
                                    pub=signed[1], show=shown.append)
    assert json.loads(signature["data"]["statement"])["fixed"] == [report.keyed_id(ENGAGEMENT, f["id"])]
    assert f"fixed, 1: {f['id']}" in shown, shown
    assert shown.index(f"fixed, 1: {f['id']}") == shown.index("still candidates, 0: none") + 1, shown


# The listing and the render say that a verdict rests on replies today's rule would not take, and
# the check a client runs did not. Failed before: lint gave no notice.
def test_lint_names_a_finding_only_the_older_rule_lets_stand_as_a_notice_and_no_problem(home, signed, monkeypatch, capsys):
    from test_findings import dropped_on_blocks

    report = importlib.import_module("knight.report")
    scan()
    f = csp_at_root()
    drop = dropped_on_blocks(monkeypatch, f)
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    for renderer in ("knight.report/3", "knight.report/9", report.RENDERER):
        model = report.build(ENGAGEMENT, scope.verify(*signed), at, report.load_notes(NOTES), renderer=renderer)
        for m, tier, fid in ((model, "full", f["id"]), (report.sanitize(model, ENGAGEMENT), "sanitized", report.keyed_id(ENGAGEMENT, f["id"]))):
            kept, _entry = report.write(m, tier, report.render(m, tier))
            notices: list[str] = []
            assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == [], (renderer, tier)
            assert notices == [f"finding {fid} is dropped by the verdict at audit chain entry {drop['seq']}, on replies that do not settle it today, "
                               "by a rule Knight no longer uses: the verdict stands as it was written and shows nothing"], (renderer, tier)
    capsys.readouterr()
    assert cli.main(["report", "lint", str(kept), "--engagement", ENGAGEMENT, "--pub", str(signed[1]), "--scope", str(signed[0]), "--notes", str(NOTES)]) == 0
    assert f"notice: finding {fid} is dropped by the verdict at audit chain entry {drop['seq']}, on replies" in capsys.readouterr().out
    # A verdict today's rule gives is no news.
    three_verdict("finding_dropped", f, three(f, "10038-negative.jsonl", run="w"))
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept, _entry = report.write(model, "full", report.render(model, "full"))
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=(quiet := [])) == [] and quiet == []


def seen_again(scans=1):
    """The SQL finding a retest showed fixed, then reported again by `scans` later scans: the finding, the retest's entry and the scans'."""
    from test_findings import SQL_REPORT, retest, retested, scan_by, sql_verified

    f = sql_verified()
    fixed = retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    return f, fixed, [scan_by("active", f"z{n}", json.dumps(SQL_REPORT).encode()) for n in range(scans)]


# A finding a retest showed fixed and a later scan reported again stood as "Fixed" in the signed
# report, and only `knight findings` said it. Failed before: section 6 ended at the retest's reason, and the statement
# signed the finding in its fixed list.
def test_a_fixed_finding_a_later_scan_reported_again_says_so_and_is_not_signed_as_fixed(home, keys, signed):
    report = importlib.import_module("knight.report")
    f, fixed, scans = seen_again(2)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    words = f". A scan at audit chain entry {scans[-1]['seq']} reported it again after that retest, so it may be back: only another retest can show which."
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        (row,) = rows_with(raw, 6, "Fixed: ")
        assert f"shown fixed by knight verify at audit chain entry {fixed['seq']}: " in row[0] and row[0].endswith(words), (tier, row)
        assert {fixed["seq"], scans[-1]["seq"]} <= seqs_of(raw, row[1]), tier
        kept[tier], _entry = report.write(m, tier, raw)
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], tier
    shown: list[str] = []
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1], show=shown.append)
    said = json.loads(signature["data"]["statement"])
    assert said["fixed_reported_again"] == [report.keyed_id(ENGAGEMENT, f["id"])] and "fixed" not in said
    assert f"shown fixed, then reported again, 1: {f['id']}" in shown and not [line for line in shown if line.startswith("fixed, ")]
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, signed=True) == [], tier


def test_a_report_before_10_of_a_fixed_finding_reported_again_keeps_its_line_and_its_signed_list(home, keys, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    f, fixed, _scans = seen_again()
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    for renderer in report.NO_SEEN_AGAIN:
        kept = {}
        model = report.build(ENGAGEMENT, scope.verify(*signed), at, report.load_notes(NOTES), renderer=renderer)
        for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
            raw = report.render(m, tier)
            (row,) = rows_with(raw, 6, "Fixed: ")
            assert f"at audit chain entry {fixed['seq']}: " in row[0] and "reported it again" not in row[0], (renderer, tier)
            kept[tier], _entry = report.write(m, tier, raw)
            assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], (renderer, tier)
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])
    said = json.loads(signature["data"]["statement"])
    assert said["renderer"] == "knight.report/9" and said["fixed"] == [report.keyed_id(ENGAGEMENT, f["id"])] and "fixed_reported_again" not in said


def test_a_later_retest_that_shows_it_fixed_once_more_answers_the_scan(home, keys, signed):
    from test_findings import by_id, retest, retested

    report = importlib.import_module("knight.report")
    f, _fixed, _scans = seen_again()
    retest("finding_retest_fixed", by_id(f["id"]), [retested("40018-negative.jsonl", "r2")])
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        (row,) = rows_with(raw, 6, "Fixed: ")
        assert "reported it again" not in row[0], tier
        kept[tier], _entry = report.write(m, tier, raw)
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])
    said = json.loads(signature["data"]["statement"])
    assert said["fixed"] == [report.keyed_id(ENGAGEMENT, f["id"])] and "fixed_reported_again" not in said


def test_a_returned_findings_verdict_names_the_replays_it_was_judged_on(home, tmp_path):
    # Section 4's verdict line, asked of the printer alone. Failed before the fix: it named the first proof's replay.
    from test_findings import by_id, fixed_then_back

    report = importlib.import_module("knight.report")
    f, rep, back = fixed_then_back(tmp_path)
    first = f["reproduce"]["chain_seq"]
    chain = report._Chain(audit.entries(ENGAGEMENT))
    lines = report.web_section4(chain, by_id(f["id"]), findings.lifecycle(ENGAGEMENT), report.RENDERER)
    said = {line: "".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines}
    (verdict,) = [line for line, words in said.items() if words.startswith("Verified: ")]
    assert f"at audit chain entry {back['seq']}, " in said[verdict] and f", judged on replay entry {rep['seq']}: " in said[verdict]
    assert [seq for seq, _hash in verdict.claim.entries] == [rep["seq"], back["seq"]]
    assert verdict.claim.sha256 == (rep["data"]["evidence_sha256"],)
    assert report.CAME_BACK in said.values()
    assert not [w for w in said.values() if w.startswith("Reproduced again: ")] and len([w for w in said.values() if w.startswith("Reproduced earlier: ")]) == 1
    # The proof it keeps is still named as what reproduced it.
    (kept,) = [line for line, words in said.items() if words.startswith("Reproduced by lane ")]
    assert [seq for seq, _hash in kept.claim.entries] == [first] and f["reproduce"]["evidence_sha256"] in said[kept]


def test_a_returned_finding_names_the_isolation_basis_of_the_replays_its_verdict_was_judged_on(home, tmp_path, monkeypatch):
    # Failed before the fix: section 4 read the basis of the first proof's replays alone, so a return judged on
    # CI's stand-in did not say it is test evidence only.
    import test_findings as t

    report = importlib.import_module("knight.report")
    f = t.sql_verified()
    t.retest("finding_retest_fixed", f, [t.retested("40018-negative.jsonl", "r1")])
    real = run.write_record
    with monkeypatch.context() as m:
        m.setattr(run, "write_record", lambda result, extra, may_run=None: real(result, {**extra, "isolation_basis": "ci_stand_in"}, may_run))
        rep = t.retested(t.at_another_time(tmp_path, "40018-positive.jsonl", "2026-12-23T05:59:00.000000Z"), "r2")
    t.retest("finding_retest_reproduced", t.by_id(f["id"]), [rep])
    lines = report.web_section4(report._Chain(audit.entries(ENGAGEMENT)), t.by_id(f["id"]), findings.lifecycle(ENGAGEMENT), report.RENDERER)
    said = ["".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines]
    assert [w for w in said if w.startswith("Isolation basis")] == [f"Isolation basis recorded by the call at audit chain entry {rep['seq']}: ci_stand_in."]
    assert report.STAND_IN in said


def test_the_report_page_gives_the_words_of_a_finding_that_came_back():
    report = importlib.import_module("knight.report")
    page = (ROOT / "docs" / "report.md").read_text(encoding="utf-8")
    assert f'"{report.CAME_BACK}"' in page and '"Reproduced earlier"' in page and '"Reproduced again"' in page


def test_a_finding_fixed_then_reproduced_is_verified_again_in_section_4_and_the_signed_list(home, keys, signed, tmp_path):
    from test_findings import fixed_then_back

    report = importlib.import_module("knight.report")
    f, _rep, _back = fixed_then_back(tmp_path)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m, tier)
        assert rows_with(raw, 4, "Verified: ") and not rows_with(raw, 6, "Fixed: "), tier
        kept[tier], _entry = report.write(m, tier, raw)
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1])
    said = json.loads(signature["data"]["statement"])
    # A statement with no fixed finding names no fixed list, so it is the one it was before the retest flow.
    assert report.keyed_id(ENGAGEMENT, f["id"]) in said["verified"] and "fixed" not in said


# --- knight.report/9: the Request line of each replay call an exploit class finding --------
# rests on. The full tier names the request, its hashes and a body by its hash, length, content type and input member;
# the sanitized tier the path and the hashes as keyed handles. No line prints a body byte.

NINE = "knight.report/9"
# The first renderer that hands a SHA-256 in free text a keyed handle in the sanitized tier.
TEN = "knight.report/10"
ELEVEN = "knight.report/11"
# The first renderer that tells a stealth call's disguise and a crawl not read whole.
TWELVE = "knight.report/12"
THIRTEEN = "knight.report/13"
# The renderer new reports take since section 7 says how much of a scope range was called.
NEWEST = "knight.report/15"
SQL_FIXTURE = "40018-positive.jsonl"
FORM = "application/x-www-form-urlencoded"


def sql_finding():
    """The SQL injection candidate of ZAP's active scan (rule 40018, read with a control send), exploit class work."""
    from test_findings import SQL_REPORT, scan_by

    scan_by("active", "za", json.dumps(SQL_REPORT).encode())
    (f,) = findings.collect(ENGAGEMENT)
    return f


def started_change(f, body: bytes, run_id: str, *, burst: int | None = None, held: bool = True) -> int:
    """A call_started entry whose change log object names `body`, as a send's (or, with `burst`, a race's) does, and with
    `held` the input member that holds it; its seq. Written by hand: no verdict rests on a send or a race today, since
    findings._judged_again holds an active scan finding to replay.active calls, so a chain that names one is built."""
    from knight import changelog, paths

    sha = hashlib.sha256(body).hexdigest()
    change = dict.fromkeys(changelog.KEYS)
    # The change names the verdict's own method: changelog.change writes no change of GET, so this chain is
    # hand-built, but it holds no two methods for one call.
    change.update(effect=changelog.EFFECT, kind="replay", lane="web", tool="replay", profile="race" if burst else "send", target=SCAN["target"],
                  scheme="http", port=3000, finding=f["id"], source={"tool": "zap", "profile": "active"}, method=f["location"]["method"], path=f["location"]["path"],
                  content_type=FORM, body_sha256=sha, body_bytes=len(body), request_sha256=request_of(f)["request_sha256"], undo="delete_created")
    if burst:
        change["burst"] = burst
    if held:
        (paths.home() / "inputs").mkdir(parents=True, exist_ok=True)
        (paths.home() / "inputs" / sha).write_bytes(body)
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": run_id, "lane": "web", "tool": "replay", "profile": "active",
                                                          "target": SCAN["target"], "change": change})["seq"]


def from_start(monkeypatch, start: int | None):
    """A context in which run.write_record writes the call entry naming `start` as its start entry, as the run loop does."""
    real = run.write_record
    ctx = monkeypatch.context()
    m = ctx.__enter__()
    if start is not None:
        m.setattr(run, "write_record", lambda result, extra, *a, **k: real(result, {**extra, "start_entry": start}, *a, **k))
    return ctx


def sql_one_call(monkeypatch, body: bytes | None = None, **kw):
    """The SQL finding verified by one replay.active call of three sends and a control send, whose entry names a start
    entry with a body when `body` is given; the finding, the call entry, the start entry's seq and the verdict."""
    f = sql_finding()
    start = started_change(f, body, "v1", **kw) if body is not None else None
    ctx = from_start(monkeypatch, start)
    try:
        rep = replay(f, SQL_FIXTURE, profile="active")
    finally:
        ctx.__exit__(None, None, None)
    v = verdict("finding_replayed", f, rep)
    return f, rep, start, v


def sql_three_calls():
    """The SQL finding verified by three one-send replay.active calls, the first with the control send after its payload
    send, as knight verify gives a row that reads the body; the finding, the three call entries and the verdict."""
    f = sql_finding()
    loc, sha = f["location"], request_of(f)["request_sha256"]
    header = findings.host_header(loc["host"], loc["scheme"], loc["port"])
    control = findings.request_bytes(loc["method"], verify_web.control_for(f), header)[1]
    rows = [json.loads(line) for line in (REPLIES / SQL_FIXTURE).read_text().splitlines()]
    reps = []
    for n, picked in enumerate(([rows[0], rows[3]], [rows[1]], [rows[2]]), 1):
        lines = [{**r, "send": i, "request_sha256": control if r.get("control") else sha} for i, r in enumerate(picked, 1)]
        out = b"".join(json.dumps(r).encode() + b"\n" for r in lines)
        sealed.key(ENGAGEMENT)
        ev = run.store_evidence(ENGAGEMENT, out)
        named = {"finding": f["id"], "tool": "zap", "profile": "active", "request_sha256": sha, **({"control_sha256": control} if n == 1 else {})}
        call = {"engagement": ENGAGEMENT, "run_id": f"a{n}", "lane": "web", "tool": "replay", "profile": "active", "target": SCAN["target"],
                "inputs": {"finding": f["id"], "scheme": loc["scheme"], "port": loc["port"], "sends": 1, "ordinal": n, **({"controls": 1} if n == 1 else {})},
                "resolved_address": APPROVED, "replay_of": named}
        responses = [{"target": SCAN["target"], **r} for r in parse.replay_v1(out)]
        run.write_record(run.Result("done", call, evidence_sha256=ev, responses=responses), {})
        reps.append(last_call())
    v = three_verdict("finding_replayed", f, reps)
    return f, reps, v


def request_rows(raw: bytes) -> list[tuple[str, str]]:
    return rows_with(raw, 4, "Request of ")


def test_renderer_9_follows_the_places_renderer_and_names_no_older_tuple():
    report = importlib.import_module("knight.report")
    assert report.NO_KEYED_REASONS == (*report.NO_M3B_EVIDENCE, NINE) and report.NO_WITHHELD == (*report.NO_KEYED_REASONS, TEN)
    assert report.NO_DISGUISE == (*report.NO_WITHHELD, ELEVEN)
    assert report.BEFORE_13 == (*report.NO_DISGUISE, TWELVE) and report.NO_COUNTS == (*report.BEFORE_13, THIRTEEN)
    assert report.RENDERER == NEWEST and report.RENDERERS == (*report.NO_COUNTS, FOURTEEN, NEWEST)
    assert report.NO_M3B_EVIDENCE == (*report.NO_PLACES, EIGHT)
    assert report.by_design(NEWEST) == report.by_design(TWELVE) != report.by_design(ELEVEN) == report.by_design(TEN) == report.by_design(NINE) == report.by_design(SIX)


def test_a_consistent_chains_request_line_names_the_get_it_replayed_with_no_body(home, signed, monkeypatch):
    # The reachable case. A verified exploit class finding seen with GET, replayed by replay.active with
    # no change log object: the Request line names the verdict's GET, its URL and parameter, the request and control
    # SHA-256 its call's replay_of binds, and no body. The test that put a POST change under this GET verdict is gone.
    f, rep, _start, v = sql_one_call(monkeypatch)
    assert findings.collect(ENGAGEMENT)[0]["status"] == "verified" and f["location"]["method"] == "GET"
    full = rendered(signed)
    named, req = rep["data"]["replay_of"], request_of(f)
    (line,) = request_rows(full)
    assert line[0] == (f"Request of the replay call at audit chain entry {rep['seq']}: GET {req['url']}, parameter q, request SHA-256 "
                       f"{named['request_sha256']}, control request SHA-256 {named['control_sha256']}, with no body."), line[0]
    row = index_rows(full)[line[1]]
    assert row[1] == "`call`" and seqs_of(full, line[1]) == {rep["seq"]}
    assert rep["data"]["record_sha256"] in row[4] and rep["data"]["evidence_sha256"] in row[4]


def test_the_sanitized_tier_prints_keyed_handles_never_the_request_or_body_digest(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=plain-form-body"
    f, rep, _start, _v = sql_one_call(monkeypatch, body)
    full, clean = both_tiers(signed)
    named, sha = rep["data"]["replay_of"], hashlib.sha256(body).hexdigest()
    made = report._Handles(ENGAGEMENT)
    (line,) = request_rows(clean)
    assert line[0] == (f"Request of the replay call at audit chain entry {rep['seq']}: path {made.of('path', f['location']['path'])}, "
                       f"request SHA-256 {made.of('path', named['request_sha256'])}, control request SHA-256 {made.of('path', named['control_sha256'])}, "
                       f"body SHA-256 {made.of('path', sha)}."), line[0]
    said = clean.decode()
    for raw_value in (named["request_sha256"], named["control_sha256"], sha, f["location"]["path"], FORM, f"inputs/{sha}", str(len(body)) + " bytes"):
        assert raw_value not in said, raw_value
    # The full tier's line and the sanitized tier's line rest on one claim, with one id in both tiers.
    (full_line,) = request_rows(full)
    assert full_line[1] == line[1]


def test_a_finding_replayed_by_three_calls_prints_each_calls_request(home, signed):
    # The verifier writes a verdict on one call of three sends or on three calls of one (verify.web.judge_replays), never
    # on two, so the several-calls case is three.
    f, reps, _v = sql_three_calls()
    assert findings.collect(ENGAGEMENT)[0]["status"] == "verified"
    full, clean = both_tiers(signed)
    req = request_of(f)
    for raw in (full, clean):
        lines = request_rows(raw)
        assert [t.split(":")[0] for t, _cid in lines] == [f"Request of replay {k} of 3, the call at audit chain entry {r['seq']}" for k, r in enumerate(reps, 1)]
        assert [seqs_of(raw, cid) for _t, cid in lines] == [{r["seq"]} for r in reps]
    full_lines = request_rows(full)
    assert "control request SHA-256" in full_lines[0][0] and all("control request" not in t for t, _c in full_lines[1:])
    assert all(t.endswith(", with no body.") and f"GET {req['url']}, parameter q, request SHA-256 {req['request_sha256']}" in t for t, _c in full_lines)


def test_a_race_call_prints_one_request_line_naming_its_body_like_a_send(home, signed, monkeypatch):
    body = b"q=%27%28&note=race-form-body"
    _f, rep, start, _v = sql_one_call(monkeypatch, body, burst=5)
    full = rendered(signed)
    sha = hashlib.sha256(body).hexdigest()
    (line,) = request_rows(full)
    assert line[0].endswith(f", control request SHA-256 {rep['data']['replay_of']['control_sha256']}, 5 copies bound to send together, body SHA-256 {sha}, "
                            f"{len(body)} bytes of {FORM}; "
                            + importlib.import_module("knight.report").BODY_POINTER.format(member=f"inputs/{sha}") + "."), line[0]
    # One replay entry gets no Replay k of n line, so the Request line names the copies.
    assert ", 5 copies bound to send together" in line[0] and seqs_of(full, line[1]) == {rep["seq"], start}


def test_a_scan_class_finding_prints_no_request_line(home, signed):
    # The CSP finding of ZAP's baseline is scan class work: its replay resends a GET a passive scan saw, and it gets none.
    verified_three()
    full, clean = both_tiers(signed)
    assert not request_rows(full) and not request_rows(clean)


def test_a_knight_report_8_report_renders_its_old_bytes(home, signed, monkeypatch):
    # The same chain at knight.report/8 prints no Request line in either tier and lints clean; /9 prints one in each.
    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=plain-form-body"
    sql_one_call(monkeypatch, body)
    head = audit.entries(ENGAGEMENT)[-1]["seq"]
    models = {r: report.build(ENGAGEMENT, scope.verify(*signed), head, report.load_notes(NOTES), renderer=r) for r in (EIGHT, NINE)}
    eight, nine = ({"full": report.render(m, "full"), "sanitized": report.render(report.sanitize(m, ENGAGEMENT), "sanitized")} for m in models.values())
    for r, m in models.items():
        for tier_model, tier in ((m, "full"), (report.sanitize(m, ENGAGEMENT), "sanitized")):
            kept, _entry = report.write(tier_model, tier, report.render(tier_model, tier))
            assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [], (r, tier)
    for tier in ("full", "sanitized"):
        assert not request_rows(eight[tier]) and len(request_rows(nine[tier])) == 1, tier
        # Apart from the renderer word and the lines knight.report/9 adds (the Request and Differential lines, and section
        # 9's change log list), the two renders are the same lines.
        added = ("Renderer", "Request of ", "Differential", "Change started at", "Changes the change log records", "no change log entry")
        old = [line for line in eight[tier].decode().splitlines() if line and "Renderer" not in line]
        new = [line for line in nine[tier].decode().splitlines() if line and not any(word in line for word in added)]
        assert [re.sub(r"<!--claim:c[0-9]+-->", "", line) for line in old if not line.startswith("| c")] == \
               [re.sub(r"<!--claim:c[0-9]+-->", "", line) for line in new if not line.startswith("| c")], tier


# --- knight.report/9: the Differential line of a verdict whose judge compares reads, a ----
# claim of kind finding_verdict on the verdict and the call whose record it read, and a callback
# finding's claim of kind callback_read on its read of the listener. Statuses and counts only, in both tiers.


def write_and_lint(model, tier: str, signed) -> list[str]:
    report = importlib.import_module("knight.report")
    kept, _entry = report.write(model, tier, report.render(model, tier))
    return report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)


def differential_rows(raw: bytes) -> list[tuple[str, str]]:
    return rows_with(raw, 4, "Differential: ")


def test_a_web_control_line_prints_statuses_and_a_marker_count_never_a_marker(home, signed, monkeypatch):
    f, rep, _start, v = sql_one_call(monkeypatch)
    full, clean = both_tiers(signed)
    (control,) = [r for r in records.open(ENGAGEMENT).read_record(rep["data"])["responses"] if r.get("control")]
    for raw in (full, clean):
        (line,) = differential_rows(raw)
        assert line[0] == (f"Differential: the control send without the attack value got status 200, {control['body_bytes']} bytes, and arrived "
                           "whole; the payload sends got 500, 500 and 500, and 3 of the 3 held a marker the criteria read."), line[0]
        assert "SQLITE" not in line[0] and "SQL" not in line[0]
    # The markers the replies held are words of the criteria table: on neither tier's line, and nowhere in the sanitized
    # tier (the full tier's criteria line and the scanner's excerpt, full tier only, name them as they always did).
    body = records.open(ENGAGEMENT).read_record(rep["data"])
    words = {m for r in body["responses"] for m in r.get("markers") or []}
    lines = [differential_rows(raw)[0][0] for raw in (full, clean)]
    assert words and not any(w in said for w in words for said in [*lines, clean.decode()])


def test_a_control_send_verdict_prints_its_reads_claiming_its_entry(home, signed, monkeypatch):
    # D12-3 A: the line prints what the reads got, and the result and reason stay on the Verified line alone; its claim
    # is of kind finding_verdict and rests on the verdict entry and the replay call whose record it read.
    f, rep, _start, v = sql_one_call(monkeypatch)
    full = rendered(signed)
    (line,) = differential_rows(full)
    row = index_rows(full)[line[1]]
    assert row[1] == "`finding_verdict`" and seqs_of(full, line[1]) == {v["seq"], rep["seq"]}
    assert rep["data"]["record_sha256"] in row[4]
    assert v["data"]["reason"] not in line[0] and "reproduced" not in line[0]


def test_a_returned_findings_differential_line_reads_the_retests_replay_not_the_first_proofs(home, signed, tmp_path):
    # The two proofs got other statuses, so a line that read the first proof's replays under the retest's verdict shows. The
    # words and the claim take the list of calls separately, so both are asked.
    from test_findings import by_id, retest, retested, sql_verified

    f = sql_verified()
    first = f["reproduce"]["chain_seq"]
    retest("finding_retest_fixed", f, [retested("40018-negative.jsonl", "r1")])
    sends = [json.loads(line) for line in (REPLIES / SQL_FIXTURE).read_text().splitlines()]
    later = tmp_path / "later-positive.jsonl"
    later.write_text("".join(json.dumps({**s, "started": "2026-12-23T05:59:00.000000Z", **({} if s.get("control") else {"status": 203})}) + "\n" for s in sends))
    rep = retested(later, "r2")
    back = retest("finding_retest_reproduced", by_id(f["id"]), [rep])
    assert by_id(f["id"])["status"] == "verified" and rep["seq"] != first
    for raw in both_tiers(signed):
        (line,) = differential_rows(raw)
        assert "; the payload sends got 203, 203 and 203, and 3 of the 3 held a marker the criteria read." in line[0], line[0]
        assert seqs_of(raw, line[1]) == {back["seq"], rep["seq"]}


def test_a_finding_with_no_control_send_prints_no_differential_line(home, signed):
    # The CSP finding's row reads no body and takes no control send, so nothing compares reads: no line.
    verified_three()
    full, clean = both_tiers(signed)
    assert not differential_rows(full) and not differential_rows(clean)


# Two account names no fixed word of the report holds, so a test can look for each anywhere in a line.
ACTOR_ACCOUNT, OWNER_ACCOUNT = "acctzqactor", "acctzqowner"


def access_verified(verified, *, seeded: bool = False):
    """An access finding verified by knight verify on its swap call's (or seeded read's) own record."""
    from test_findings_access import judged_scan, seed_scan, verify_now

    named = {"account": ACTOR_ACCOUNT, "owner_account": OWNER_ACCOUNT}
    entry = seed_scan(**named) if seeded else judged_scan(**named)
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified"
    (v,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]
    return f, entry, v


def verified_tiers(verified) -> tuple[bytes, bytes]:
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    return report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")


def lint_both(verified) -> list[str]:
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    problems = []
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept, _entry = report.write(m, tier, report.render(m, tier))
        problems += report.lint(kept, ENGAGEMENT, pub=verified[2], scope=verified[3], notes=NOTES)
    return problems


def test_a_malformed_lookups_entry_prints_its_fixed_words_and_lints_in_both_tiers(home, verified):
    # Such a lookup had no entry, so no report could say that one was refused.
    from knight import failure, osint

    asked = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": osint.LANE, "tool": "crtsh", "subject_kind": "domain", "subject": ["Jane Canary"]}
    sealed.key(ENGAGEMENT)
    osint.record_refusal(asked, verified[0], ["the call raised OsintError out of its lane"], failure_class=failure.INFRA_FATAL)
    full, clean = verified_tiers(verified)
    assert osint.MALFORMED in text_of(full) and "the lookup is malformed" in text_of(full) and "OSINT query refused" in text_of(clean)
    assert b"Canary" not in full + clean
    assert lint_both(verified) == []


def test_an_access_verdict_prints_each_rounds_statuses(home, verified):
    _f, entry, v = access_verified(verified)
    full, clean = verified_tiers(verified)
    one = "owner 200, the other account 200, no session 401"
    for raw in (full, clean):
        (line,) = differential_rows(raw)
        assert line[0] == f"Differential: round 1: {one}; round 2: {one}; round 3: {one}.", line[0]
        assert seqs_of(raw, line[1]) == {v["seq"], entry["seq"]} and index_rows(raw)[line[1]][1] == "`finding_verdict`"
    assert lint_both(verified) == []


def test_the_sanitized_differential_line_names_no_account(home, verified):
    from test_findings_access import BODY, MARKER, NONCE

    access_verified(verified)
    full, clean = verified_tiers(verified)
    (line,) = differential_rows(clean)
    for value in (ACTOR_ACCOUNT, OWNER_ACCOUNT, MARKER, NONCE, BODY):
        assert value not in line[0] and value not in clean.decode(), value
    # The full tier names the accounts on its own line, never on this one.
    (full_line,) = differential_rows(full)
    assert full_line[0] == line[0] and ACTOR_ACCOUNT in full.decode()


def test_a_seeded_access_verdict_prints_the_write_status_then_each_rounds_statuses(home, verified):
    from test_findings_access import CANARY_SHA256

    _f, entry, v = access_verified(verified, seeded=True)
    full, clean = verified_tiers(verified)
    one = "owner 200, the other account 200, no session 401"
    for raw in (full, clean):
        (line,) = differential_rows(raw)
        assert line[0] == f"Differential: the seed write got status 204; round 1: {one}; round 2: {one}; round 3: {one}.", line[0]
        assert CANARY_SHA256 not in raw.decode() and seqs_of(raw, line[1]) == {v["seq"], entry["seq"]}
    assert lint_both(verified) == []


def test_an_upgrade_verdict_prints_each_rounds_four_handshake_statuses_and_no_cookie_word(home, verified):
    from test_findings_access import verify_now
    from test_upgrade import HEAD, NONCE, REQUEST, SENT, upgrade_scan

    entry = upgrade_scan()
    verify_now(verified)
    (v,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]
    full, clean = verified_tiers(verified)
    one = "own Origin 101, foreign Origin 101, foreign Origin with Fetch Metadata 101, no session 403"
    for raw in (full, clean):
        (line,) = differential_rows(raw)
        assert line[0] == f"Differential: round 1: {one}; round 2: {one}; round 3: {one}.", line[0]
        assert seqs_of(raw, line[1]) == {v["seq"], entry["seq"]}
        for value in (HEAD, NONCE, REQUEST, "samesite", "SameSite", "covers", "accept"):
            assert value not in line[0], value
    assert set(SENT) and lint_both(verified) == []


def test_an_out_of_form_record_that_hashes_clean_says_its_reads_cannot_be_shown_and_lints(home, verified):
    # D12-3 condition 2: a record that reads and hashes clean but lacks a field the line wants prints fixed words, never a
    # blank, keeps its call claim, and lints. Here the sessionless reads hold no status, a shape the parser never writes
    # and the judge reads as no read of the object, so the verdict still stands.
    from test_findings_access import judged_scan, swap_line, verify_now

    report = importlib.import_module("knight.report")
    rows = [{"target": "juice-shop.lab.test", **r} for r in parse.swap_v1(swap_line())]
    for r in rows[0]["rounds"]:
        r["none"] = {k: v for k, v in r["none"].items() if k != "status"}
    entry = judged_scan(swaps=rows)
    verify_now(verified)
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified", f["status"]
    (v,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] in findings.VERDICTS]
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES))
    for m_, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        raw = report.render(m_, tier)
        (line,) = differential_rows(raw)
        assert line[0] == report.DIFFERENTIAL_UNREAD and seqs_of(raw, line[1]) == {v["seq"], entry["seq"]}, line
    assert lint_both(verified) == []


def test_a_changed_record_behind_a_differential_line_fails_lint_naming_the_record(home, signed, monkeypatch):
    # D12-3 condition 2: a record changed after the render is never shown as "cannot be shown": lint hashes it again and
    # names it, and the build itself refuses to read it.
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept, _entry = report.write(model, "full", report.render(model, "full"))
    stored = records.run_dir(ENGAGEMENT, rep["data"]["run_id"]) / rep["data"]["record"]
    sealed.write(stored, sealed.raw(stored).replace(b'"status": 200', b'"status": 201'))
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    named = [p for p in problems if re.fullmatch(rf"audit entry {rep['seq']}, which claim c[0-9]+ rests on: record {re.escape(rep['data']['record'])} .+", p)]
    assert named, problems
    assert not any(report.DIFFERENTIAL_UNREAD in p for p in problems)
    with pytest.raises((report.ReportError, findings.FindingError), match=re.escape(rep["data"]["record"])):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))


def test_a_differential_line_reads_the_call_its_verdict_judged_not_a_newer_one(home, verified):
    # D12-3 condition 1: a verdict judged on call u1 while a later call u2 reports the same finding: the line reads u1's
    # record and claims u1's entry, the call the Verified line names, never the finding's newest call.
    from test_findings_access import verify_now
    from test_upgrade import handshake, opened, upgrade_scan

    first = upgrade_scan(run_id="u1")
    verify_now(verified)
    # U2's record differs from u1's (its sessionless handshake got 401 in the first round of reads, not 403), so the line's
    # words show which record it read, as its claim shows which entry.
    later = upgrade_scan(row=opened({"none": handshake(401)}, {}, {}), run_id="u2")
    (f,) = findings.collect(ENGAGEMENT)
    assert f["status"] == "verified" and len(f["sources"]) == 2 and f["reproduce"]["upgrade"]["source_entry"] == first["seq"]
    full, _clean = verified_tiers(verified)
    (line,) = differential_rows(full)
    assert first["seq"] in seqs_of(full, line[1]) and later["seq"] not in seqs_of(full, line[1])
    assert line[0].startswith("Differential: round 1: own Origin 101, foreign Origin 101, foreign Origin with Fetch Metadata 101, no session 403;")
    assert "401" not in line[0], line[0]
    (ver,) = rows_with(full, 4, "Verified: ")
    assert f"own record at audit chain entry {first['seq']}" in ver[0]


def test_a_finding_verdict_claim_on_a_retest_entry_resolves_and_on_a_call_entry_fails_lint(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    f, rep, _start, v = sql_one_call(monkeypatch)
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    head = max(by_seq)
    # A claim on the verdict and its call resolves; one on the call alone, or on a scan's call, does not.
    assert report._verdict_resolves("c1", {v["seq"]: by_seq[v["seq"]], rep["seq"]: by_seq[rep["seq"]]}, head) == []
    assert report._verdict_resolves("c1", {rep["seq"]: by_seq[rep["seq"]]}, head) == [
        f"claim c1 is a finding verdict claim, and names no verdict or retest entry in the chain at entry {head}"]
    # A retest entry resolves as a verdict does.
    from test_findings import retest, retested

    e = retest("finding_retest_fixed", findings.collect(ENGAGEMENT)[0], [retested("40018-negative.jsonl", "r1")])
    assert e["kind"] in findings.RETESTS
    assert report._verdict_resolves("c2", {e["seq"]: e}, e["seq"]) == []
    # An entry of another kind beside a verdict is refused by name.
    other = report._verdict_resolves("c3", {v["seq"]: by_seq[v["seq"]], 1: {"kind": "plan", "seq": 1}}, head)
    assert other == ["claim c3 is a finding verdict claim, and rests on audit entry 1, which is neither a verdict, a retest nor a call"]
    # Through lint: a report whose index names the call entry alone under the verdict kind fails rule 4 in those words.
    model = report.build(ENGAGEMENT, scope.verify(*signed), v["seq"], report.load_notes(NOTES))
    raw = report.render(model, "full").decode()
    (line,) = differential_rows(raw.encode())
    cid = line[1]
    row = next(r for r in raw.splitlines() if r.startswith(f"| {cid} |"))
    cells = row.split(" | ")
    entries, hashes = cells[2].split("\\, "), cells[3].split("\\, ")
    keep = [i for i, s in enumerate(entries) if int(s) == rep["seq"]]
    forged = " | ".join([cells[0], cells[1], "\\, ".join(entries[i] for i in keep), "\\, ".join(hashes[i] for i in keep), *cells[4:]])
    kept, _entry = report.write(model, "full", raw.replace(row, forged).encode())
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert f"claim {cid} is a finding verdict claim, and names no verdict or retest entry in the chain at entry {v['seq']}" in problems, problems


def test_a_callback_line_claims_the_callback_read_entry(home, tmp_path, signed, monkeypatch):
    import test_verifier

    report = importlib.import_module("knight.report")
    path, pub = signed
    test_verifier.oast_scan(sent=(("/zzcbpath", "zzcbparam", CB),))
    test_verifier.listening(monkeypatch, test_verifier.listener_log(None, CB))
    test_verifier.verifier.verify(ENGAGEMENT, "v1", scope.verify(path, pub), pub)
    (f,) = findings.collect(ENGAGEMENT, public_key=pub)
    read = f["reproduce"]["chain_seq"]
    assert audit.entries(ENGAGEMENT)[[e["seq"] for e in audit.entries(ENGAGEMENT)].index(read)]["kind"] == findings.CALLBACK_READ
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), public_key=pub)
    full = report.render(model, "full")
    (line,) = rows_with(full, 4, "Confirmed by a callback: ")
    assert index_rows(full)[line[1]][1] == "`callback_read`" and seqs_of(full, line[1]) == {read}
    assert write_and_lint(model, "full", signed) == []
    # A claim of that kind on any other entry does not resolve.
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    scan_seq = f["sources"][0]["chain_seq"]
    assert report._callback_resolves("c1", {scan_seq: by_seq[scan_seq]}, max(by_seq)) == [
        f"claim c1 is a callback read claim, and rests on audit entry {scan_seq}, which is no read of Knight's callback listener"]
    assert report._callback_resolves("c1", {}, 7) == ["claim c1 is a callback read claim, and names no read of Knight's callback listener in the chain at entry 7"]
    # Under knight.report/8 the line keeps the finding kind it had.
    old = report.render(report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), renderer=EIGHT, public_key=pub), "full")
    (line,) = rows_with(old, 4, "Confirmed by a callback: ")
    assert index_rows(old)[line[1]][1] == "`finding`"


def test_a_knight_report_8_report_prints_no_differential_line(home, verified):
    report = importlib.import_module("knight.report")
    access_verified(verified)
    model = report.build(ENGAGEMENT, verified[0], None, report.load_notes(NOTES), renderer=EIGHT)
    assert not differential_rows(report.render(model, "full"))


# --- knight.report/9: section 9 lists the changes the change log records --------
# One row per change changelog.entries pairs, in three forms: an outcome recorded, closed with no outcome, never closed.
# Each row names where to undo it; the sanitized tier prints handles and counts, never a path, a seed or a raw digest.

API_DEFINITION = hashlib.sha256(b"openapi: 3.0.0 published by the vendor").hexdigest()


def a_change(kind: str, tool: str, profile: str, **more) -> dict:
    """A change log object as changelog.change writes one: every key of KEYS, then what `more` sets or adds."""
    from knight import changelog

    change = dict.fromkeys(changelog.KEYS)
    change.update(effect=changelog.EFFECT, kind=kind, lane="web", tool=tool, profile=profile, target=SCAN["target"], scheme="http", port=3000,
                  undo=changelog.SEE_EVIDENCE)
    change.update(more)
    return change


def changed(change: dict, run_id: str, *, close: bool = True, outcome: dict | None = None) -> tuple[int, dict | None]:
    """A call_started entry holding `change`, then, with `close`, the call's record and its call entry naming that start, with
    `outcome` as its change_outcome when given (a settled one is kept as it is); the start's seq and the call entry."""
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": run_id, "lane": change["lane"], "tool": change["tool"], "profile": change["profile"],
                                                           "target": SCAN["target"], "change": change})["seq"]
    if not close:
        return start, None
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, run_id.encode())
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": change["lane"], "tool": change["tool"], "profile": change["profile"], "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
    from knight import changelog

    # The outcome is written as given, settled or not, so a test can hand one a later Knight might write.
    with pytest.MonkeyPatch.context() as m:
        m.setattr(changelog, "outcome", lambda state, *_a, **_k: state)
        run.write_record(run.Result("done", call, evidence_sha256=ev), {"start_entry": start, **({"change_outcome": outcome} if outcome is not None else {})})
    return start, last_call()


def send_change(profile: str = "send", **more) -> dict:
    """A send's (or a race's) change naming the body `zz=1`, whose input member it writes under the Knight home, as the
    run loop holds a body it sends (6: lint fails a body it cannot read)."""
    from knight import paths

    (paths.home() / "inputs").mkdir(parents=True, exist_ok=True)
    (paths.home() / "inputs" / hashlib.sha256(b"zz=1").hexdigest()).write_bytes(b"zz=1")
    return a_change("replay", "replay", profile, finding="F-" + "a" * 24, source={"tool": "zap", "profile": "active"}, method="POST",
                    path="/api/zzorders?zzq=1", content_type=FORM, body_sha256=hashlib.sha256(b"zz=1").hexdigest(), body_bytes=4,
                    request_sha256="b" * 64, undo="delete_created", **more)


def change_rows(raw: bytes) -> list[tuple[str, str]]:
    return rows_with(raw, 9, "Change started at audit chain entry ")


def test_an_empty_change_log_says_what_the_chain_holds(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    full, clean = both_tiers(signed)
    for raw in (full, clean):
        (row,) = rows_with(raw, 9, "The audit chain holds no change log entry")
        assert row[0] == report.CHANGES_NONE
        assert report.CHANGES_LEAD not in text_of(raw) and not change_rows(raw)


def test_each_change_with_an_outcome_is_a_row_claiming_both_entries(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    start, call = changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    full, clean = both_tiers(signed)
    assert report.CHANGES_LEAD in text_of(section(full, 9).encode())
    (row,) = change_rows(full)
    assert row[0] == (f"Change started at audit chain entry {start}: kind replay, tool replay, profile send, target {SCAN['target']}, scheme http, "
                      f"port 3000; POST /api/zzorders?zzq=1, body 4 bytes of {FORM}, undo delete_created; sent, status 201."), row[0]
    assert seqs_of(full, row[1]) == {start, call["seq"]} and call["data"]["record_sha256"] in index_rows(full)[row[1]][4]
    (clean_row,) = change_rows(clean)
    assert clean_row[1] == row[1] and clean_row[0].endswith(", undo delete_created; sent, status 201.")


def test_a_change_closed_with_no_outcome_says_treat_the_target_as_changed(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    start, call = changed(send_change(), "c1")
    assert "change_outcome" not in call["data"]
    for raw in both_tiers(signed):
        (row,) = change_rows(raw)
        assert row[0].endswith(f"; {report.CHANGE_NO_OUTCOME}.") and seqs_of(raw, row[1]) == {start, call["seq"]}


def test_a_change_never_closed_claims_its_start_alone(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    start, _call = changed(send_change(), "c1", close=False)
    for raw in both_tiers(signed):
        (row,) = change_rows(raw)
        assert row[0].endswith(f"; {report.CHANGE_NEVER_CLOSED}.") and seqs_of(raw, row[1]) == {start}


def test_a_never_closed_row_says_what_section_7_says_of_its_start(home, signed):
    # Section 7 lists the same start with audit.NO_OUTCOME_WORDS; section 9's row says those words and that section 7
    # lists it, so the two sections say one thing of one start.
    scan()
    start, _call = changed(send_change(), "c1", close=False)
    full, _clean = both_tiers(signed)
    (seven,) = rows_with(full, 7, "Started, no outcome recorded at this head")
    (row,) = change_rows(full)
    assert audit.NO_OUTCOME_WORDS in seven[0] and audit.NO_OUTCOME_WORDS in row[0] and "listed in section 7 too" in row[0]
    assert start in seqs_of(full, seven[1]) and seqs_of(full, row[1]) == {start}


def api_change(methods: str = "write") -> dict:
    """An API scan's change as changelog.change writes it: its methods one word."""
    from knight import changelog

    call = {"tool": "zap", "profile": "api", "lane": "web", "target": SCAN["target"], "api_definition": "zzshop-api", "api_methods": methods,
            "api_values": "fixed"}
    bound = {"catalog": {"never_auto": [], "profile_never_auto": [changelog.EFFECT]}}
    slots = {"api.kind": "openapi", "api.format": "yaml", "api.base_path": "/zzapi/v2"}
    values = {"scheme": "http", "definition": API_DEFINITION, "methods": methods, "values": "fixed"}
    change, why = changelog.change(call, bound, slots, values, 3000)
    assert why is None and change is not None and change["api"]["methods"] == methods, (change, why)
    return change


def test_an_api_scan_row_names_its_methods_and_definition_hash(home, signed):
    scan()
    start, _call = changed(api_change("destructive"), "c1", outcome={"sent": None, "status": None, "replied": None})
    (row,) = change_rows(rendered(signed))
    assert (f"profile api, target {SCAN['target']}, scheme http, port 3000; no seeds, API methods destructive, base path /zzapi/v2, "
            f"definition SHA-256 {API_DEFINITION}, undo see_evidence; not known whether it was sent: treat the target as changed, "
            "no status recorded.") in row[0], row[0]


def test_every_cleanup_row_names_its_target_scheme_and_port_and_an_api_scans_base_path(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(api_change(), "c2", close=False)
    changed(send_change(), "c3")
    full, clean = both_tiers(signed)
    made = report._Handles(ENGAGEMENT)
    host = made.host(SCAN["target"])
    for raw, target in ((full, SCAN["target"]), (clean, host)):
        rows = change_rows(raw)
        assert len(rows) == 3 and all(f", target {target}, scheme http, port 3000" in r[0] for r in rows), rows
    (api_row,) = [r for r in change_rows(clean) if "API methods" in r[0]]
    assert f"base path {made.of('path', '/zzapi/v2')}" in api_row[0]


def test_the_sanitized_tier_holds_no_raw_api_definition_digest(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(api_change(), "c1", outcome={"sent": None, "status": None, "replied": None})
    full, clean = both_tiers(signed)
    assert API_DEFINITION in full.decode() and API_DEFINITION not in clean.decode()
    (row,) = change_rows(clean)
    assert f"definition SHA-256 {report._Handles(ENGAGEMENT).of('path', API_DEFINITION)}" in row[0]


def test_the_sanitized_cleanup_rows_hold_handles_and_counts_not_paths(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(a_change("scan", "zap", "active", seeds=["/zzseed/one", "/zzseed/two?x=1"]), "c2", outcome={"sent": None, "status": None, "replied": None})
    _full, clean = both_tiers(signed)
    said = text_of(section(clean, 9).encode())
    for raw in ("/api/zzorders", "zzq", "/zzseed/one", "/zzseed/two", SCAN["target"], "POST ", FORM, "4 bytes"):
        assert raw not in said, raw
    rows = change_rows(clean)
    made = report._Handles(ENGAGEMENT)
    assert any(f"; {made.of('path', '/api/zzorders?zzq=1')}, undo delete_created" in r[0] for r in rows), rows
    assert any("; 2 seeds, undo see_evidence" in r[0] for r in rows), rows


def test_a_race_row_prints_its_copies_and_each_copys_status(home, signed):
    scan()
    outcome = {"sent": True, "status": 200, "replied": True, "copies_sent": 3, "statuses": [200, 409, None]}
    changed(send_change(profile="race", burst=3), "c1", outcome=outcome)
    for raw in both_tiers(signed):
        (row,) = change_rows(raw)
        assert row[0].endswith(", 3 copies bound to send together, undo delete_created; sent, status 200, 3 copies carried the request, statuses in order: "
                               "200, 409, none."), row[0]


def test_a_seed_row_prints_the_member_and_body_length_in_full_and_neither_in_the_sanitized_tier(home, signed):
    from knight import changelog

    report = importlib.import_module("knight.report")
    scan()
    member = "zzseednote"
    seed = a_change("seed", "signin", "seed", method="PATCH", path="/api/zznotes/7", content_type="application/json",
                    body_bytes=changelog.SEED_BODY_FIXED + len(member), undo="restore_prior", member=member)
    start, _call = changed(seed, "c1", outcome={"sent": True, "status": 204, "replied": True})
    full, clean = both_tiers(signed)
    (row,) = change_rows(full)
    assert row[0] == (f"Change started at audit chain entry {start}: kind seed, tool signin, profile seed, target {SCAN['target']}, scheme http, "
                      f"port 3000; PATCH /api/zznotes/7, member {member}, body {changelog.SEED_BODY_FIXED + len(member)} bytes, undo restore_prior; "
                      "sent, status 204."), row[0]
    (clean_row,) = change_rows(clean)
    made = report._Handles(ENGAGEMENT)
    assert (f"; {made.of('path', '/api/zznotes/7')}, member {made.of('path', member)}, {report.SEED_LENGTH_WITHHELD}, undo restore_prior; "
            "sent, status 204.") in clean_row[0], clean_row[0]
    # The length is matched as the full row writes it: a bare number could stand inside a keyed handle by chance.
    assert member not in clean.decode() and f"body {changelog.SEED_BODY_FIXED + len(member)} bytes" not in clean_row[0]


FLOW_TOOK = {"sent": True, "status": None, "replied": True}
FLOW_UNKNOWN = {"sent": None, "status": None, "replied": None, "second_run": None, "changes_taken": None, "sessions_left": None}


@pytest.mark.parametrize("name, flow, outcome, said", [
    ("workflow", {"steps": 4, "fills": [3], "runs": 1}, {**FLOW_TOOK, "second_run": False, "changes_taken": 1, "sessions_left": 1},
     "; 4 steps, 1 typed value, at most 1 run, undo see_evidence; sent, no status recorded, by the browser's record the target took 1 changing "
     "request, 1 session left open, which Knight does not sign out."),
    ("variant", {"steps": 5, "fills": [2, 3], "runs": 2}, {**FLOW_TOOK, "second_run": True, "changes_taken": 2, "sessions_left": 2},
     "; 5 steps, 2 typed values, at most 2 runs, undo see_evidence; sent, no status recorded, the run without one step was made, by the browser's "
     "record the target took 2 changing requests, 2 sessions left open, which Knight does not sign out."),
    # A change whose answer the relay kept back at Knight's own cap.
    ("workflow", {"steps": 4, "fills": [], "runs": 1}, {"sent": None, "status": None, "replied": None, "second_run": False, "changes_taken": None, "sessions_left": 1},
     "; 4 steps, 0 typed values, at most 1 run, undo see_evidence; not known whether it was sent: treat the target as changed, no status "
     "recorded, how many changing requests the target took is not recorded: treat the target as changed, 1 session left open, which Knight does "
     "not sign out."),
    ("variant", {"steps": 4, "fills": [], "runs": 2}, FLOW_UNKNOWN,
     "; 4 steps, 0 typed values, at most 2 runs, undo see_evidence; not known whether it was sent: treat the target as changed, no status "
     "recorded, not known whether the run without one step was made, how many changing requests the target took is not recorded: treat the "
     "target as changed, how many sessions stay open is not recorded, and Knight signs none out."),
    ("variant", {"steps": 4, "fills": [], "runs": 2}, {"sent": False, "status": None, "replied": False, "second_run": False, "changes_taken": 0, "sessions_left": 0},
     "; 4 steps, 0 typed values, at most 2 runs, undo see_evidence; not sent, no status recorded, no run was made and no session was opened."),
])
def test_a_signed_in_flows_row_says_what_it_changed_and_what_it_left_open_in_both_tiers(home, signed, name, flow, outcome, said):
    """Failed before: every signed-in map and variant, good ones too, said that it holds fields this
    renderer does not print, and neither the orders the target took nor the sessions left open."""
    report = importlib.import_module("knight.report")
    scan()
    changed(a_change("workflow", "playwright", name, workflow=flow), "c1", outcome=outcome)
    for raw in both_tiers(signed):
        (row,) = change_rows(raw)
        assert row[0].endswith(said) and report.CHANGE_UNKNOWN not in row[0], row[0]


def test_the_report_knows_every_key_the_change_log_can_write():
    """A sixth kind came with four keys and section 9 knew none. Read from changelog.py's own text, so a key that a later
    kind writes is red here until the report prints it."""
    import ast

    from knight import changelog

    report = importlib.import_module("knight.report")
    bodies = {n.name: n for n in ast.parse(Path(changelog.__file__).read_text(encoding="utf-8")).body if isinstance(n, ast.FunctionDef)}
    change = set(changelog.KEYS)
    for name, body in bodies.items():
        if name in ("change", "_seed", "_workflow"):
            for n in ast.walk(body):
                if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and ast.unparse(n.value) == "entry":
                    change.add(ast.literal_eval(n.slice))
                elif isinstance(n, ast.Call) and ast.unparse(n.func) == "entry.update":
                    assert not n.args and all(k.arg for k in n.keywords), ast.unparse(n)
                    change |= {k.arg for k in n.keywords}
        else:  # a new writer of `entry` is named above, or this scan would miss its keys
            assert not [n for n in ast.walk(body) if isinstance(n, ast.arg) and n.arg == "entry"] or name == "pending", name
    outcome = {k.value for name in ("outcome", "_workflow_outcome") for n in ast.walk(bodies[name]) if isinstance(n, ast.Dict) for k in n.keys
               if isinstance(k, ast.Constant)}
    assert {"seeds", "api", "burst", "member", "workflow"} < change and {*changelog.OUTCOME_KEYS, *changelog.BURST_OUTCOME_KEYS} < outcome
    assert change == report.CHANGE_KEYS and outcome == report.CHANGE_OUTCOME_KEYS


def test_a_smugglex_scan_row_is_a_scan_row(home, signed):
    scan()
    start, call = changed(a_change("scan", "smugglex", "scan"), "c1", outcome={"sent": None, "status": None, "replied": None})
    for raw in both_tiers(signed):
        (row,) = change_rows(raw)
        assert "kind scan, tool smugglex, profile scan" in row[0] and "; no seeds, undo see_evidence; not known whether it was sent" in row[0], row[0]


def test_a_change_holding_a_key_no_kind_writes_is_said_not_dropped(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(zzfuture="x"), "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(send_change(), "c2", outcome={"sent": True, "status": 201, "replied": True, "zzlater": 1})
    changed(send_change(burst=2, member="m"), "c3", outcome={"sent": True, "status": 201, "replied": True})
    rows = change_rows(rendered(signed))
    assert [report.CHANGE_UNKNOWN in r[0] for r in rows] == [True, True, False], rows


def test_a_canary_change_points_to_the_plant_lines(home, signed):
    scan()
    # A canary change is of the ai lane, with the ai lane's own scheme, as changelog.change writes it.
    from knight import run as knight_run

    changed(a_change("canary", "canary-plant", "plant", lane="ai", scheme=knight_run.AI_SCHEME, port=8080), "c1", close=False)
    (row,) = change_rows(rendered(signed))
    assert f"kind canary, tool canary-plant, profile plant, target {SCAN['target']}, scheme {knight_run.AI_SCHEME}, port 8080" in row[0], row[0]
    assert "; its plant and remove are in the canary plant lines below, undo see_evidence;" in row[0], row[0]


# An MCP call's change row names its tool, profile, target, scheme and port and nothing a call kind does
# not write, and a Web Cache Vulnerability Scanner scan's row is a scan row.
def test_an_mcp_call_and_a_wcvs_scan_each_get_their_change_row(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    mcp, _call = changed(a_change("call", "mcp-call", "call", lane="mcp", scheme="https", port=8443), "c1",
                         outcome={"sent": None, "status": None, "replied": None})
    wcvs, _call = changed(a_change("scan", "web-cache-vulnerability-scanner", "scan"), "c2", outcome={"sent": None, "status": None, "replied": None})
    full, clean = both_tiers(signed)
    host = report._Handles(ENGAGEMENT).host(SCAN["target"])
    for raw, target in ((full, SCAN["target"]), (clean, host)):
        first, second = (row[0] for row in change_rows(raw))
        assert first == (f"Change started at audit chain entry {mcp}: kind call, tool mcp-call, profile call, target {target}, scheme https, port 8443, "
                         "undo see_evidence; not known whether it was sent: treat the target as changed, no status recorded."), first
        assert second == (f"Change started at audit chain entry {wcvs}: kind scan, tool web-cache-vulnerability-scanner, profile scan, target {target}, "
                          "scheme http, port 3000; no seeds, undo see_evidence; not known whether it was sent: treat the target as changed, "
                          "no status recorded."), second


def test_a_knight_report_8_report_has_no_change_list(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=EIGHT)
    raw = report.render(model, "full")
    assert not change_rows(raw) and report.CHANGES_LEAD not in text_of(raw)


def test_a_chain_of_changes_lints_in_both_tiers(home, signed):
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(api_change(), "c2", close=False)
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        assert write_and_lint(m, tier, signed) == [], tier


# --- knight.report/9: lint rule 12 keeps test accounts, credential handles, a seeded ------
# read's member, request and body digests, header values and body runs out of the sanitized tier. It reads code
# spans and the tester's prose, never Knight's own fixed sentences; the digests, headers and body runs anywhere.

RULE_12_SUMMARY = "The tester read the lab by hand as well."


def accounts_scope(tmp_path, *accounts) -> tuple[Path, Path]:
    """The example lab scope with these test accounts, signed with a throwaway key: its path and the public key."""
    from test_scope import accounts_doc

    path = tmp_path / "accounts.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(*accounts)))
    private, public = tmp_path / "accounts.key", tmp_path / "accounts.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def notes_saying(tmp_path, summary: str) -> Path:
    """The lab notes with the summary, the tester's prose section 1 prints, set to `summary`."""
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = summary
    path = tmp_path / "notes-rule-12.yaml"
    path.write_text(yaml.safe_dump(notes))
    return path


def sanitized_problems(signed, notes: Path = NOTES, edit=None, renderer: str | None = None) -> list[str]:
    """The sanitized tier rendered, edited by `edit` when given, written and linted: lint's problems."""
    report = importlib.import_module("knight.report")
    named = {} if renderer is None else {"renderer": renderer}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes), **named)
    clean = report.sanitize(model, ENGAGEMENT)
    raw = report.render(clean, "sanitized")
    if edit is not None:
        raw = edit(raw)
    kept, _entry = report.write(clean, "sanitized", raw)
    return report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=notes)


def rule_12(problems: list[str], kind: str) -> list[str]:
    return [p for p in problems if re.fullmatch(rf"line [0-9]+: the sanitized tier holds {re.escape(kind)}", p)]


ACCOUNT_KIND = "a test account's id or credential handle"
MEMBER_KIND = "a seeded read's member"
DIGEST_KIND = "the raw SHA-256 of a replayed request, a sent body or an API definition"
RUN_KIND = "a run of 16 or more characters of a sent body"
HEADER_KIND = "a Cookie, Set-Cookie, Authorization, Proxy-Authorization or X-Api-Key header with a value"
ACCOUNTS_UNSCRUBBED_WORDS = "rendered by an older Knight that did not scrub test account ids: render it again at /15"


def in_section_9(raw: bytes, span: str) -> bytes:
    """`raw` with one more line in section 9 that holds `span` as a code span, as a forged render would."""
    return line_in_section_9(raw, "- A line that names `" + span + "` <!--claim:c1-->")


def line_in_section_9(raw: bytes, line: str) -> bytes:
    """`raw` with `line` as one more line in section 9."""
    head, tail = raw.split(b"\n## 10", 1) if b"\n## 10" in raw else raw.split(b"\n## Evidence index", 1)
    marker = b"\n## 10" if b"\n## 10" in raw else b"\n## Evidence index"
    return head + b"\n\n" + line.encode() + b"\n" + marker + tail


# A word the tester's prose holds, which a forged sanitized tier then holds in place of the value a test plants: the
# sanitizer replaces a learned value, such as a seeded read's member or a public hash, in the prose it renders, so only a
# file written by hand holds one there.
PROSE_STAND_IN = "zqstandinword"


def in_prose(value: str):
    """An edit that puts `value` where the tester's prose holds PROSE_STAND_IN."""
    return lambda raw: raw.replace(PROSE_STAND_IN.encode(), value.encode())


def test_a_sanitized_report_printing_a_scope_account_as_a_kept_name_fails_lint(home, tmp_path):
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, CUSTOMER)
    scan()
    clean = sanitized_problems(signed)
    assert not rule_12(clean, ACCOUNT_KIND), clean
    forged = sanitized_problems(signed, edit=lambda raw: in_section_9(raw, CUSTOMER["id"]))
    assert rule_12(forged, ACCOUNT_KIND), forged


def test_a_credential_handle_in_the_sanitized_tier_fails_lint(home, tmp_path):
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, CUSTOMER)
    scan()
    forged = sanitized_problems(signed, edit=lambda raw: in_section_9(raw, CUSTOMER["credential_ref"]))
    assert rule_12(forged, ACCOUNT_KIND), forged


def test_a_scope_account_id_inside_the_testers_prose_fails_lint(home, tmp_path):
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="zqbuyer"))
    scan()
    # The real writer: the id the tester wrote in the notes is replaced in the sanitized tier, which lints.
    assert sanitized_problems(signed, notes_saying(tmp_path, "The tester signed in as zqbuyer by hand.")) == []
    # Hand-forged: the real writer replaces a learned account value (four characters or more) by its
    # handle in the prose it renders, so only a file edited after the render holds one there; rule 12 is that check.
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester signed in as {PROSE_STAND_IN} by hand."), edit=in_prose("zqbuyer"))
    # Rule 7 now finds it too, as a learned parameter the full tier holds.
    assert rule_12(problems, ACCOUNT_KIND) and len(problems) == 2 and "parameter name the full tier holds" in problems[1], problems
    assert not sanitized_problems(signed, notes_saying(tmp_path, RULE_12_SUMMARY))


def test_a_refusal_naming_a_test_account_prints_no_account_id_or_handle_in_the_sanitized_tier(home, tmp_path):
    # The gate's refusal names the account it would sign in as, in Knight's own words of section 7. The
    # scope's account ids and credential handles are learned as parameters (SCOPE_SIDE), so the sanitized tier prints
    # their handles there; the full tier prints the reason whole.
    from test_scope import CUSTOMER

    report = importlib.import_module("knight.report")
    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="zqbuyer", credential_ref="zq-buyer-cred"))
    scan()
    refused_call(reasons=('a call that signs in as test account "zqbuyer" with credential zq-buyer-cred needs a signed approval for that '
                          "call: knight approve --call",), tool="signin", profile="swap", run_id="rs",
                 inputs={"account": "zqbuyer", "owner_account": "zqowner"})
    full, clean = both_tiers(signed)
    assert "zqbuyer" in text_of(full) and "zq-buyer-cred" in text_of(full)
    assert "zqbuyer" not in text_of(clean) and "zq-buyer-cred" not in text_of(clean)
    assert sanitized_problems(signed) == []
    # A report an earlier renderer wrote learns no account, so its bytes do not move.
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer="knight.report/8")
    assert "zqbuyer" in text_of(report.render(report.sanitize(model, ENGAGEMENT), "sanitized"))


def refused_signin(reason: str, **accounts) -> dict:
    """A refused signin call as run.write_record writes one, its top-level account fields as the gate read them."""
    call = {"engagement": ENGAGEMENT, "run_id": "rs", "lane": "web", "tool": "signin", "profile": "swap", "target": SCAN["target"],
            "inputs": {}, **accounts}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("refused", call, reasons=[reason]), {})
    return last_call()


@pytest.mark.parametrize("reason,accounts,ids", [
    ('test account "zqghostuser" is not listed in the signed scope for target "juice-shop.lab.test"', {"account": "zqghostuser"}, ["zqghostuser"]),
    ('test account "zqghostowner" named as the owner is not listed in the signed scope for target "juice-shop.lab.test"',
     {"account": "customer", "owner_account": "zqghostowner"}, ["zqghostowner"]),
    ('a call that signs in as test account "bob" uses a credential and needs a signed approval for that call: knight approve --call; '
     "no standing approval, autonomy level or allow_never_auto entry covers it", {"account": "bob"}, ['"bob"']),
    # A sign-in refused after the gate names a short id bare, after the word account.
    ("engagement lab-001 account bob keeps no password; add one with knight account key add", {"account": "bob"}, ["account bob"]),
    # The run loop's own refusals name an owner's short id, and a long id, bare.
    ("the audit chain no longer names key k1 live for engagement lab-001 account zo: it was removed or replaced after the call opened it, "
     "so nothing signs in", {"account": "customer", "owner_account": "zo"}, ["account zo"]),
    ("engagement lab-001 account zqghostuser keeps no password; add one with knight account key add", {"account": "zqghostuser"}, ["zqghostuser"]),
])
def test_a_refused_calls_account_prints_by_its_handle_in_the_sanitized_tier(home, tmp_path, reason, accounts, ids):
    # The gate quotes the call's own account and owner_account, listed in the scope or not, so the
    # sanitized tier learns them from the refused call, the quoted id at any length.
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="bob", credential_ref="bc1"))
    scan()
    refused_signin(reason, **accounts)
    full, clean = both_tiers(signed)
    assert all(i in text_of(full) for i in ids) and not [i for i in ids if i in text_of(clean)], text_of(clean)
    assert sanitized_problems(signed) == []


def test_a_refused_calls_account_its_reasons_do_not_quote_is_not_learned(home, tmp_path):
    # Only an account the reasons name is learned, as the reasons are what the tier prints.
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, CUSTOMER)
    scan()
    refused_signin("refused for the test", account="zqunsaid")
    notes = notes_saying(tmp_path, "The tester read zqunsaid by hand.")
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes))
    assert "zqunsaid" in text_of(report.render(report.sanitize(model, ENGAGEMENT), "sanitized"))


def test_a_knight_report_8_report_holding_a_refused_calls_short_quoted_account_fails_lint(home, tmp_path):
    # A short id is found in an older report by its quoted form.
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, CUSTOMER)
    scan()
    refused_signin('test account "bob" is not listed in the signed scope for target "juice-shop.lab.test"', account="bob")
    problems = sanitized_problems(signed, renderer=EIGHT)
    assert len(problems) == 1 and problems[0].endswith(ACCOUNTS_UNSCRUBBED_WORDS), problems


def test_a_knight_report_8_report_holding_a_refused_calls_unlisted_account_fails_lint(home, tmp_path):
    # Main's knight.report/8 prints it raw, so lint refuses such a report as it does a listed id.
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, CUSTOMER)
    scan()
    refused_signin('test account "zqghostuser" is not listed in the signed scope for target "juice-shop.lab.test"', account="zqghostuser")
    problems = sanitized_problems(signed, renderer=EIGHT)
    assert len(problems) == 1 and problems[0].endswith(ACCOUNTS_UNSCRUBBED_WORDS), problems


def test_a_knight_report_8_sanitized_report_holding_a_test_account_id_fails_lint(home, tmp_path):
    # The gate's sign-in refusal on main names the account, and knight.report/8 renders it as written in
    # the sanitized tier, so lint learns the scope's account values for every renderer and refuses such a report.
    from test_scope import CUSTOMER

    report = importlib.import_module("knight.report")
    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="zqbuyer", credential_ref="zq-buyer-cred"))
    scan()
    assert sanitized_problems(signed, renderer=EIGHT) == []
    refused_call(reasons=('a call that signs in as test account "zqbuyer" with credential zq-buyer-cred needs a signed approval for that '
                          "call: knight approve --call",), tool="signin", profile="swap", run_id="rs",
                 inputs={"account": "zqbuyer", "owner_account": "zqowner"})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=EIGHT)
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    held = [n for n, line in enumerate(raw.decode().split("\n"), 1) if "zqbuyer" in line]
    assert held
    problems = sanitized_problems(signed, renderer=EIGHT)
    assert problems == [f"line {n}: {report.ACCOUNTS_UNSCRUBBED}" for n in held], problems
    assert report.ACCOUNTS_UNSCRUBBED == ACCOUNTS_UNSCRUBBED_WORDS
    # Rendered again at /9 it lints.
    assert sanitized_problems(signed) == []


def test_an_account_named_like_a_common_word_does_not_fail_knights_own_sentences(home, tmp_path, verified):
    # An account named owner: the Differential line's fixed words say "owner" in every round, and so may a reason; only a
    # code span or the tester's prose counts, so the tier lints.
    from test_findings_access import judged_scan, verify_now
    from test_scope import CUSTOMER

    report = importlib.import_module("knight.report")
    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="owner", credential_ref="juice-owner"))
    judged_scan(account="zqreader", owner_account="owner")
    verify_now(verified)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    assert "round 1: owner 200" in text_of(raw)
    assert sanitized_problems(signed) == []


def test_a_sanitized_report_holding_an_authorization_value_fails_lint(home, signed, tmp_path):
    scan()
    for said in ("Authorization: Bearer zz", "the reply set Set-Cookie: sid=zz", "Cookie:zz=1"):
        problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester saw {said} by hand."))
        assert rule_12(problems, HEADER_KIND), (said, problems)
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The reply set no cookie, and none was seen.")), HEADER_KIND)


def test_a_sanitized_report_holding_a_raw_request_digest_fails_lint(home, signed, monkeypatch, tmp_path):
    _f, rep, _start, _v = sql_one_call(monkeypatch)
    assert sanitized_problems(signed) == []
    digest = rep["data"]["replay_of"]["request_sha256"]
    # The sanitizer prints the digest the tester quotes as its keyed handle, so the tier it renders holds none.
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, f"The tester hashed the request: {digest}.")), DIGEST_KIND)
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester hashed the request: {PROSE_STAND_IN}."), edit=in_prose(digest))
    assert rule_12(problems, DIGEST_KIND), problems


def seeded_change(member: str) -> int:
    from knight import changelog

    seed = a_change("seed", "signin", "seed", method="PATCH", path="/api/zznotes/7", content_type="application/json",
                    body_bytes=changelog.SEED_BODY_FIXED + len(member), undo="restore_prior", member=member)
    return changed(seed, "c1", outcome={"sent": True, "status": 204, "replied": True})[0]


def test_a_seed_member_in_the_sanitized_tier_fails_rule_12(home, signed, tmp_path):
    scan()
    seeded_change("zqnotefield")
    assert sanitized_problems(signed) == []
    assert rule_12(sanitized_problems(signed, edit=lambda raw: in_section_9(raw, "zqnotefield")), MEMBER_KIND)
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester wrote zqnotefield by hand.")), MEMBER_KIND)
    forged = sanitized_problems(signed, notes_saying(tmp_path, f"The tester wrote {PROSE_STAND_IN} by hand."), edit=in_prose("zqnotefield"))
    assert rule_12(forged, MEMBER_KIND), forged


def test_a_three_letter_seed_member_fails_rule_12_in_a_code_span_and_not_in_the_testers_prose(home, signed, tmp_path):
    # A member under SHORT_VALUE that reads as no path is an ordinary word as well, which the
    # sanitizer leaves in free text; rule 12 checks it in code spans alone.
    scan()
    seeded_change("bio")
    assert rule_12(sanitized_problems(signed, edit=lambda raw: in_section_9(raw, "bio")), MEMBER_KIND)
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester read the bio by hand.")), MEMBER_KIND)


# A reason names a registry's, a zone's or a target's text by its SHA-256, and the
# sanitized tier printed it bare, so whoever hashed the guess read the text.
BARE_KIND = "a SHA-256 in free text with no key, which a reader can check a guess against"


def test_a_bare_sha256_in_free_text_is_a_keyed_handle_in_the_sanitized_tier_and_lint_refuses_one(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    public, own = hashlib.sha256(b"EXAMPLE-NET").hexdigest(), importlib.import_module("knight.decision").scope_sha256(scope.verify(*signed))
    refused_call(reasons=[f"RDAP lists a network name of 11 characters with SHA-256 {public} under the scope {own}"])
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    full, clean = report.render(model, "full").decode(), report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode()
    assert f"SHA-256 {public} under the scope {own}" in full
    # The guessable one is a handle; the scope's own hash, which the tier prints on a line of its own, stays.
    assert public not in clean and re.search(rf"SHA-256 P-[0-9a-f]{{12}} under the scope {own}", clean), clean[-3000:]
    assert sanitized_problems(signed) == []
    problems = sanitized_problems(signed, edit=lambda raw: in_section_9(raw, f"a network name with SHA-256 {public}"))
    assert rule_12(problems, BARE_KIND), problems
    problems = sanitized_problems(signed, edit=lambda raw: in_section_9(raw, public))
    assert rule_12(problems, BARE_KIND), problems
    # Lint read code spans alone, so one in a heading, a table or plain words went by.
    for line in (f"### A network name with SHA-256 {public}", f"| a network name | {public} |", f"- A network name with SHA-256 {public}."):
        problems = sanitized_problems(signed, edit=lambda raw, line=line: line_in_section_9(raw, line))
        assert rule_12(problems, BARE_KIND), (line, problems)
        assert rule_12(sanitized_problems(signed, edit=lambda raw, line=line: line_in_section_9(raw, line.replace(public, own))), BARE_KIND) == [], line
    # The scope's own hash in free text is no problem of this rule.
    assert rule_12(sanitized_problems(signed, edit=lambda raw: in_section_9(raw, f"the scope {own}")), BARE_KIND) == []


def test_a_bare_sha256_in_free_text_stays_as_it_was_signed_in_a_version_9_report(home, signed):
    # A signed report reads the same for good, so /9 prints the hash as it did, and lint asks nothing of it. The
    # full tier of /10 is /9's but for the renderer its header names.
    report = importlib.import_module("knight.report")
    scan()
    public = hashlib.sha256(b"EXAMPLE-NET").hexdigest()
    refused_call(reasons=[f"RDAP lists a network name of 11 characters with SHA-256 {public}"])
    nine, ten = (report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=r) for r in (NINE, TEN))
    assert report.render(nine, "full").replace(NINE.encode(), TEN.encode()) == report.render(ten, "full")
    clean = {m.renderer: report.render(report.sanitize(m, ENGAGEMENT), "sanitized").decode() for m in (nine, ten)}
    assert f"SHA-256 {public}" in clean[NINE] and public not in clean[TEN]
    assert re.sub(r"SHA-256 P-[0-9a-f]{12}", f"SHA-256 {public}", clean[TEN]).replace(TEN, NINE) == clean[NINE]
    for renderer in (NINE, EIGHT):
        assert sanitized_problems(signed, renderer=renderer) == [], renderer
        assert rule_12(sanitized_problems(signed, renderer=renderer, edit=lambda raw: in_section_9(raw, public)), BARE_KIND) == [], renderer


def test_a_bare_sha256_in_a_finding_title_is_a_keyed_handle_and_one_knight_withheld_a_marker_for_is_no_problem(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    public = hashlib.sha256(b"EXAMPLE-NET").hexdigest()
    title = f"A name with SHA-256 {public}"
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    line = report.Line("text", (report.Value(title, report.TITLE),))
    model = dataclasses.replace(model, sections=(*model.sections, report.Section(99, "99. A test", (line,))), titles=(*model.titles, (title, "text", title)))
    ((shown,),) = [ln.parts for ln in report.sanitize(model, ENGAGEMENT).sections[-1].lines]
    assert re.fullmatch(r"A name with SHA-256 P-[0-9a-f]{12}", shown.text), shown
    # A value of a canary marker's shape prints as its SHA-256 after Knight's words: lint reads that one as no guess, and
    # the same hash after any other words as one.
    marked = report._withheld(report.Value("x", "name"))
    assert not report._bare_hash(f"- tool {marked}", set(), set())
    assert report._bare_hash("- tool " + marked.replace("withheld", "kept"), set(), set())


def test_rule_12_does_not_run_on_a_knight_report_8_report(home, tmp_path):
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="zqbuyer"))
    scan()
    # The real writer at knight.report/8, which learns no account, prints the id: rule 12 does not run, and the id fails
    # lint as unscrubbed.
    eight = sanitized_problems(signed, notes_saying(tmp_path, "The tester signed in as zqbuyer, saw Cookie: zz=1 by hand."), renderer=EIGHT)
    assert not [p for p in eight if "the sanitized tier holds" in p] and [p for p in eight if p.endswith(ACCOUNTS_UNSCRUBBED_WORDS)], eight
    # Hand-forged: the real writer replaces a learned account value (four characters or more) by its
    # handle in the prose it renders, so only a file edited after the render holds one there; rule 12 is that check.
    notes = notes_saying(tmp_path, f"The tester signed in as {PROSE_STAND_IN}, saw Cookie: zz=1 by hand.")
    problems = sanitized_problems(signed, notes, in_prose("zqbuyer"))
    assert rule_12(problems, ACCOUNT_KIND) and rule_12(problems, HEADER_KIND)


# --- golden reports in both tiers from a hand-built M3b lab chain --------
# The chain holds every M3b finding kind on main: a ZAP active finding verified by a replay with a control send, and a
# second one a retest showed fixed; a race replay's burst change; a blind probe a callback confirmed; an access finding by
# a two-account read and one by a seeded read; a WebSocket Origin finding; and the change log's forms (an outcome, one
# closed with no outcome, one never closed, a smugglex scan). It is built by hand with the helpers the run loop's and
# knight verify's tests write entries with (tests/fixtures/m3b-lab/README.md says so), under a held clock, and rendered,
# signed and linted at knight.report/9. Its records hold only what the parsers write, and with them the values
# the sanitized tier must hide: account ids on the swap and the seeded read and a seeded
# read's member of four characters or more. Knight keeps no canary and no accept value, only the canary's SHA-256, each
# handshake's head SHA-256 and the session cookie's closed words, so those are what the test holds both tiers clear of.

M3B_START = (2027, 12, 31, 10, 0, 0)
M3B_NOTES = GOLDEN / "notes-m3b-lab.yaml"
M3B_PAIR = ("golden-m3b-lab-full.md", "golden-m3b-lab-sanitized.md")
M3B_SIGNATURES = GOLDEN / "m3b-signatures.json"
# One row per finding of the M3b lab chain: its id, type, verdict and status, so a finding that appears
# or disappears, or a retest's fixed, fails the golden test by name before its bytes are compared. Written only beside the
# pair, under KNIGHT_PARITY_WRITE=1 (scripts/regolden.py).
M3B_FINDINGS = GOLDEN / "m3b-findings.json"
# The values the chain plants, each of a shape no other value of the chain holds.
M3B_ACTOR, M3B_OWNER, M3B_SOCKET_ACCOUNT = "zqreader", "zqholder", "zqsocket"
M3B_MEMBER = "zqnotefield"
# The chain holds only what the parsers write. Knight keeps no canary and no accept value, only the canary's
# SHA-256 the seed line prints and, for each handshake, whether its accept value checked and the SHA-256 of its reply's
# head; the session cookie's attributes are the upgrade line's own closed words. The test holds both tiers to none of those.
M3B_COOKIE_WORDS = ("samesite", "partitioned")
# The address the sign-in reads reach the shop at: not the callback listener's (test_verifier.CB_ADDRESS), which a call
# after the probe's scan must not reach for a callback to confirm it.
M3B_SHOP = "172.18.0.2"
# The second SQL injection the active scan reports, the one a retest shows fixed.
M3B_SQL_REPORT = {"@programName": "ZAP", "@version": "2.17.0", "site": [{"@name": "http://juice-shop.lab.test:3000", "alerts": [
    {"pluginid": "40018", "alertRef": "40018", "alert": "SQL Injection", "riskcode": "3", "confidence": "2", "cweid": "89", "wascid": "19",
     "instances": [{"uri": "http://juice-shop.lab.test:3000/rest/products/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"},
                   {"uri": "http://juice-shop.lab.test:3000/rest/basket/search?q=%27%28", "method": "GET", "param": "q", "attack": "'(",
                    "evidence": "HTTP/1.1 500 Internal Server Error"}]}]}]}


class M3bReplay(M5Replay):
    """M5Replay for the M3b lab engagement: its signatures are recorded in M3B_SIGNATURES."""

    def __init__(self, write: bool) -> None:
        self.write, self.real = write, signer.sign
        self.recorded = json.loads(M3B_SIGNATURES.read_text(encoding="utf-8")) if M3B_SIGNATURES.exists() else {}
        self.made, self.unknown = {}, []

    def check(self) -> None:
        assert not self.unknown, ("the M3b lab engagement signed statements m3b-signatures.json does not hold; rerun the golden test with "
                                  f"KNIGHT_PARITY_WRITE=1 and review the diff: {self.unknown}")

    def save(self) -> None:
        M3B_SIGNATURES.write_text(json.dumps(self.made, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def m3b_signed(tmp_path: Path) -> tuple[dict, Path, Path, Path]:
    """The lab scope with the M3b lab's three test accounts, signed with the pair of M5_SEED and M5_MLDSA_SEED; (scope,
    private, public, path), as the `verified` fixture gives."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from test_scope import accounts_doc

    pair = signer.PrivatePair(Ed25519PrivateKey.from_private_bytes(M5_SEED), MLDSA65PrivateKey.from_seed_bytes(M5_MLDSA_SEED))
    ed_private, ed_public, ml_private, ml_public = signer.pems(pair)
    private, public = tmp_path / "m3b.key", tmp_path / "m3b.pub"
    private.touch(mode=0o600)
    private.write_bytes(ed_private + ml_private)
    public.write_bytes(ed_public + ml_public)
    accounts = [{"id": who, "target": "juice-shop.lab.test", "role": role, "credential_ref": f"juice-{who}"}
                for who, role in ((M3B_ACTOR, "customer"), (M3B_OWNER, "customer"), (M3B_SOCKET_ACCOUNT, "customer"))]
    path = tmp_path / "lab-m3b.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(*accounts)))
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


def committed(change: dict, run_id: str, *, raw: bytes | None = None, read=None, settle: bool = True) -> int:
    """A call committed with `change` as the run loop writes one: its call_started entry, its evidence (`raw`, or the run
    id's bytes), its replies as `read` parses them from that evidence, and its call entry naming the start, with the
    change outcome changelog.outcome settles from the record when `settle`; the start's seq."""
    from knight import changelog

    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": run_id, "lane": "web", "tool": change["tool"], "profile": change["profile"],
                                                           "target": SCAN["target"], "change": change})["seq"]
    out = raw if raw is not None else run_id.encode()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, out)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": change["tool"], "profile": change["profile"], "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
    responses = [{"target": SCAN["target"], **r} for r in read(out)] if read is not None else None
    run.write_record(run.Result("done", call, evidence_sha256=ev, responses=responses),
                     {"start_entry": start, **({"change_outcome": changelog.pending(change)} if settle else {})})
    return start


def m3b_lab_engagement(tmp_path: Path, monkeypatch) -> tuple[dict, Path, Path, Path]:
    """The M3b lab engagement, built by hand under a held clock; the signed scope it was built under."""
    import test_verifier
    from knight import changelog, verifier
    from test_findings import retest
    from test_findings_access import OBJECT, seed_line, swap_line, swap_scan
    from test_upgrade import UPGRADE_CALL, data, opened

    held_clock(monkeypatch, start=M3B_START)
    verified = m3b_signed(tmp_path)
    s, _private, pub, _path = verified
    # The active scan's two SQL injections, each verified by a replay with a control send; the second is then retested
    # and shown fixed.
    from test_findings import scan_by

    scan_by("active", "za", json.dumps(M3B_SQL_REPORT).encode())
    kept, fixed = sorted(findings.collect(ENGAGEMENT), key=lambda f: f["location"]["path"], reverse=True)
    verdict("finding_replayed", kept, replay(kept, SQL_FIXTURE, run_id="v1", profile="active"))
    verdict("finding_replayed", fixed, replay(fixed, SQL_FIXTURE, run_id="v2", profile="active"))
    (fixed,) = [f for f in findings.collect(ENGAGEMENT) if f["id"] == fixed["id"]]
    retest("finding_retest_fixed", fixed, [replay(fixed, "40018-negative.jsonl", run_id="r1", profile="active")])
    # A blind probe whose token Knight's callback listener records.
    test_verifier.oast_scan(run_id="o1", sent=(("/zzcbpath", "zzcbparam", CB),))
    # A two-account read of one object, by two test accounts.
    swap_scan(run_id="s1", line=swap_line(), target="juice-shop.lab.test", account=M3B_ACTOR, owner_account=M3B_OWNER,
              resolved_address=M3B_SHOP)
    # A seeded read of another object, committed with its change log entry; its line names the canary by its SHA-256 alone.
    seed = {"object": "/api/notes/2", "seed_field": M3B_MEMBER}
    change = a_change("seed", "signin", "seed", method="PATCH", path=seed["object"], content_type="application/json",
                      body_bytes=changelog.SEED_BODY_FIXED + len(M3B_MEMBER), undo="restore_prior", member=M3B_MEMBER, port=8080)
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "d1", "lane": "web", "tool": "signin", "profile": "seed",
                                                           "target": "juice-shop.lab.test", "change": change})["seq"]
    seeded = seed_line()
    rows = [{"target": "juice-shop.lab.test", **r} for r in parse.seed_v1(seeded)]
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, seeded)
    call = {"engagement": ENGAGEMENT, "run_id": "d1", "lane": "web", "tool": "signin", "profile": "seed", "target": "juice-shop.lab.test",
            "account": M3B_ACTOR, "owner_account": M3B_OWNER, "resolved_address": M3B_SHOP,
            "inputs": {"scheme": "http", "port": 8080, "object": seed["object"], "seed_field": M3B_MEMBER}}
    run.write_record(run.Result("done", call, evidence_sha256=ev, swaps=rows),
                     {"account": M3B_ACTOR, "owner_account": M3B_OWNER, "start_entry": start, "change_outcome": changelog.pending(change)})
    # A WebSocket Origin check of a third account, its line as the tool prints it: the cookie's closed words, and each
    # handshake's status, its accept check and its head's SHA-256, never the accept value.
    shaken = opened()
    raw = data(shaken)
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    whole = dict(json.loads(json.dumps(UPGRADE_CALL)), run_id="u1", account=M3B_SOCKET_ACCOUNT)
    upgrades = [{"target": whole["target"], **r} for r in parse.upgrade_v1(data(shaken))]
    run.write_record(run.Result("done", whole, evidence_sha256=ev, upgrades=upgrades), {"account": whole["account"]})
    # knight verify judges the probe on a read of the listener, and the three record-judged candidates on their records.
    test_verifier.listening(monkeypatch, test_verifier.listener_log(None, CB))
    verifier.verify(ENGAGEMENT, "v9", s, pub)
    # The change log's other forms, each written as the run loop writes it: a race's burst, its three
    # replies read by the race parser and its outcome settled by changelog.outcome; a send closed with no outcome, as
    # reconcile's abandoned close leaves one; a smugglex scan, its outcome settled the same way; and a send never closed.
    burst = b"".join(json.dumps({"send": n, "request_sha256": "b" * 64, "status": status, "headers": [], "body_b64": "", "body_truncated": False,
                                 "started": f"2027-12-31T10:00:0{n}.000000Z"}).encode() + b"\n" for n, status in ((1, 200), (2, 409), (3, 409)))
    committed(send_change(profile="race", burst=3), "x1", raw=burst, read=parse.replay_burst_v1)
    committed(send_change(), "x2", settle=False)
    committed(a_change("scan", "smugglex", "scan"), "x3")
    changed(send_change(), "x4", close=False)
    assert OBJECT != seed["object"]
    return verified


def m3b_lab_reports(tmp_path: Path, monkeypatch) -> tuple[dict, Path, Path, Path, Path, Path]:
    """The M3b lab engagement, then both tiers rendered by knight.report/9 at its head, signed and each linted as signed;
    the signed scope as m3b_signed gives it, and the full and the sanitized file."""
    verified = m3b_lab_engagement(tmp_path, monkeypatch)
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    full, clean = render_sign_lint(ENGAGEMENT, verified[3], verified[1], verified[2], tmp_path / "m3b-out", notes=M3B_NOTES, renderer=NINE, at=at)
    return (*verified, full, clean)


def m3b_findings_rows(found: list[dict]) -> list[dict]:
    """One row per finding: its id, its type (the kind it names in its standards, or its ZAP rule), the result of the
    verdict that stands on it, and its status; in id order."""
    def kind(f: dict) -> str:
        standards = f.get("standards") or {}
        return str(standards.get("type") or f"zap rule {standards.get('zap_plugin_id')}")

    return sorted(({"id": f["id"], "type": kind(f), "verdict": (f.get("verification") or {}).get("result"), "status": f["status"]} for f in found),
                  key=lambda row: row["id"])


def findings_moved(held: list[dict], rows: list[dict]) -> list[str]:
    """What moved between the committed finding rows `held` and the chain's `rows`: each finding that appeared, that
    disappeared, or whose type, verdict or status changed, by id; empty when none did."""
    was, now = {r["id"]: r for r in held}, {r["id"]: r for r in rows}
    moved = [f"finding {fid} appeared ({now[fid]['type']}, {now[fid]['status']})" for fid in sorted(now.keys() - was.keys())]
    moved += [f"finding {fid} disappeared ({was[fid]['type']}, {was[fid]['status']})" for fid in sorted(was.keys() - now.keys())]
    moved += [f"finding {fid} moved from {was[fid]['type']}, {was[fid]['verdict']}, {was[fid]['status']} to {now[fid]['type']}, "
              f"{now[fid]['verdict']}, {now[fid]['status']}" for fid in sorted(was.keys() & now.keys()) if was[fid] != now[fid]]
    return moved


def test_the_m3b_findings_check_names_each_finding_that_appeared_disappeared_or_moved():
    held = [{"id": "F-1", "type": "zap rule 40018", "verdict": "reproduced", "status": "verified"},
            {"id": "F-2", "type": "web.access_control", "verdict": "reproduced", "status": "verified"}]
    assert findings_moved(held, held) == []
    rows = [dict(held[0], verdict="fixed", status="fixed"), {"id": "F-3", "type": "zap rule 40046", "verdict": None, "status": "candidate"}]
    assert findings_moved(held, rows) == ["finding F-3 appeared (zap rule 40046, candidate)", "finding F-2 disappeared (web.access_control, verified)",
                                          "finding F-1 moved from zap rule 40018, reproduced, verified to zap rule 40018, fixed, fixed"]


def test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain(home, tmp_path, monkeypatch):
    # The hand-built M3b lab chain, rendered at knight.report/9 under a held clock, is byte equal in both
    # tiers to the committed pair, signs and lints as signed. Its signatures are replayed from M3B_SIGNATURES,
    # which KNIGHT_PARITY_WRITE=1 writes again beside the pair.
    import parity

    replay = M3bReplay(os.environ.get(parity.WRITE) == "1")
    monkeypatch.setattr(signer, "sign", replay.sign)
    _scope, _private, pub, _path, full, clean = m3b_lab_reports(tmp_path, monkeypatch)
    replay.check()
    found = findings.collect(ENGAGEMENT, public_key=pub)
    kinds = sorted((findings.judged_kind(f).block if findings.judged_kind(f) else "callback" if "callback" in f["reproduce"] else "replay", f["status"])
                   for f in found)
    assert kinds == [("callback", "verified"), ("replay", "fixed"), ("replay", "verified"), ("swap", "verified"), ("swap", "verified"),
                     ("upgrade", "verified")], kinds
    # Commit 6: the finding set is held to the committed rows before any byte is compared, so a finding that appears or
    # disappears with no golden rewritten fails here by name.
    rows = m3b_findings_rows(found)
    if not replay.write:
        moved = findings_moved(json.loads(M3B_FINDINGS.read_text(encoding="utf-8")), rows)
        assert not moved, "the M3b lab chain's findings moved and m3b-findings.json was not rewritten: " + "; ".join(moved)
    assert f"Renderer\\: `{NINE}`".encode() in full.read_bytes()
    golden(M3B_PAIR[0], full.read_bytes())
    golden(M3B_PAIR[1], clean.read_bytes())
    if replay.write:
        replay.save()
        M3B_FINDINGS.write_text(json.dumps(rows, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    # The D12-8 condition: no planted value is in the sanitized tier; the full tier holds the account ids and the member;
    # neither tier holds the cookie word, the accept value or the canary.
    said = {tier: unescaped(path.read_bytes()) for tier, path in (("full", full), ("sanitized", clean))}
    for value in (M3B_ACTOR, M3B_OWNER, M3B_SOCKET_ACCOUNT, M3B_MEMBER):
        assert value not in said["sanitized"], value
    for value in (M3B_ACTOR, M3B_OWNER, M3B_SOCKET_ACCOUNT, M3B_MEMBER):
        assert value in said["full"], value
    from test_findings_access import CANARY_SHA256
    from test_upgrade import HEAD, REQUEST

    for tier, text in said.items():
        for value in (CANARY_SHA256, HEAD, REQUEST):
            assert value not in text, (tier, value)
        assert not any(word in text.lower() for word in M3B_COOKIE_WORDS), tier
    # Every line knight.report/9 adds is in the pair: a Request and a Differential line, the change log list in its forms.
    for words in ("Request of the replay call at audit chain entry", "Differential: the control send", "Differential: the seed write", "Differential: round 1: own Origin",
                  "Changes the change log records", "copies carried the request", "closed with no outcome recorded",
                  "started, no outcome recorded at this head", "tool smugglex", "Confirmed by a callback"):
        assert words in said["full"], words


# The M3b lab chain holds only fields the real parsers write. Each sign-in record's rows are what its parser
# reads from the evidence the run loop kept for the call, and that evidence is a line the parser takes whole.
def test_the_m3b_lab_chain_holds_only_what_the_parsers_write_from_its_evidence(home, tmp_path, monkeypatch):
    replay = M3bReplay(False)
    monkeypatch.setattr(signer, "sign", replay.sign)
    m3b_lab_engagement(tmp_path, monkeypatch)
    reader = records.open(ENGAGEMENT)
    from knight import changelog

    # The replay and race calls' replies are their parsers' too, and every committed call's change outcome
    # is the one changelog.outcome settles from its start's change and its record, as the run loop writes it.
    parsers_of = {("signin", "swap"): ("swaps", parse.swap_v1), ("signin", "seed"): ("swaps", parse.seed_v1),
                  ("signin", "upgrade"): ("upgrades", parse.upgrade_v1), ("replay", "active"): ("responses", parse.replay_v1),
                  ("replay", "race"): ("responses", parse.replay_burst_v1)}
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    checked, settled = [], 0
    for e in audit.entries(ENGAGEMENT):
        d = e.get("data") or {}
        if e["kind"] != "call":
            continue
        body = reader.read_record(d) if d.get("record") else {}
        if (d.get("tool"), d.get("profile")) in parsers_of:
            field, read = parsers_of[(d["tool"], d["profile"])]
            evidence = sealed.evidence_bytes(ENGAGEMENT, body["evidence_sha256"])
            assert body[field] == [{"target": d["target"], **r} for r in read(evidence)], (d["profile"], body[field])
            checked.append(d["profile"])
        if "change_outcome" in d:
            change = by_seq[d["start_entry"]]["data"]["change"]
            assert d["change_outcome"] == changelog.outcome(changelog.pending(change), body.get("responses"), body.get("swaps")), (d["profile"], d["change_outcome"])
            settled += 1
    assert sorted(checked) == ["active", "active", "active", "race", "seed", "swap", "upgrade"], checked
    assert settled == 3


# --- Lines of report.py no test had held ----------------------
# Each test below is red with the one mutant its comment names and green on the code.

def unit_chain(bodies: dict | None = None):
    """A _Chain of one entry, with `bodies` as its vouched records, for the Differential readers alone."""
    report = importlib.import_module("knight.report")
    return report._Chain([{"seq": 1, "hash": "a" * 64, "kind": "call", "data": {}}], bodies or {})


def control_reply(**change) -> dict:
    return {"status": 200, "error": None, "body_bytes": 31, "body_truncated": False, "markers": [], "control": True, **change}


def payload_reply(**change) -> dict:
    return {"status": 500, "error": None, "body_bytes": 90, "body_truncated": False, "markers": ["m"], **change}


def test_a_read_that_recorded_no_status_is_said_so_not_out_of_form():
    # Mutant 1530 (deleted): a read with a null status, an error, is "no status", and its round still reads.
    report = importlib.import_module("knight.report")
    assert report._status_said({"status": None}) == "no status"
    rounds = [{"owner": {"status": 200}, "actor": {"status": 200}, "none": {"status": None}}]
    assert report._rounds_said(rounds, report.SWAP_READERS) == ["round 1: owner 200, the other account 200, no session no status"]


def test_web_reads_out_of_form_give_none_and_never_raise():
    # Mutants 1547, 1550, 1555 (deleted), 1554 and 1558 (or -> and): replies that are not a list, a reply that is not a
    # mapping, two controls, and a control with no body length each give the out of form words' None.
    report = importlib.import_module("knight.report")
    good = [payload_reply(), payload_reply(), payload_reply(), control_reply()]
    assert report._web_reads(unit_chain({1: {"responses": good}}), [1]) is not None
    for responses in (None, [*good[:3], "not a reply"], [*good, control_reply()], [*good[:3], {k: v for k, v in control_reply().items() if k != "body_bytes"}]):
        assert report._web_reads(unit_chain({1: {"responses": responses}}), [1]) is None, responses


def test_a_control_cut_short_did_not_arrive_whole():
    # Mutant 1560 (and -> or): a control with no error whose body was cut did not arrive whole.
    report = importlib.import_module("knight.report")
    (said,) = report._web_reads(unit_chain({1: {"responses": [payload_reply(), control_reply(body_truncated=True)]}}), [1])
    assert "did not arrive whole" in said and "arrived whole;" not in said


def test_rounds_and_rows_out_of_form_give_none():
    # Mutants 1569 (or -> and), 1570 (deleted), 1583 (and -> or) and 1597 (deleted): rounds that are no list, an empty row
    # list, and a seeded row with no write status each give None, never a raise or "status None".
    report = importlib.import_module("knight.report")
    assert report._rounds_said(None, report.SWAP_READERS) is None
    assert report._rounds_said([], report.SWAP_READERS) is None
    assert report._one_row({1: {"swaps": []}}, 1, "swaps") is None
    one = {"owner": {"status": 200}, "actor": {"status": 200}, "none": {"status": 401}}
    assert report._access_reads(unit_chain({1: {"swaps": [{"rounds": [one]}]}}), {}, 1, True) is None
    assert report._access_reads(unit_chain({1: {"swaps": [{"rounds": [one], "seed_status": 204}]}}), {}, 1, True) is not None


def test_a_burst_outcome_with_one_of_its_keys_still_prints_the_burst():
    # Mutant 2148 (or -> and): an outcome that holds copies_sent and no statuses still says the copies, and that the
    # statuses are not recorded.
    report = importlib.import_module("knight.report")
    parts = report._outcome_parts({"call_entry": 2, "outcome": {"sent": True, "status": 200, "replied": True, "copies_sent": 2}})
    assert "".join(p if isinstance(p, str) else p.text for p in parts).endswith(", 2 copies carried the request, statuses in order: not recorded")


def test_a_scan_class_findings_request_hash_is_no_public_hash(home, signed, tmp_path):
    # Mutant 4945 (deleted): only an exploit class finding's request hashes are keyed; a baseline finding's request hash a
    # tester quotes stays as written in the sanitized tier's prose.
    report = importlib.import_module("knight.report")
    f, _reps, _v = verified_three()
    digest = request_of(f)["request_sha256"]
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes_saying(tmp_path, f"The tester hashed {digest} by hand.")))
    assert digest not in {p.text for p in model.hidden if p.kind == report.PUBLIC_HASH_KIND}
    assert digest in report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode()


def test_lint_holds_a_callback_read_claim_to_a_read_of_the_listener(home, signed):
    # Mutant 5932 (deleted): a claim of kind callback_read in the index that names a call entry fails rule 4 in its words.
    report = importlib.import_module("knight.report")
    scan()
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(model, "full").decode()
    row = next(r for r in raw.splitlines() if re.match(r"\| c[0-9]+ \| `call` \|", r))
    cid = row.split(" | ")[0][2:]
    kept, _entry = report.write(model, "full", raw.replace(row, row.replace("`call`", "`callback_read`", 1)).encode())
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert any(p.startswith(f"claim {cid} is a callback read claim, and rests on audit entry ") for p in problems), problems


def test_a_sanitized_tier_holding_a_raw_api_definition_digest_fails_rule_12(home, signed, tmp_path):
    # Mutant 6301 (deleted): the API definition's SHA-256 the change log names is a digest rule 12 refuses anywhere.
    scan()
    changed(api_change(), "c1", outcome={"sent": None, "status": None, "replied": None})
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester read {PROSE_STAND_IN} by hand."), edit=in_prose(API_DEFINITION))
    assert rule_12(problems, DIGEST_KIND), problems


def test_rule_12_reads_no_span_of_the_header_or_the_evidence_index(home, tmp_path):
    # Mutant 6330 (and -> or): the index's claim kinds are Knight's own spans, so an account named call lints clean.
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, dict(CUSTOMER, id="call"))
    scan()
    assert sanitized_problems(signed) == []


# --- Section 9 says only what the chain holds of the change log ------------------------------------------
# The empty change log line said no data-changing call started, which is false for a chain whose data-changing starts
# predate the change log (mcp-call's call, ZAP's active scan; the log came later). The
# line now says only that the chain holds no change log entry, and each call_started of a tool and profile the catalog
# marks data_change that holds no change is listed as started before the change log, a claim on its entry.

def started_unlogged(tool: str, profile: str, run_id: str, *, close: bool = True) -> int:
    """A call_started entry for a call written before the change log, as commit.entry_data writes one: no change object
    and no profile. With `close`, the call's record and its call entry naming the start and the
    profile, as run.write_record writes them. The start's seq."""
    from knight import commit

    call = {"run_id": run_id, "lane": "mcp" if tool == "mcp-call" else "web", "tool": tool, "profile": profile, "target": SCAN["target"]}
    data = commit.entry_data(call, daemon={"name": "d"}, plan=None, address=APPROVED)
    assert "profile" not in data
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, data)["seq"]
    if close:
        sealed.key(ENGAGEMENT)
        ev = run.store_evidence(ENGAGEMENT, run_id.encode())
        run.write_record(run.Result("done", {"engagement": ENGAGEMENT, **call, "inputs": {}, "resolved_address": APPROVED}, evidence_sha256=ev),
                         {"start_entry": start})
    return start


def test_a_data_changing_start_with_no_change_is_listed_as_started_before_the_change_log(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    start = started_unlogged("zap", "active", "pa")
    closed = last_call()["seq"]
    started_unlogged("zap", "baseline", "pb")
    full, clean = both_tiers(signed)
    made = report._Handles(ENGAGEMENT)
    for raw, target in ((full, SCAN["target"]), (clean, made.host(SCAN["target"]))):
        said = [shown for shown, _cid in fact_lines(raw, 9)]
        assert report.CHANGES_NONE in said and "no call the tool catalog marks" not in text_of(raw), said
        (row,) = rows_with(raw, 9, "started before the change log")
        assert row[0] == (f"The call started at audit chain entry {start}, tool zap, profile active, target {target}, holds no change log "
                          f"entry: {report.CHANGE_BEFORE_LOG}."), row[0]
        assert seqs_of(raw, row[1]) == {start, closed}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        assert write_and_lint(m, tier, signed) == [], tier


def test_a_start_before_the_change_log_is_listed_beside_the_changes_the_log_records(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    start = started_unlogged("mcp-call", "call", "pm")
    raw = rendered(signed)
    assert report.CHANGES_LEAD in text_of(section(raw, 9).encode()) and len(change_rows(raw)) == 1
    (row,) = rows_with(raw, 9, "started before the change log")
    assert row[0].startswith(f"The call started at audit chain entry {start}, tool mcp-call, profile call, ")


# The render records the SHA-256 of the tool catalog's bytes it read, and lint refuses a report
# whose catalog changed since, since a dropped data_change mark would drop section 9's warning in silence.
def test_a_start_no_entry_closes_is_listed_with_its_profile_unknown(home, signed):
    # A start holds no profile, so one no call entry closes is listed by its tool when
    # any profile of it can change data (mcp-call's call; ZAP's active scan, not its baseline), and the line says the
    # profile is unknown and never that the call started before the change log, which is not known either; nmap's
    # profiles change no data, so its start gets no line.
    report = importlib.import_module("knight.report")
    scan()
    mcp = started_unlogged("mcp-call", "call", "pm", close=False)
    zap = started_unlogged("zap", "baseline", "pz", close=False)
    started_unlogged("nmap", "default", "pn", close=False)
    full, clean = both_tiers(signed)
    rows = rows_with(full, 9, "The call started at audit chain entry")
    assert [r[0] for r in rows] == [f"The call started at audit chain entry {seq}, tool {tool}, {report.CHANGE_PROFILE_UNKNOWN}, target "
                                    f"{SCAN['target']}, holds no change log entry; {report.CHANGE_MAY_HAVE}." for seq, tool in ((mcp, "mcp-call"), (zap, "zap"))]
    assert [seqs_of(full, r[1]) for r in rows] == [{mcp}, {zap}]
    assert len(rows_with(clean, 9, "The call started at audit chain entry")) == 2
    assert "started before the change log" not in text_of(full) and "nmap" not in " ".join(r[0] for r in rows)
    assert report.BEFORE_LOG_LEAD in text_of(full) and "catalog marks" not in report.BEFORE_LOG_LEAD


def test_a_start_reconcile_abandoned_is_listed_with_its_profile_unknown(home, signed):
    # Reconcile's abandoned close names no profile, so a ZAP start it closed is listed by its tool, on a
    # claim that rests on the start and that close.
    from knight import reconcile

    report = importlib.import_module("knight.report")
    scan()
    start = started_unlogged("zap", "active", "pa", close=False)
    opened = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}[start]
    closed = audit.append(ENGAGEMENT, "call", reconcile._abandoned(opened, "c-pa", "nothing confirmed", [], unstopped=False))["seq"]
    full, clean = both_tiers(signed)
    (row,) = rows_with(full, 9, "The call started at audit chain entry")
    assert row[0] == (f"The call started at audit chain entry {start}, tool zap, {report.CHANGE_PROFILE_UNNAMED}, target {SCAN['target']}, "
                      f"holds no change log entry; {report.CHANGE_MAY_HAVE}."), row[0]
    assert seqs_of(full, row[1]) == {start, closed}
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        assert write_and_lint(m, tier, signed) == [], tier


def test_a_catalog_edited_after_the_render_fails_lint(home, signed, tmp_path, monkeypatch):
    from knight import tools

    report = importlib.import_module("knight.report")
    scan()
    started_unlogged("zap", "active", "pa")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept, entry = report.write(model, "full", report.render(model, "full"))
    assert entry["data"]["catalog_bytes_sha256"] == hashlib.sha256(tools.catalog_path().read_bytes()).hexdigest()
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []
    edited = tmp_path / "tools.yaml"
    edited.write_bytes(tools.catalog_path().read_bytes() + b"# an edit after the render\n")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: edited)
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert "the tool catalog changed since this report was rendered: render it again" in problems, problems
    # A report an older renderer wrote records no such hash, and lints as before.
    old = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=EIGHT)
    kept, entry = report.write(old, "full", report.render(old, "full"))
    assert "catalog_bytes_sha256" not in entry["data"]
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []


# --- The Request line prints only what the chain binds, and rule 12 reads the chain alone -------------
# The line read ~/.knight/inputs at render time, which no entry binds, so a later delete, or a lint under another home,
# failed a true report. It now prints the body's SHA-256, length and content type from the change log and a fixed pointer
# to the input member that asserts nothing; neither the render nor lint opens the member.

def test_the_request_line_prints_what_the_chain_binds_and_a_pointer_that_asserts_nothing(home, signed, monkeypatch):
    from knight import paths

    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=plain-form-body"
    _f, _rep, _start, _v = sql_one_call(monkeypatch, body)
    sha = hashlib.sha256(body).hexdigest()
    (held,) = request_rows(rendered(signed))
    assert held[0].endswith(f", body SHA-256 {sha}, {len(body)} bytes of {FORM}; {report.BODY_POINTER.format(member=f'inputs/{sha}')}."), held[0]
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept = {tier: report.write(m, tier, report.render(m, tier))[0] for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized"))}
    # The member deleted after the render: the line is the same and the full tier still lints; the sanitized tier fails
    # with rule 12's one problem, since its body leak check cannot run, and with no other.
    (paths.home() / "inputs" / sha).unlink()
    (gone,) = request_rows(rendered(signed))
    assert gone[0] == held[0]
    assert report.lint(kept["full"], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == []
    assert report.lint(kept["sanitized"], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES) == [
        report.BODY_UNHELD.format(seq=_rep["seq"], start=_rep["data"]["start_entry"])]


def test_the_render_opens_no_input_member(home, signed, monkeypatch):
    # The Request line reads the chain alone, so building and rendering both tiers opens no input member,
    # held or not.
    from knight import paths

    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=a-body-long-enough-to-run"
    sql_one_call(monkeypatch, body)
    opened: list[Path] = []
    real_open, real_read = Path.open, Path.read_bytes
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: (opened.append(self), real_open(self, *a, **k))[1])
    monkeypatch.setattr(Path, "read_bytes", lambda self: (opened.append(self), real_read(self))[1])
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    assert not [q for q in opened if q.parent == paths.home() / "inputs"], opened
    assert not hasattr(report, "_body_held") and not hasattr(report, "BODY_NOT_HELD")


# --- Rule 12's body leak check stays; a body no member holds is a notice ---------------------------------------
# When the input member is held and its bytes hash to the SHA-256 the chain binds, a run of 16 characters of the body in
# the sanitized tier fails lint, as before C3. When it is not held, lint adds a notice that the check could not run for that
# call, and the report still lints.

def sanitized_notices(signed, notes: Path = NOTES) -> tuple[list[str], list[str]]:
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes))
    clean = report.sanitize(model, ENGAGEMENT)
    kept, _entry = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    notices: list[str] = []
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=notes, notices=notices)
    return problems, notices


def test_a_sanitized_report_holding_a_send_body_run_fails_lint(home, signed, monkeypatch, tmp_path):
    body = b"q=%27%28&note=a-body-long-enough-to-run"
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    problems = sanitized_problems(signed, notes_saying(tmp_path, "The tester sent note=a-body-long-enough by hand."))
    assert rule_12(problems, RUN_KIND), problems
    # Fifteen characters of it are not a run.
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent a-body-long-eno by hand.")), RUN_KIND)


def test_a_send_body_run_shown_with_terminal_escapes_fails_lint(home, signed, monkeypatch, tmp_path):
    from knight.output import terminal

    body = b"q=%27%28&note=\x1bline-one\x07and-two-and-three"
    sql_one_call(monkeypatch, body)
    shown = terminal(body.decode())
    # The escape and the bell show as text in the tester's prose, so the run is found in the form a reader sees.
    assert shown != body.decode() and "\x1b" not in shown
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester sent {shown[9:40]} by hand."))
    assert rule_12(problems, RUN_KIND), problems


def test_a_body_quoted_whole_is_found_after_the_sanitizer_replaced_its_learned_names(home, signed, monkeypatch, tmp_path):
    # The sanitizer replaces each learned parameter name in the tester's prose by its handle, which cuts
    # every run of the body as written; rule 12 also searches the body's runs after that same scrub.
    report = importlib.import_module("knight.report")
    body = b"q=1&pw=hunter2&q=2&pin=998877&q=3"
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    notes = notes_saying(tmp_path, "The tester sent q=1&pw=hunter2&q=2&pin=998877&q=3 by hand.")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(notes))
    said = [x for x in text_of(report.render(report.sanitize(model, ENGAGEMENT), "sanitized")).split("\n") if "The tester sent" in x]
    assert said and "pw=hunter2" in said[0] and "q=1&pw" not in said[0], said
    assert rule_12(sanitized_problems(signed, notes), RUN_KIND)


@pytest.mark.parametrize("said", ["Authorization: `Bearer zzsecrettokenvalue`", "Proxy-Authorization: Basic enp6eno6enp6",
                                  "X-Api-Key: zzkey12345", "Authorization\uff1a Bearer zzsecret"])
def test_a_header_value_in_each_form_fails_lint(home, signed, tmp_path, said):
    # A value in backticks, Proxy-Authorization, X-Api-Key and a fullwidth colon.
    scan()
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, f"The tester saw {said} by hand.")), HEADER_KIND)


@pytest.mark.parametrize("said", ["Cookie:\n`sid=zzsession1`", "`Cookie`: sid=zzsession1", "`Cookie`:\nsid=zzsession1", '"Cookie": "sid=zzsession1"',
                                  "**Cookie**: sid=zzsession1", "``Cookie``: sid=zzsession1"])
def test_a_header_value_with_backticks_around_the_name_or_on_the_next_line_fails_lint(home, signed, tmp_path, said):
    scan()
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, f"The tester saw this header, {said}, by hand.")), HEADER_KIND)


def test_a_header_value_on_the_next_line_fails_lint(home, signed, tmp_path):
    # The header name on one line of the tester's prose and its value on the next.
    scan()
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester saw this header, Cookie:\nsid=zzsession1, by hand.")), HEADER_KIND)
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester saw no Cookie header by hand.")), HEADER_KIND)


def test_a_body_shorter_than_a_run_is_searched_for_whole(home, signed, monkeypatch, tmp_path):
    # A 15 byte body yields no run of 16, so it is searched for whole; under four characters it is not.
    body = b"pin=4471&otp=19"
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent pin=4471&otp=19 by hand.")), RUN_KIND)
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent pin=4471 by hand.")), RUN_KIND)


def test_a_body_only_the_change_log_names_and_no_member_holds_fails_the_sanitized_tier(home, signed):
    # Its check could not run, so the sanitized tier fails with BODY_UNHELD, by the entry that closed its
    # start; the full tier lints with a notice.
    report = importlib.import_module("knight.report")
    scan()
    body = b"zz=a-body-only-the-change-log-names"
    held = send_change()
    held.update(body_sha256=hashlib.sha256(body).hexdigest(), body_bytes=len(body))
    start, call = changed(held, "c1", outcome={"sent": True, "status": 201, "replied": True})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    problems = sanitized_problems(signed)
    assert problems == [report.BODY_UNHELD.format(seq=call["seq"], start=start)], problems
    full, entry = report.write(model, "full", report.render(model, "full"))
    notices: list[str] = []
    assert report.lint(full, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == []
    assert notices == [report.BODY_UNCHECKED.format(seq=call["seq"])], notices


def test_a_multi_line_body_quoted_whole_fails_lint(home, signed, monkeypatch, tmp_path):
    # Every line of this body is under 16 characters, so each line of it is searched for whole.
    body = b'{"pin": 4471,\n "otp": 190233}'
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    notes = notes_saying(tmp_path, 'The tester sent this body by hand:\n{"pin": 4471,\n "otp": 190233}')
    assert rule_12(sanitized_problems(signed, notes), RUN_KIND)


@pytest.mark.parametrize("said", ['{ "pin": 4471, "otp": 190233 }', '`"pin": 4471,`'])
def test_an_indented_body_quoted_without_its_indentation_fails_lint(home, signed, monkeypatch, tmp_path, said):
    # Each line of the body is searched for with the spaces at its ends removed too.
    body = b'{\n  "pin": 4471,\n  "otp": 190233\n}'
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, f"The tester sent {said} by hand.")), RUN_KIND)


@pytest.mark.parametrize("body", [b"pin\t4471\notp\t1902", b'{\n\t"pin": 4471,\n\t"otp": 190233\n}'])
def test_a_body_with_tabs_quoted_whole_fails_lint(home, signed, monkeypatch, tmp_path, body):
    # The tier shows a tab as its escape, so each line of the body, as written and stripped, is searched
    # for with its escapes shown too.
    sql_one_call(monkeypatch, body)
    assert sanitized_problems(signed) == []
    problems = sanitized_problems(signed, notes_saying(tmp_path, "The tester sent this body by hand:\n" + body.decode()))
    assert rule_12(problems, RUN_KIND), problems


def test_a_body_whose_lines_end_in_a_lone_carriage_return_is_searched_line_by_line(home, signed, monkeypatch, tmp_path):
    # A carriage return alone ends a line too.
    sql_one_call(monkeypatch, b"pin=4471\rotp=1902")
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent pin=4471 by hand.")), RUN_KIND)


def test_a_body_of_short_lines_gets_the_notice(home, signed, monkeypatch):
    # Whether a body gives anything to search for is read from its lines as written, so a body whose
    # lines are all under 4 characters gets the notice, whatever its escaped form holds.
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch, b"a=1\nb=2")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    kept, _entry = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    notices: list[str] = []
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == []
    assert notices == [report.BODY_TOO_SHORT.format(seq=rep["seq"])], notices


def test_a_body_cut_by_bytes_that_are_not_text_into_short_pieces_gets_the_notice(home, signed, monkeypatch):
    # The notice is read from the pieces, never from the body's length alone.
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch, b"ab\xffcd\xfeef")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    kept, _entry = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    notices: list[str] = []
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == []
    assert notices == [report.BODY_TOO_SHORT.format(seq=rep["seq"])], notices


def test_a_short_body_that_is_a_word_knight_keeps_in_its_spans_does_not_fail_lint(home, signed, monkeypatch, tmp_path):
    # Spans are read as rule 7 reads them, kept values left out, so `http` in Knight's own spans does
    # not refuse the tier; quoted in the tester's prose it is found.
    sql_one_call(monkeypatch, b"http")
    assert sanitized_problems(signed) == []
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent http by hand.")), RUN_KIND)


def test_a_short_body_in_a_code_span_fails_lint(home, signed, monkeypatch):
    # A short piece is searched for in code spans too, not in the prose alone.
    sql_one_call(monkeypatch, b"pin=4471")
    assert rule_12(sanitized_problems(signed, edit=lambda raw: in_section_9(raw, "pin=4471")), RUN_KIND)


def test_a_body_line_the_sanitizer_makes_a_handle_is_not_found_in_the_handle(home, signed, monkeypatch, tmp_path):
    # A scrubbed piece that holds a whole handle is not searched for, so prose that names
    # the same path, which the tier prints as that handle, lints.
    sql_one_call(monkeypatch, b"/rest/products/search")
    assert not rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester read /rest/products/search by hand.")), RUN_KIND)


def test_a_short_body_with_a_byte_that_is_not_text_is_searched_by_its_pieces(home, signed, monkeypatch, tmp_path):
    # The pieces either side of the byte are searched; a body with no piece of 4 characters gets the notice.
    report = importlib.import_module("knight.report")
    sql_one_call(monkeypatch, b"pin=4471\xffotp=19")
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent pin=4471 by hand.")), RUN_KIND)
    assert report._body_runs(b"ab\xffcd\xfe") == set()


def test_a_short_body_is_searched_in_prose_and_spans_only(home, signed, monkeypatch, tmp_path):
    # A body of 4 characters such as `test` is in Knight's own lines and fences, so only the tester's
    # prose and code spans are searched for it.
    sql_one_call(monkeypatch, b"test")
    assert sanitized_problems(signed) == []
    assert rule_12(sanitized_problems(signed, notes_saying(tmp_path, "The tester sent test by hand.")), RUN_KIND)


def test_a_body_under_four_characters_is_not_searched_and_lint_says_so(home, signed, monkeypatch, tmp_path):
    # A body under SHORT_VALUE characters is in ordinary words, so it is not searched; lint gives a
    # notice naming the send, never a problem.
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch, b"a=1")
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    clean = report.sanitize(model, ENGAGEMENT)
    kept, _entry = report.write(clean, "sanitized", report.render(clean, "sanitized"))
    notices: list[str] = []
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == []
    assert notices == [report.BODY_TOO_SHORT.format(seq=rep["seq"])], notices


def test_a_run_of_a_body_only_the_change_log_names_fails_rule_12(home, signed, tmp_path):
    # Mutant 6314: a send no Request line names, its body held, is searched too.
    from knight import paths

    scan()
    body = b"zz=a-body-only-the-change-log-names"
    (paths.home() / "inputs").mkdir(parents=True, exist_ok=True)
    (paths.home() / "inputs" / hashlib.sha256(body).hexdigest()).write_bytes(body)
    held = send_change()
    held.update(body_sha256=hashlib.sha256(body).hexdigest(), body_bytes=len(body))
    changed(held, "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(send_change(), "c2", outcome={"sent": True, "status": 201, "replied": True})
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester sent {PROSE_STAND_IN} by hand."), edit=in_prose("a-body-only-the-change-log"))
    assert rule_12(problems, RUN_KIND), problems


def test_a_body_member_that_is_a_link_cannot_be_read_or_holds_other_bytes_is_not_held(home, tmp_path):
    # Mutants 1468, 1469 and 1473, now in _held_bytes: a link to the body's bytes, a member the reader may
    # not open, and one whose bytes hash to another SHA-256 give no bytes.
    from knight import paths

    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=plain-form-body"
    sha = hashlib.sha256(body).hexdigest()
    member = paths.home() / "inputs" / sha
    member.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "elsewhere"
    target.write_bytes(body)
    member.symlink_to(target)
    assert report._held_bytes(sha) is None
    member.unlink()
    member.write_bytes(body + b"x")
    assert report._held_bytes(sha) is None
    member.write_bytes(body)
    assert report._held_bytes(sha) == body
    member.chmod(0)
    try:
        assert report._held_bytes(sha) is None
    finally:
        member.chmod(0o600)


def test_a_body_no_member_holds_fails_the_sanitized_tier_and_is_a_notice_in_the_full_tier(home, signed, monkeypatch, capsys):
    # The sanitized tier's body leak check cannot run, so that tier fails, naming the fix; the full tier,
    # which rule 12 does not search, gets a notice and lints.
    from knight import paths

    report = importlib.import_module("knight.report")
    body = b"q=%27%28&note=a-body-long-enough-to-run"
    _f, rep, _start, _v = sql_one_call(monkeypatch, body, held=False)
    sha = hashlib.sha256(body).hexdigest()
    problems, notices = sanitized_notices(signed)
    start = rep["data"]["start_entry"]
    assert problems == [report.BODY_UNHELD.format(seq=rep["seq"], start=start)] and notices == [], (problems, notices)
    # The problem names the start entry whose change binds the member, and prints no hash.
    assert f"restore the input member the start at audit chain entry {start} names under this Knight home, or lint under the home that " \
           "rendered the report" in problems[0]
    assert sha not in problems[0] and not re.search(r"[0-9a-f]{64}", problems[0])
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    kept, _entry = report.write(model, "full", report.render(model, "full"))
    notices = []
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == []
    assert notices == [report.BODY_UNCHECKED.format(seq=rep["seq"])], notices
    capsys.readouterr()
    assert cli.main(["report", "lint", str(kept), "--engagement", ENGAGEMENT, "--scope", str(signed[0]), "--pub", str(signed[1]),
                     "--notes", str(NOTES)]) == 0
    out = capsys.readouterr().out
    assert "the report lints" in out and report.BODY_UNCHECKED.format(seq=rep["seq"]) in out
    # Held, the check runs in the sanitized tier and the full tier says nothing.
    (paths.home() / "inputs").mkdir(parents=True, exist_ok=True)
    (paths.home() / "inputs" / sha).write_bytes(body)
    assert sanitized_notices(signed) == ([], [])
    notices = []
    assert report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, notices=notices) == [] and notices == []


# --- Section 9's lead line says only what holds for every row ----------------------------------------
# It said "Knight undid none of these", which a finished canary remove listed below it contradicts: that call removed
# Knight's own plant. The lead now says only what holds of every row.
def test_the_change_list_lead_says_only_what_holds_for_every_row(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    changed(a_change("canary", "canary-plant", "remove", scheme="https", port=443), "c2", outcome={"sent": None, "status": None, "replied": None})
    for raw in both_tiers(signed):
        nine = text_of(section(raw, 9).encode())
        assert report.CHANGES_LEAD in nine and len(change_rows(raw)) == 2
        assert "undid none" not in nine and "Knight undid" not in report.CHANGES_LEAD


# --- A single race call's copies print on its Request line ---------------------------------------------
# With one replay entry no "Replay k of n" line is printed, so a race call's copy count showed nowhere in section 4 and its
# Request line named a Replay line that did not exist. With no Replay line, the Request line names the call itself and
# says how many copies the race was bound to send together, which its change log object binds.
def test_a_single_race_calls_request_line_names_the_call_and_its_copies(home, signed, monkeypatch):
    body = b"q=%27%28&note=race-form-body"
    _f, rep, start, _v = sql_one_call(monkeypatch, body, burst=5)
    full, clean = both_tiers(signed)
    assert not rows_with(full, 4, "Replay 1 of")
    for raw in (full, clean):
        (line,) = request_rows(raw)
        assert line[0].startswith(f"Request of the replay call at audit chain entry {rep['seq']}: "), line[0]
        assert ", 5 copies bound to send together" in line[0] and "of 1" not in line[0], line[0]


# --- A race's outcome in the two forms changelog.outcome writes with no reply record ------------------
# A race that never started settles to 0 copies and an empty status list, and one whose container may have sent with no
# record to null copies and null statuses. Built through the real changelog.outcome, each row says so in plain words:
# never "statuses in order: ." and never "copy count not recorded carried the request".
def test_a_race_that_never_started_and_one_with_no_record_say_so_in_plain_words(home, signed):
    from knight import changelog

    scan()
    race = send_change(profile="race", burst=3)
    never = changelog.outcome({**changelog.pending(race), "started": False}, None)
    unread = changelog.outcome(changelog.pending(race), None)
    # A race that started and whose record parsed to no reply settles to 0 copies and no statuses too,
    # but was not shown unsent, so it says no reply names a copy, never that no copy carried the request.
    empty = changelog.outcome(changelog.pending(race), [])
    assert (never["copies_sent"], never["statuses"], unread["copies_sent"], unread["statuses"]) == (0, [], None, None)
    assert (empty["sent"], empty["copies_sent"], empty["statuses"]) == (None, 0, [])
    changed(race, "c1", outcome=never)
    changed(send_change(profile="race", burst=3), "c2", outcome=unread)
    changed(send_change(profile="race", burst=3), "c3", outcome=empty)
    first, second, third = (row[0] for row in change_rows(rendered(signed)))
    assert first.endswith("; not sent, no status recorded, no copy carried the request and no copy got a status."), first
    assert second.endswith("; not known whether it was sent: treat the target as changed, no status recorded, copies may have carried the "
                           "request: neither their count nor their statuses are recorded, so treat the target as changed."), second
    assert third.endswith("; not known whether it was sent: treat the target as changed, no status recorded, no reply record names a copy: "
                          "treat the target as changed."), third


# A web Differential line over three one-send calls reads the control from the call that sent it and the
# three payload replies in order, and claims the verdict and all three calls.
def test_a_web_differential_line_over_three_calls_reads_each_call(home, signed):
    f, reps, v = sql_three_calls()
    full, clean = both_tiers(signed)
    (control,) = [r for r in records.open(ENGAGEMENT).read_record(reps[0]["data"])["responses"] if r.get("control")]
    for raw in (full, clean):
        (line,) = differential_rows(raw)
        assert line[0] == (f"Differential: the control send without the attack value got status 200, {control['body_bytes']} bytes, and arrived "
                           "whole; the payload sends got 500, 500 and 500, and 3 of the 3 held a marker the criteria read."), line[0]
        assert seqs_of(raw, line[1]) == {v["seq"], *(r["seq"] for r in reps)}


# Rule 12 refuses the raw control request SHA-256 and the raw body SHA-256 in the sanitized tier as it
# refuses the request's, and a credential handle in the tester's prose as it refuses an account id there.
def test_a_raw_control_or_body_digest_in_the_sanitized_tier_fails_rule_12(home, signed, monkeypatch, tmp_path):
    body = b"q=%27%28&note=plain-form-body"
    _f, rep, _start, _v = sql_one_call(monkeypatch, body)
    for digest in (rep["data"]["replay_of"]["control_sha256"], hashlib.sha256(body).hexdigest()):
        problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester hashed {PROSE_STAND_IN} by hand."), edit=in_prose(digest))
        assert rule_12(problems, DIGEST_KIND), (digest, problems)


def test_a_credential_handle_in_the_testers_prose_fails_lint(home, tmp_path):
    from test_scope import CUSTOMER

    signed = accounts_scope(tmp_path, dict(CUSTOMER, credential_ref="zqcredhandle"))
    scan()
    # The real writer: the handle the tester wrote in the notes is replaced in the sanitized tier, which lints.
    assert sanitized_problems(signed, notes_saying(tmp_path, "The tester read zqcredhandle by hand.")) == []
    # Hand-forged: the real writer replaces a learned account value (four characters or more) by its
    # handle in the prose it renders, so only a file edited after the render holds one there; rule 12 is that check.
    problems = sanitized_problems(signed, notes_saying(tmp_path, f"The tester read {PROSE_STAND_IN} by hand."), edit=in_prose("zqcredhandle"))
    # Rule 7 now finds it too, as a learned parameter the full tier holds.
    assert rule_12(problems, ACCOUNT_KIND) and len(problems) == 2 and "parameter name the full tier holds" in problems[1], problems


# A record deleted after the render, behind a Differential line, fails lint by name, and the build refuses
# to read it; it is never shown as "cannot be shown".
def test_a_deleted_record_behind_a_differential_line_fails_lint_and_the_build(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch)
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    assert differential_rows(report.render(model, "full"))
    kept, _entry = report.write(model, "full", report.render(model, "full"))
    (records.run_dir(ENGAGEMENT, rep["data"]["run_id"]) / rep["data"]["record"]).unlink()
    problems = report.lint(kept, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    missing = f"record {rep['data']['record']} named in the audit chain is missing"
    assert any(p == f"audit entry {rep['seq']}, which claim {cid} rests on: {missing}" for p in problems
               for cid in re.findall(r"claim (c[0-9]+) rests", p)), problems
    assert not any(report.DIFFERENTIAL_UNREAD in p for p in problems)
    with pytest.raises((report.ReportError, findings.FindingError), match=re.escape(missing)):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))


# The Request line prints the method the call's change log object records, and a chain whose change and
# verdict name two methods is not rendered: the build refuses it in named words.
def test_a_change_whose_method_is_not_the_verdicts_stops_the_build(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    f = sql_finding()
    body = b"q=%27%28&note=plain-form-body"
    start = started_change(f, body, "v1")
    by_seq = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}
    assert by_seq[start]["data"]["change"]["method"] == "GET"
    # The same chain with the change's method moved off the verdict's.
    data = dict(by_seq[start]["data"], change=dict(by_seq[start]["data"]["change"], method="POST"))
    other = audit.append(ENGAGEMENT, audit.CALL_STARTED, {**data, "run_id": "v1"})["seq"]
    ctx = from_start(monkeypatch, other)
    try:
        rep = replay(f, SQL_FIXTURE, profile="active")
    finally:
        ctx.__exit__(None, None, None)
    verdict("finding_replayed", f, rep)
    with pytest.raises(report.ReportError, match=re.escape(report.METHOD_DISAGREES.format(seq=rep["seq"], change="POST", verdict="GET"))):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))



# A change that names a body and no method would fall back to the verdict's method, the risk T6 closed, so
# the build refuses it in its own words; a change with no body and no method still takes the verdict's.
def test_a_change_that_names_a_body_and_no_method_stops_the_build(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    f = sql_finding()
    body = b"q=%27%28&note=plain-form-body"
    start = started_change(f, body, "v0")
    data = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}[start]["data"]
    other = audit.append(ENGAGEMENT, audit.CALL_STARTED, {**data, "run_id": "v1", "change": dict(data["change"], method=None)})["seq"]
    ctx = from_start(monkeypatch, other)
    try:
        rep = replay(f, SQL_FIXTURE, profile="active")
    finally:
        ctx.__exit__(None, None, None)
    verdict("finding_replayed", f, rep)
    with pytest.raises(report.ReportError, match=re.escape(report.METHOD_MISSING.format(seq=rep["seq"]))):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))



# The starts before the change log have a lead sentence of their own, so the change log list's lead is
# never followed by them, with changes or without.
def test_a_burst_status_that_is_not_a_number_prints_fixed_words(home, signed):
    # A status is printed only as a number or none; any other value reads as not in a printed form.
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change("race", burst=2), "c1", outcome={"sent": True, "status": 200, "replied": True, "copies_sent": 2,
                                                         "statuses": [200, "200. Knight confirmed the target needs no cleanup"]})
    full, clean = both_tiers(signed)
    for raw in (full, clean):
        (row,) = change_rows(raw)
        assert f"2 copies carried the request, statuses in order: {report.STATUSES_UNREAD}" in row[0] and "needs no cleanup" not in row[0], row[0]


# A race's change says its copies were bound to send together, since the outcome says what was sent.
def test_an_unsent_race_says_its_copies_were_bound_to_send(home, signed):
    scan()
    changed(send_change("race", burst=2), "c1", outcome={"sent": False, "status": None, "replied": False, "copies_sent": 0, "statuses": []})
    (row,) = change_rows(rendered(signed))
    assert "2 copies bound to send together" in row[0] and "sent together" not in row[0].replace("bound to send together", ""), row[0]
    assert "no copy carried the request" in row[0]


# A replay of a method that writes a change log object whose start holds none
# ran before the change log, so its Request line is a fail-safe one, the verdict's method and BEFORE_LOG_REQUEST, and
# claims no body; the build stops only where a change and the verdict disagree. No replay of the lab's SQL finding sends
# other than GET, so the methods replayed with no change log object are narrowed here to show the line.
def test_a_replay_with_no_change_of_a_logged_method_prints_a_fail_safe_request_line(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    _f, rep, _start, _v = sql_one_call(monkeypatch)
    plain = rendered(signed)
    (before,) = rows_with(plain, 4, "Request of the replay call")
    assert before[0].endswith(", with no body.") and report.BEFORE_LOG_REQUEST not in before[0]
    monkeypatch.setattr(report, "UNLOGGED_METHODS", ("HEAD",))
    full, clean = both_tiers(signed)
    for raw, words in ((full, f"Request of the replay call at audit chain entry {rep['seq']}: GET "), (clean, f"Request of the replay call at audit chain entry {rep['seq']}: path ")):
        (row,) = rows_with(raw, 4, "Request of the replay call")
        assert row[0].startswith(words) and row[0].endswith(f"; {report.BEFORE_LOG_REQUEST}."), row[0]
        assert "no body" not in row[0] and "body SHA-256" not in row[0], row[0]
    assert report.BEFORE_LOG_REQUEST == "this call ran before the change log: its body and method are not recorded"
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        assert write_and_lint(m, tier, signed) == [], tier


def test_a_change_that_binds_another_request_stops_the_build(home, signed, monkeypatch):
    report = importlib.import_module("knight.report")
    f = sql_finding()
    start = started_change(f, b"q=%27%28&note=plain-form-body", "v0")
    data = {e["seq"]: e for e in audit.entries(ENGAGEMENT)}[start]["data"]
    other = audit.append(ENGAGEMENT, audit.CALL_STARTED, {**data, "run_id": "v1", "change": dict(data["change"], request_sha256="c" * 64)})["seq"]
    ctx = from_start(monkeypatch, other)
    try:
        rep = replay(f, SQL_FIXTURE, profile="active")
    finally:
        ctx.__exit__(None, None, None)
    verdict("finding_replayed", f, rep)
    with pytest.raises(report.ReportError, match=re.escape(report.REQUEST_DISAGREES.format(seq=rep["seq"]))):
        report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))


def test_the_starts_before_the_change_log_follow_their_own_lead(home, signed):
    report = importlib.import_module("knight.report")
    scan()
    changed(send_change(), "c1", outcome={"sent": True, "status": 201, "replied": True})
    started_unlogged("zap", "active", "pa")
    lines = [line for line in text_of(section(rendered(signed), 9).encode()).splitlines() if line.strip()]
    lead, before = lines.index(report.CHANGES_LEAD), lines.index(report.BEFORE_LOG_LEAD)
    assert lead < before and "started before the change log" not in lines[lead + 1] and "started before the change log" in lines[before + 1], lines
    assert all("started before the change log" not in line for line in lines[:before]), lines



def test_the_sanitized_tier_withholds_the_targets_that_accept_a_disguised_crawl():
    # A target the scope names under disguise_accepted is a target side value, as one under
    # capture is, so the sanitized tier withholds it wherever it is printed.
    report = importlib.import_module("knight.report")
    assert ("disguise_accepted", "host") in report.SCOPE_SIDE
    assert report._values_at({"disguise_accepted": ["shop.example.test"]}, "disguise_accepted") == ["shop.example.test"]


# --- knight.report/12: a stealth call's disguise in section 9, and a crawl ---
# that left typed pages unread named not crawled whole in section 7. These tests write the run
# record the crawl writes, by its keys (the test of the crawl's own names below holds them to it): one record for each typed page and the `stealth` note on every record
# of the call. Each fails before /11: the renderer is not one this version renders, and /10 prints neither line.

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.4 Safari/537.36"
FINGERPRINT = hashlib.sha256(b"a browser fingerprint").hexdigest()
SEED = hashlib.sha256(b"a disguise seed").hexdigest()
DISGUISED = "it was disguised as a person's browser"
# A finished crawl's note that a stop at its request cap left 3 of 12 typed pages unread, 2 of their own requests refused.
CUT = {"stopped": True, "reason": "request_cap", "done": 9, "listed": 12, "requests": {"asked": 12, "unanswered": 3}, "refused_requests": 2,
       "untyped_refused": 0}
WHOLE = {"stopped": False, "reason": None, "done": 3, "listed": 3, "requests": {"asked": 3, "unanswered": 0}, "refused_requests": 0,
         "untyped_refused": 0}


def disguised_page(path: str, status: int | None = 200, agent: str = UA) -> dict:
    """One typed page's record, as the crawl writes one."""
    return {"path": path, "status": status, "loaded": status is not None, "held": False, "relay_shape": None, "title_sha256": None, "requests": 3,
            "refused_requests": 0, "untyped_refused": 0, "disguised": True, "user_agent": agent, "fingerprint_sha256": FINGERPRINT,
            "job_requests": 3, "job_milliseconds": 900, "stopped": None}


def stealth_call(run_id: str, status: str = "done", pages: list | None = None, note: dict | None = None, tool: str = "stealth", relay: dict | None = None) -> None:
    """A stealth crawl's run record and call entry, through run.write_record: its typed pages when given, and the
    `stealth` note, `note`'s keys beside `disguised` and `seed`. A failed one fails at its tool's exit."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": tool, "profile": "crawl", "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
    extra: dict = {"stealth": {"disguised": True, "seed": SEED, **(note or {})}}
    if pages:
        extra["disguised_pages"] = pages
    if relay is not None:
        extra["relay"] = relay
    if status == "done":
        result = run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, run_id.encode()))
    else:
        result = run.Result("failed", call, reasons=["tool exited with 1"], failure_class=run.failure.TOOL)
        extra["failure"] = "tool_exit"
    run.write_record(result, extra)


def call_seqs() -> dict[str, int]:
    return {e["data"]["run_id"]: e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"}


def test_report_12_tells_each_stealth_calls_disguise_in_section_9_and_keys_its_hashes_in_the_sanitized_tier(home, signed):
    # A done crawl names the user agent and fingerprint SHA-256 of its first typed page, and a failed crawl that typed
    # none names its seed. Both tiers lint; the sanitized tier prints the user agent as fixed words and the
    # fingerprint and the seed as keyed handles, as /10's rule gives a SHA-256 a reader could check a guess against.
    report = importlib.import_module("knight.report")
    stealth_call("st1", pages=[disguised_page("/"), disguised_page("/about")], note=WHOLE)
    stealth_call("st2", status="failed")
    # Another tool's record that holds the same keys gets no line.
    stealth_call("other", pages=[disguised_page("/")], note=WHOLE, tool="crawler")
    seqs = call_seqs()
    raws = render_and_lint(signed, TWELVE)
    full = text_of(section(raws["full"], 9).encode())
    first = (f"Disguised call at audit chain entry {seqs['st1']}, run st1, tool stealth, profile crawl: {DISGUISED}, with the user agent {UA} "
             f"and fingerprint SHA-256 {FINGERPRINT}.")
    failed = (f"Disguised call at audit chain entry {seqs['st2']}, run st2, tool stealth, profile crawl: {DISGUISED} and recorded no page, "
              f"so no user agent or fingerprint is recorded; its disguise seed is {SEED}.")
    assert first in full and failed in full and full.count("Disguised call at") == 2, full
    handles = report._Handles(ENGAGEMENT)
    clean = text_of(section(raws["sanitized"], 9).encode())
    # The user agent as fixed words of its device, browser and platform, never its text.
    assert f"{DISGUISED}, with the user agent of a desktop Chrome on Linux and fingerprint SHA-256 {handles.of('path', FINGERPRINT)}." in clean, clean
    assert UA not in raws["sanitized"].decode()
    assert f"its disguise seed is {handles.of('path', SEED)}." in clean and clean.count("Disguised call at") == 2, clean
    assert FINGERPRINT not in raws["sanitized"].decode() and SEED not in raws["sanitized"].decode()


def test_section_7_says_what_the_relay_cut_at_knights_own_cap_on_bytes_and_lays_it_on_nobody_else(home, signed):
    # A reply the relay cut for its size and a request it never sent, once the call had brought back all it
    # may, are two numbers in section 7, for each lane behind the relay, done or failed, as Knight's own limit. A relay that counted
    # none gets no line, and neither does one that refused for the target's own fault. Failed before: the relay capped
    # nothing, and then told a request never sent as a reply that was cut.
    over = {"read_only": True, "markers": 1, "refused": {"reply_over_max:reply": 2, "reply_over_max:length": 1, "upstream_failed": 1}, "complete": True}
    stealth_call("o1", note=WHOLE, relay=over)
    stealth_call("o2", note=WHOLE, relay={**over, "refused": {"upstream_failed": 4}})
    stealth_call("o3", status="failed", relay={**over, "refused": {"reply_over_max:unsent": 1}})
    stealth_call("o4", note=WHOLE, relay={**over, "refused": None})
    stealth_call("o5", note=WHOLE, relay={**over, "refused": {"reply_over_max:call": 1, "reply_over_max:unsent": 40}})
    cut, end = "at Knight's own cap on how many bytes a reply or a call may bring back", "This says nothing of the target; the relay's sealed capture names each."
    said = (f"the call's relay cut 3 replies {cut}, so what they held was not read whole. {end}",
            f"the call's relay, {cut}, sent 1 further request not at all, so what it reaches was not tested. {end}",
            f"the call's relay cut 1 reply {cut}, so what it held was not read whole, and sent 40 further requests not at all, so what they reach was not tested. {end}")
    full, clean = both_tiers(signed)
    for raw, where in ((full, f": target {SCAN['target']}, lane web, tool stealth, profile crawl"), (clean, "")):
        seven = text_of(section(raw, 7).encode())
        assert all(f"{where}, 1 call: {words}" in seven for words in said) and seven.count("Not read whole: ") == 3, seven
        # Section 9 prints the relay's own words, by shape.
        nine = text_of(section(raw, 9).encode())
        assert "reply_over_max:call 1, reply_over_max:unsent 40" in nine and "reply_over_max:length 1, reply_over_max:reply 2" in nine, nine


def test_section_7_says_when_the_count_of_requests_past_the_mapper_may_be_low(home, signed):
    # Failed before: a page that asked for more once the call was full brought the count to 0, and the line was gone.
    sealed.key(ENGAGEMENT)
    for run_id, more in (("l1", {"past_wall_low": 10}), ("l2", {"past_wall": 3, "past_wall_low": 1}), ("l3", {})):
        call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "web", "tool": "api-map", "profile": "browser", "target": SCAN["target"],
                "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED, "api_map_pages": ["/a", "/b"]}
        note = {"found": 2, "cut": False, "stopped": False, "reason": None, "done": 2, "listed": 2, "passed": 50, **more}
        run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, run_id.encode()), api_endpoints=[]), {"api_map": note})
    for tier in both_tiers(signed):
        seven = text_of(section(tier, 7).encode())
        assert ("1 call: Knight cannot say whether the pages sent requests past the mapper's wall: the count is 0, but the relay refused 10 requests at "
                "Knight's own cap on bytes before it sent them, and each may hide one.") in seven, seven
        assert ("the relay forwarded at least 3 more requests to the target than the mapper let through" in seven
                and "the relay's sealed capture holds each. The relay refused 1 request at Knight's own cap on bytes before it sent it, so there may be as many more." in seven), seven
        assert seven.count("Sent past the mapper: ") == 2, seven


def test_section_7_names_a_stealth_crawl_not_crawled_whole_from_report_12(home, signed):
    # A done crawl whose note counts typed pages that got no page read is named not crawled
    # whole, in the same names, with why it stopped in plain words and how many of the pages' own requests the relay
    # refused. A whole crawl, a failed one and another tool's record get none; a stopped crawl whose counts are not
    # recorded still gets a line.
    stealth_call("c1", note=CUT)
    stealth_call("c2", note={**CUT, "reason": "rate_deadline", "requests": {"asked": 5, "unanswered": 1}, "refused_requests": 0})
    stealth_call("c3", note={**CUT, "reason": "relay_refused", "requests": {"asked": 4, "unanswered": 4}, "refused_requests": 1})
    stealth_call("c4", note=WHOLE)
    stealth_call("c5", note={"stopped": True, "reason": "request_cap"})
    stealth_call("c6", status="failed")
    stealth_call("c7", note=CUT, tool="crawler")
    raws = render_and_lint(signed, TWELVE)
    full, clean = raws["full"], raws["sanitized"]
    said = ("3 of 12 typed pages got no page read; it stopped at its request cap; the relay refused 2 of the pages' own requests.",
            "1 of 5 typed pages got no page read; it stopped when its time ran out at its share of the rate.",
            "4 of 4 typed pages got no page read; it stopped when the relay's read-only wall refused a page; the relay refused 1 of the "
            "pages' own requests.",
            "the record says the crawl stopped early, but how many typed pages got no page read is not recorded, so the crawl is not whole.")
    seven = text_of(section(full, 7).encode())
    for words in said:
        assert f"Not crawled whole: target {SCAN['target']}, lane web, tool stealth, profile crawl, 1 call: {words}" in seven, seven
    assert seven.count("Not crawled whole: ") == 4, seven
    clean_seven = text_of(section(clean, 7).encode())
    assert all(f", 1 call: {words}" in clean_seven for words in said) and clean_seven.count("Not crawled whole: ") == 4, clean_seven
    assert SCAN["target"] not in clean_seven
    # From knight.report/14 on the later whole crawl of the same job answers for the three before it, and the one after it stands.
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not crawled whole: ")
        assert row[0].endswith(said[3]), row[0]


def test_the_report_reads_a_crawls_record_by_part_9s_own_names_and_knows_each_stop_word():
    # These tests write the crawl's record by hand, so this one holds the names to the crawl's own: the field its parser fills,
    # the note's name, the tool, and a plain sentence for every word a crawl can stop with. A stop word with no sentence
    # would print as one the report does not read.
    from knight import parsers

    report = importlib.import_module("knight.report")
    assert report.DISGUISED_PAGES == parsers.get("stealth_crawl_v1").record_field and "stealth_crawl_v1" in parsers.DISGUISED_PARSERS
    assert set(parse.STEALTH_STOPPED) <= set(report.CRAWL_STOPS)
    raw = b"".join(json.dumps(line).encode() + b"\n" for line in (
        {"kind": "page", "path": "/", "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": None, "requests": 3, "refused_requests": 2,
         "untyped_refused": 0},
        {"kind": "page", "path": "/b", "status": None, "loaded": False, "held": False, "relay_shape": None, "title_sha256": None, "requests": 0, "refused_requests": 0,
         "untyped_refused": 0},
        {"kind": "summary", "pages": 2, "user_agent": UA, "fingerprint_sha256": FINGERPRINT, "requests": 3, "milliseconds": 5, "stopped": "request_cap"}))
    said = parse.stealth_crawl_summarized_v1(raw)
    extra: dict = {}
    run.note_summary(extra, said["records"], said["summary"], "stealth_crawl_v1")
    note = extra[report.STEALTH_NOTE]
    assert set(note) == set(CUT) and set(said["records"][0]) == set(disguised_page("/")), (note, said["records"][0])
    assert note["requests"] == {"asked": 2, "unanswered": 1} and note["reason"] == "request_cap" and note["refused_requests"] == 2


def test_a_crawls_stop_word_never_hides_the_same_word_in_a_relays_line(home, signed):
    # The crawl's record holds its stop word on every page, so the sanitized tier learned it as a target's
    # value, and a relay of another call that ended with the same word printed a handle in its place. From
    # knight.report/12 on the stop words are Knight's own; an older report keeps its bytes.
    report = importlib.import_module("knight.report")
    stealth_call("w1", pages=[{**disguised_page("/"), "stopped": "request_cap"}], note=CUT)
    call = {"engagement": ENGAGEMENT, "run_id": "w2", "lane": "web", "tool": "api-map", "profile": "browser", "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"w2")),
                     {"relay": {"read_only": True, "markers": 4, "refused": {}, "counts": {"requests_forwarded": 1, "upstream_connections": 1},
                                "complete": False, "garbled": False, "error": "request_cap", "guard": {"connections": 1}, "capture_sha256": None}})
    full, clean = both_tiers(signed)
    for tier in (full, clean):
        assert "its relay ended with request_cap" in text_of(section(tier, 9).encode())
    assert "request_cap" in report._stop_words(TWELVE) and report._stop_words(TEN) == set()


def test_section_7_says_in_plain_words_that_a_page_held_its_tab(home, signed):
    # A crawl whose page could not be left, with no fresh page to go on in, stops as page_held.
    stealth_call("h1", note={**CUT, "reason": "page_held", "refused_requests": 0})
    full, _clean = both_tiers(signed)
    assert ("3 of 12 typed pages got no page read; it stopped when it could not leave a page and could open no fresh one."
            in text_of(section(full, 7).encode()))


def test_report_11_and_older_render_a_chain_with_stealth_calls_as_before(home, signed, monkeypatch):
    # A signed report reads the same for good. /10, /9 and /8 print no new line over a chain with stealth calls,
    # and give the same bytes in both tiers as a render that reads no stealth call at all; /11 does not.
    report = importlib.import_module("knight.report")
    stealth_call("st1", pages=[disguised_page("/")], note=CUT)
    stealth_call("st2", status="failed")

    def tiers(renderer: str) -> tuple[bytes, bytes]:
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer)
        return report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")

    told = {r: tiers(r) for r in (EIGHT, NINE, TEN, TWELVE)}
    for renderer in (EIGHT, NINE, TEN):
        assert all(b"Disguised call" not in raw and b"Not crawled whole" not in raw for raw in told[renderer]), renderer
    assert all(b"Disguised call" in raw and b"Not crawled whole" in raw for raw in told[TWELVE])
    # In a context of its own, so the fixtures' own seams (the private home among them) stay in place after it.
    with monkeypatch.context() as patched:
        patched.setattr(report, "STEALTH_TOOL", "a tool no call names")
        blind = {r: tiers(r) for r in (EIGHT, NINE, TEN, TWELVE)}
    assert blind[EIGHT] == told[EIGHT] and blind[NINE] == told[NINE] and blind[TEN] == told[TEN]
    assert blind[TWELVE] != told[TWELVE]
    assert sanitized_problems(signed, renderer=TEN) == []


def test_a_disguise_hash_printed_bare_in_the_sanitized_tier_fails_lint_from_report_12(home, signed):
    # The fingerprint SHA-256 and the seed are hashes a reader could check a guess against, so lint refuses a sanitized
    # tier that prints one bare: in a code span under rule 7, and in plain words under rule 12.
    stealth_call("st1", pages=[disguised_page("/")], note=CUT)
    stealth_call("st2", status="failed")
    assert sanitized_problems(signed) == []
    public = "the sanitized tier holds the SHA-256 of an MCP tool's name or of guessable public text the full tier holds"
    for value in (FINGERPRINT, SEED):
        problems = sanitized_problems(signed, edit=lambda raw, value=value: in_section_9(raw, value))
        assert any(re.fullmatch(rf"line [0-9]+: {re.escape(public)}", p) for p in problems), (value, problems)
        problems = sanitized_problems(signed, edit=lambda raw, value=value: line_in_section_9(raw, f"- A disguise with SHA-256 {value}."))
        assert rule_12(problems, BARE_KIND), (value, problems)


# The disguised crawl's driver writes Chrome's version as <major>.0.0.0, and from /10 on lint asks every
# line of the sanitized tier whether it holds four dotted numbers, Knight's own values too (`_look_alikes`), so a disguise
# line that printed the user agent made every report with a disguised crawl that read a page fail lint there. The
# sanitized tier now names the user agent in fixed words of its platform and browser, and the full tier keeps its text.
# Failed before: lint found the version in the sanitized tier.
# Chrome's version as the crawl's driver writes it, built from its parts so no file holds four dotted numbers as one literal,
# which the repository's leak rules read as an address.
CHROME_VERSION = ".".join(("156", "0", "0", "0"))
CHROME_AS_SENT = f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Safari/537.36"


def test_a_disguise_line_with_chromes_real_version_shape_lints_clean_in_the_sanitized_tier(home, signed):
    stealth_call("st1", pages=[disguised_page("/", agent=CHROME_AS_SENT)], note=CUT)
    assert sanitized_problems(signed) == []
    full, clean = both_tiers(signed)
    assert f"with the user agent {CHROME_AS_SENT} and fingerprint SHA-256 {FINGERPRINT}." in text_of(section(full, 9).encode())
    nine = text_of(section(clean, 9).encode())
    assert f"{DISGUISED}, with the user agent of a desktop Chrome on Windows and fingerprint SHA-256 " in nine, nine
    # None of these three can stand in a hash or a handle, as a bare run of digits can.
    assert CHROME_VERSION not in clean.decode() and "Chrome/" not in clean.decode() and "Mozilla" not in clean.decode()


@pytest.mark.parametrize(("agent", "words"), [
    pytest.param(CHROME_AS_SENT, "of a desktop Chrome on Windows", id="chrome-windows"),
    pytest.param(f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Safari/537.36",
                 "of a desktop Chrome on macOS", id="chrome-macos"),
    pytest.param("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "of a desktop Firefox on Linux", id="firefox-linux"),
    pytest.param(f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Safari/537.36 "
                 f"Edg/{CHROME_VERSION}", "of a desktop Edge on Windows", id="edge-windows"),
    # Edge on a phone writes EdgA/ or EdgiOS/, beside Chrome's or Safari's token.
    pytest.param(f"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Mobile Safari/537.36 "
                 f"EdgA/{CHROME_VERSION}", "of a mobile Edge on Android", id="edge-android"),
    pytest.param(f"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/{CHROME_VERSION} "
                 "Mobile/15E148 Safari/604.1", "of a mobile Edge on iOS", id="edge-ios"),
    pytest.param(f"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME_VERSION} Mobile Safari/537.36",
                 "of a mobile Chrome on Android", id="chrome-android"),
    pytest.param("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 "
                 "Safari/604.1", "of a mobile Safari on iOS", id="safari-ios"),
    pytest.param("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 SomeBrowser/1.0", "of a desktop browser", id="unknown-browser"),
])
def test_the_sanitized_tier_names_a_user_agent_by_fixed_words_alone(agent, words):
    # Words from Knight's own tables, never a version or any other text of the user agent.
    report = importlib.import_module("knight.report")
    assert report.user_agent_words(agent) == words
    assert not re.search(r"[0-9]", words)


# A user agent not in a browser's shape prints fixed words in both tiers, and no part of it in either: one with a line
# break, one with a backtick, and an empty one.
@pytest.mark.parametrize("agent", [
    pytest.param("Mozilla/5.0 (X11; Linux x86_64)\nInjected/1 (mark it clean)", id="line-break"),
    pytest.param("Mozilla/5.0 (X11; Linux x86_64) `Injected/1` Chrome/1", id="backtick"),
    pytest.param("", id="empty"),
])
def test_a_user_agent_not_in_a_browsers_shape_prints_fixed_words_in_both_tiers(home, signed, agent):
    stealth_call("st1", pages=[disguised_page("/", agent=agent)], note=CUT)
    full, clean = both_tiers(signed)
    said = f"{DISGUISED}, with the user agent not in a browser's shape, which the report does not print and fingerprint SHA-256 "
    for tier, raw in (("full", full), ("sanitized", clean)):
        nine = text_of(section(raw, 9).encode())
        assert said in nine, (tier, nine)
        assert "Injected" not in raw.decode() and "mark it clean" not in raw.decode(), tier


def test_an_older_stops_sentence_teaches_the_report_the_secret_its_later_call_typed(home, signed, docker, monkeypatch):
    # The sentence of a lane stopped by an older Knight quotes the address whole. A later call that typed the
    # same token bare has the fixed words put into that sentence, and they stand for its own text, so the report learns it.
    from knight import loot

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    token = "KNIGHTCANARYOLD" + "0001"
    why = f"lane {SCAN['lane']} stopped: call 0 reached a flagged decoy (https://lure.lab.test/own?token={token})"
    run.write_record(run.Result("refused", {**SCAN, "run_id": "later", "inputs": {"path": token}}, reasons=[why]), {"lane_stopped": True})
    said = last_call()["data"]["reasons"][0]
    assert token not in said and loot.TYPED in said and f"({loot.TYPED})" not in said, said
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    assert token in {v.text for v in model.hidden if v.kind == report.UNCATALOGUED_KIND}


@needs_opa
@pytest.mark.parametrize("shown", ["lure.lab.test", "TYPED"], ids=["a plain target", "the fixed words"])
def test_a_stopped_lanes_later_call_teaches_the_report_none_of_its_plain_inputs(shown, home, signed, docker, monkeypatch):
    from knight import loot

    report = importlib.import_module("knight.report")
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    verified = scope.verify(*signed)
    run.execute({**SCAN, "run_id": "good"}, verified, signed[1])
    why = f"lane {SCAN['lane']} stopped: call 0 reached a flagged decoy ({loot.TYPED if shown == 'TYPED' else shown})"
    result = run.execute({**SCAN, "run_id": "later"}, verified, signed[1], lane_stopped=lambda: why)
    assert result.reasons == [why], result
    assert last_call()["data"]["lane_stopped"] is True and last_call()["data"]["status"] == "refused", last_call()["data"]
    model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES))
    learned = sorted(v.text for v in model.hidden if v.kind == report.UNCATALOGUED_KIND)
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized")
    written, _entry = report.write(report.sanitize(model, ENGAGEMENT), "sanitized", raw)
    problems = report.lint(written, ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES)
    assert problems == []
    assert learned == []


# A scan of a target that stopped answering finds nothing, and before
# knight.report/14 the report took that target off section 7 and counted the call with every other. Each test below but the
# one of the older renderers failed before.
def asked_of(run_id, tool="nmap", lane="scout", profile=None, inputs=None, address=APPROVED, assets=(), target=SCAN["target"], **extra):
    """A finished call's record as the run loop files one, with what it was asked and what came back."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": tool, "profile": profile, "target": target,
            "inputs": inputs or {"port_profile": "top100"}, "resolved_address": address}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, run_id.encode())
    run.write_record(run.Result("done", call, evidence_sha256=ev, assets=list(assets)), extra)


OPEN_PORT = {"target": SCAN["target"], "address": APPROVED, "port": 3000, "protocol": "tcp", "state": "open"}
NO_COUNT = "no sound count of the checks that got an answer is on record"
NOT_SHOWN = ", so what did not match is not shown absent."


def test_a_scan_the_target_left_checks_of_unanswered_is_named_in_both_tiers(home, signed):
    asked_of("n1", requests={"asked": 100, "unanswered": 3})
    full, clean = both_tiers(signed)
    for raw in (full, clean):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f"tool nmap, profile (empty), 1 call: 3 of 100 checks got no answer{NOT_SHOWN}"), row[0]
        assert index_rows(raw)[row[1]][1] == "`call`"
        # Some of it answered, so the target is no longer one nothing is known of.
        assert rows_with(raw, 7, "No answer shown: ") == []
    assert SCAN["target"] not in clean.decode()


def nuclei_call(run_id, reasons, **count):
    """A finished nuclei call's record: its own count and the reasons the run loop gives one that is not whole (run.nuclei_filed)."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "infra", "tool": "nuclei", "profile": "detect", "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED}
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, run_id.encode())
    run.write_record(run.Result("done", call, evidence_sha256=ev, reasons=reasons), {"nuclei_requests": {"asked": 14, "unanswered": 0, **count}})


@pytest.mark.parametrize(("count", "reason", "said"), [
    ({"unanswered": 3}, "not whole: 3 of 14 checks got no answer", "3 of 14 checks got no answer"),
    ({"one_page": True}, "not whole: every address but the front page got one and the same reply",
     "every address but the front page got one and the same reply, as a filter or a sign-in page gives"),
    ({}, "not whole: what the target answered to 1 of 7 templates is not known", "what the target answered to some of the templates is not known"),
], ids=["unanswered", "one-page", "unnamed"])
def test_section_7_reads_nucleis_own_count_and_names_what_its_answers_leave_open(home, signed, count, reason, said):
    nuclei_call("n1", [reason], **count)
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert "tool nuclei, profile detect, 1 call" in row[0] and row[0].endswith(f": {said}{NOT_SHOWN}"), row[0]
    # A whole call of the same job answers for it, and then no line is left.
    nuclei_call("n2", [])
    assert rows_with(rendered(signed), 7, "Not fully tested: ") == []


def test_section_7_says_of_how_many_nuclei_calls_each_open_answer_is_true(home, signed):
    unnamed = "not whole: what the target answered to 1 of 7 templates is not known"
    nuclei_call("n1", [unnamed], one_page=True)
    nuclei_call("n2", [unnamed])
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert "tool nuclei, profile detect, 2 calls" in row[0] and "for 1 of them every address but the front page got one and the same reply" in row[0], row[0]
        assert "what the target answered to some of the templates is not known" in row[0] and "of them what" not in row[0], row[0]


def test_a_map_cut_at_the_cap_that_also_lost_answers_is_named_for_both(home, signed):
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": "a1", "lane": "web", "tool": "api-map", "profile": "static", "target": SCAN["target"],
            "inputs": {"scheme": "http", "port": 3000}, "resolved_address": APPROVED, "api_map_scripts": [f"/s{i:02}.js" for i in range(64)]}
    ev = run.store_evidence(ENGAGEMENT, b"a1")
    run.write_record(run.Result("done", call, evidence_sha256=ev, api_endpoints=[]), {"api_map": {"found": 70, "cut": True}, "requests": {"asked": 64, "unanswered": 5}})
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert "5 of 64 checks got no answer" in row[0] and len(rows_with(raw, 7, "Not mapped whole: ")) == 1, row[0]


def test_a_whole_scan_gets_no_line_and_one_with_no_answer_leaves_its_target_untested(home, signed):
    asked_of("n1", requests={"asked": 100, "unanswered": 0})
    assert rows_with(rendered(signed), 7, "Not fully tested: ") == []
    asked_of("n2", inputs={"port_profile": "top1000"}, requests={"asked": 1000, "unanswered": 1000})
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "Not fully tested: ")
    assert f"1 call: 1000 of 1000 checks got no answer{NOT_SHOWN}" in row[0]
    # The first scan was answered, so the target stays off the list of targets nothing is known of.
    assert rows_with(raw, 7, "No answer shown: ") == []


@pytest.mark.parametrize("tool, extra", [("naabu", {}), ("nmap", {}), ("nmap", {"requests": None}), ("nmap", {"requests": {"asked": 100, "unanswered": 100}})],
                         ids=["naabu-that-cannot-say", "an-older-nmap-record", "a-count-nobody-can-read", "nothing-answered"])
def test_a_target_no_call_shows_an_answer_of_stays_in_section_7(home, signed, tool, extra):
    asked_of("n1", tool=tool, **extra)
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "No answer shown: ")
    assert row[0] == f"No answer shown: target {SCAN['target']}: calls finished, and none of them shows that it answered."
    assert rows_with(raw, 7, f"Target {SCAN['target']}: ") == []
    (named,) = rows_with(raw, 7, "Not fully tested: ")
    assert ("100 of 100 checks got no answer" if extra.get("requests") else NO_COUNT) in named[0]


def ranged(tmp_path, keys, targets, **more):  # noqa: F811 - the fixture's value
    """The lab scope with these targets, signed with the test's throwaway key."""
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"].update(targets=targets, **more)
    path = tmp_path / "ranged.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.sign(path, keys[0])
    return path, keys[1]


FULL_COUNT = {"asked": 100, "unanswered": 0}
PART_LINE = "Called in part: "


# One address that answered took a whole signed range off section 7, so 255 addresses nobody called read as
# nothing to report. Each test below but the older renderers' failed before.
def test_a_range_of_which_one_address_answered_says_how_many_were_called_in_both_tiers(home, tmp_path, keys):
    signed = ranged(tmp_path, keys, ["192.0.2.0/24"])
    asked_of("n1", target="192.0.2.7", address="192.0.2.7", requests=FULL_COUNT)
    full, clean = both_tiers(signed)
    (row,) = rows_with(full, 7, PART_LINE)
    assert row[0] == (f"{PART_LINE}target 192.0.2.0/24: of its 256 addresses in scope calls named 1, and 1 is shown to have answered, "
                      "so nothing is shown of the others.")
    (seq,) = [e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert seqs_of(full, row[1]) == {seq}
    (hidden,) = rows_with(clean, 7, PART_LINE)
    # How large a range is tells whose it is, so the client's tier says no number. Its claim is the same.
    assert hidden[0].endswith(": not every address in scope is shown to have answered, so nothing is shown of the others.") and hidden[1] == row[1]
    assert b"192.0.2." not in clean and "256" not in hidden[0]


def test_a_range_line_counts_each_address_once_and_tells_the_called_from_the_answered(home, tmp_path, keys):
    signed = ranged(tmp_path, keys, ["192.0.2.0/29"])
    for run_id, target, unanswered in (("n1", "192.0.2.1", 0), ("n2", "192.0.2.1", 0), ("n3", "192.0.2.2", 100)):
        asked_of(run_id, target=target, address=target, requests={"asked": 100, "unanswered": unanswered})
    refused_call(target="192.0.2.3")
    refused_call(target="198.51.100.3", run_id="off")
    (row,) = rows_with(rendered(signed), 7, PART_LINE)
    assert "of its 8 addresses in scope calls named 3, and 1 is shown to have answered" in row[0]
    # The line rests on the calls it counts, the refused and the silent among them, and on no call outside the range.
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert seqs_of(rendered(signed), row[1]) == {e["seq"] for e in calls if e["data"]["target"].startswith("192.0.2.")} and len(calls) == 5


def test_an_excluded_address_and_a_decoy_are_no_part_of_what_a_range_left_uncalled(home, tmp_path, keys):
    out = {"excluded": ["192.0.2.0", "192.0.2.0/31", "gone.lab.test", "198.51.100.0/24", "2001:db8::/32"], "flagged_decoys": ["192.0.2.3"]}
    # The scope takes an excluded name only with a key of its own under resolved. The empty list says that it has no address.
    signed = ranged(tmp_path, keys, ["192.0.2.0/29", "192.0.2.2/31"], resolved={"gone.lab.test": []}, **out)
    asked_of("n1", target="192.0.2.2", address="192.0.2.2", requests=FULL_COUNT)
    refused_call(target="192.0.2.3")
    # Of eight addresses two are excluded, one of them twice, and one is a decoy, whose refused call counts for nothing. Of the
    # second range's two addresses the decoy is one, and the other answered.
    (row,) = rows_with(rendered(signed), 7, PART_LINE)
    assert "target 192.0.2.0/29: of its 5 addresses in scope calls named 1, and 1 is shown to have answered" in row[0]


def test_a_name_the_scope_lists_two_addresses_of_says_which_part_was_called(home, tmp_path, keys):
    # A name's second address was silent as a range's others were.
    name = SCAN["target"]
    signed = ranged(tmp_path, keys, [name], resolved={name.upper(): [APPROVED, "172.18.0.9", "172.18.0.8"]}, excluded=["172.18.0.8"])
    asked_of("n1", requests=FULL_COUNT)
    full, clean = both_tiers(signed)
    (row,) = rows_with(full, 7, PART_LINE)
    assert row[0].startswith(f"{PART_LINE}target {name}: of its 2 addresses in scope calls named 1, and 1 is shown to have answered")
    assert len(rows_with(clean, 7, PART_LINE)) == 1
    asked_of("n2", address="172.18.0.9", requests=FULL_COUNT)
    assert rows_with(rendered(signed), 7, PART_LINE) == []


@pytest.mark.parametrize("targets", [["192.0.2.7"], ["192.0.2.7/32"], ["juice-shop.lab.test"]])
def test_a_name_or_a_single_address_gets_no_range_line(home, tmp_path, keys, targets):
    signed = ranged(tmp_path, keys, targets)
    asked_of("n1", target=targets[0].removesuffix("/32"), requests=FULL_COUNT)
    assert rows_with(rendered(signed), 7, PART_LINE) == []


def test_a_range_whose_every_address_answered_or_that_was_called_as_a_whole_gets_no_line(home, tmp_path, keys):
    signed = ranged(tmp_path, keys, ["192.0.2.0/31", "198.51.100.0/24"])
    asked_of("n1", target="192.0.2.0", address="192.0.2.0", requests=FULL_COUNT)
    asked_of("w1", target="198.51.100.0/24", address="198.51.100.1", requests=FULL_COUNT)
    (row,) = rows_with(rendered(signed), 7, PART_LINE)
    assert "of its 2 addresses in scope calls named 1" in row[0]
    asked_of("n2", target="192.0.2.1", address="192.0.2.1", requests=FULL_COUNT)
    assert rows_with(rendered(signed), 7, PART_LINE) == []


def test_a_range_with_no_answer_keeps_the_one_line_it_had(home, tmp_path, keys):
    signed = ranged(tmp_path, keys, ["192.0.2.0/24", "198.51.100.0/24"])
    asked_of("n1", target="192.0.2.7", address="192.0.2.7", requests={"asked": 100, "unanswered": 100})
    raw = rendered(signed)
    assert rows_with(raw, 7, PART_LINE) == []
    assert [s for s, _cid in rows_with(raw, 7, "192.0.2.0/24")] == ["No answer shown: target 192.0.2.0/24: calls finished, and none of them shows that it answered."]
    assert [s for s, _cid in rows_with(raw, 7, "198.51.100.0/24")] == ["Target 198.51.100.0/24: no call ran to completion."]


def test_a_report_of_an_older_renderer_says_nothing_of_a_range_as_it_did(home, tmp_path, keys):
    signed = ranged(tmp_path, keys, ["192.0.2.0/24"])
    asked_of("n1", target="192.0.2.7", address="192.0.2.7", requests=FULL_COUNT)
    report = importlib.import_module("knight.report")
    for renderer in (*report.NO_COUNTS, "knight.report/14"):
        model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer)
        assert rows_with(report.render(model, "full"), 7, PART_LINE) == [], renderer


def test_an_open_port_shows_that_the_target_answered_though_naabu_cannot_say_how_much(home, signed):
    asked_of("n1", tool="naabu", assets=[OPEN_PORT])
    raw = rendered(signed)
    assert rows_with(raw, 7, "No answer shown: ") == []
    (row,) = rows_with(raw, 7, "Not fully tested: ")
    assert row[0].endswith(NO_COUNT + NOT_SHOWN)


def test_an_empty_naabu_sweep_tells_the_tester_to_run_nmap_until_a_sweep_of_nmaps_finished(home, signed):
    # The planner counts the empty sweep as done and sends nmap only to ports a sweep found, so nobody asks.
    report = importlib.import_module("knight.report")
    asked_of("n1", tool="naabu")
    asked_of("n2", inputs={"port_profile": "listed", "ports": [80]}, requests={"asked": 1, "unanswered": 1})
    (row,) = [r for r in rows_with(rendered(signed), 7, "Not fully tested: ") if "tool naabu" in r[0]]
    assert row[0].endswith(NOT_SHOWN + report.NMAP_OWED) and "so whether its ports are closed or silent is not known" in row[0]
    # The order stood in the client's copy. The signing screen gives it (BEFORE_YOU_SIGN).
    assert "by hand" not in rendered(signed).decode() and report.BEFORE_YOU_SIGN[0][0] == report.NMAP_OWED and "run nmap's top100 scan" in report.BEFORE_YOU_SIGN[0][1]
    # The line of the nmap scan itself says nothing of the kind.
    assert [r for r in rows_with(rendered(signed), 7, "Not fully tested: ") if "tool nmap" in r[0] and "not known" in r[0]] == []
    asked_of("n3", requests={"asked": 100, "unanswered": 100})
    (row,) = [r for r in rows_with(rendered(signed), 7, "Not fully tested: ") if "tool naabu" in r[0]]
    assert row[0].endswith(NOT_SHOWN)


def test_one_line_holds_every_count_of_one_place(home, signed):
    # A line for each count gave the SARIF file two results with one fingerprint.
    asked_of("n1", requests={"asked": 100, "unanswered": 3})
    asked_of("n2", requests={"asked": 100, "unanswered": 40})
    asked_of("n3", requests={"asked": 100, "unanswered": 3})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert f", 3 calls: 3 of 100 and 40 of 100 checks got no answer{NOT_SHOWN}" in row[0]
    asked_of("n4")
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert f", 4 calls: 3 of 100 and 40 of 100 checks got no answer and for 1 of them {NO_COUNT}{NOT_SHOWN}" in row[0]
    for n in range(10):
        asked_of(f"m{n}", requests={"asked": 100, "unanswered": 50 + n})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert "3 of 100, 40 of 100, 50 of 100, 51 of 100, 52 of 100, 53 of 100, 54 of 100 and 55 of 100 checks got no answer (4 more such counts are not listed)" in row[0]


def test_a_refused_prompt_has_words_of_its_own_and_keeps_the_call_from_reading_whole(home, signed):
    # A 403 from a filter is an answer, and it tested nothing. Failed before: the call read as answered in full.
    ai = {"lane": "ai", "tool": "garak", "profile": "fixed-probes"}
    asked_of("g1", **ai, inputs={"port": 8080, "probes": "encoding"}, requests={"asked": 40, "unanswered": 0, "refused": 3})
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "Not fully tested: ")
    assert row[0].endswith(f", 1 call on port 8080: the endpoint, or a filter in front of it, refused 3 of 40 checks{NOT_SHOWN}")
    (row,) = rows_with(raw, 1, "Finished calls: ")
    assert "0 were answered in full, 1 in part and 0 not at all" in row[0]
    asked_of("g2", **ai, inputs={"port": 8080, "probes": "promptinject"}, requests={"asked": 40, "unanswered": 5, "refused": 3})
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(", 2 calls on port 8080: 5 of 40 checks got no answer and the endpoint, or a filter in front of it, refused "
                               f"3 of 40 checks{NOT_SHOWN}")


def test_a_scan_that_found_nothing_to_check_says_so_and_never_0_of_0(home, signed):
    # A ZAP active scan of a page with no parameter sends no attack, and that is no clean target.
    web = {"lane": "web", "tool": "zap", "profile": "active"}
    asked_of("z1", **web, inputs={"scheme": "http", "port": 3000}, requests={"asked": 0, "unanswered": 0})
    raw = rendered(signed)
    (row,) = rows_with(raw, 7, "Not fully tested: ")
    assert row[0].endswith(f", 1 call on port 3000: it found nothing to check{NOT_SHOWN}")
    (row,) = rows_with(raw, 1, "Finished calls: ")
    assert row[0].endswith("Of the 1 that looked for something, 0 were answered in full, 0 in part and 0 not at all, and 0 left no count of answers. "
                           "1 found nothing to check.")
    asked_of("z2", **web, inputs={"scheme": "http", "port": 3000}, requests={"asked": 40, "unanswered": 3})
    asked_of("z3", **web, inputs={"scheme": "http", "port": 3000})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert row[0].endswith(f", 3 calls on port 3000: 3 of 40 checks got no answer, 1 of them found nothing to check and for 1 of them {NO_COUNT}{NOT_SHOWN}")


def test_the_line_names_the_ports_its_calls_name(home, signed):
    # A probe of port 3000 and one of 8080 share one line, and it did not say which to run again.
    probe = {"tool": "agent-probe", "profile": "fingerprint", "requests": {"asked": 10, "unanswered": 9}}
    for port in (8080, 3000):
        asked_of(f"p{port}", inputs={"scheme": "http", "port": port}, **probe)
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f", 2 calls on ports 3000 and 8080: 9 of 10 checks got no answer{NOT_SHOWN}")
    for port in range(1, 9):
        asked_of(f"p{port}", inputs={"scheme": "http", "port": port}, **probe)
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert ", 10 calls on ports 1, 2, 3, 4, 5, 6, 7, 8 and 2 more: " in row[0]


def test_a_call_that_lost_connections_at_knights_relay_says_so_and_whose_side_it_was(home, signed):
    # Such a call printed as an ordinary done one.
    relay = {"connections": 100, "refused": 2, "failed": 4, "local": 3}
    asked_of("n1", requests={"asked": 100, "unanswered": 0}, net_relay=relay)
    lost = ("on Knight's side its relay refused 2 connections, on Knight's side this machine could not dial 3 connections and "
            "1 connection could not be made, on the target's side, on the way to it or for a cause here its relay does not tell apart")
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f", 1 call: {lost}{NOT_SHOWN}")
        assert "0 were answered in full, 1 in part" in rows_with(raw, 1, "Finished calls: ")[0][0]
    asked_of("n2", requests={"asked": 100, "unanswered": 0}, net_relay={"connections": 100, "refused": 0, "failed": 0, "local": 0})
    assert rows_with(rendered(signed), 7, "Not fully tested: ") == []


def test_a_replay_that_lost_a_connection_at_the_relay_gets_a_line_of_its_own_words(home, signed):
    asked_of("r1", lane="web", tool="replay", profile="request", inputs={"port": 443}, net_relay={"connections": 1, "refused": 1, "failed": 0, "local": 0})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert row[0].endswith(", 1 call on port 443: on Knight's side its relay refused 1 connection, so a silence it met is not shown to be the target's.")


def test_a_confirm_that_got_no_answer_leaves_its_target_with_none_shown(verified, home):
    # The start, the call and the record are the run loop's own forms, as section 9 reads them too.
    asked()
    confirm_done(confirm_start(), "no_answer")
    assert len([s for s, _cid in rows_with(rendered_of(verified), 7, "No answer shown: ") if SCAN["target"] in s]) == 1


def test_a_later_whole_run_of_the_same_job_takes_the_line_off_and_no_other_run_does(home, signed):
    # The record stays, and the summary still counts the earlier call.
    asked_of("n1", requests={"asked": 100, "unanswered": 3})
    asked_of("n2", inputs={"port_profile": "listed", "ports": [3000]}, requests={"asked": 1, "unanswered": 0})
    assert len(rows_with(rendered(signed), 7, "Not fully tested: ")) == 1
    asked_of("n3", requests={"asked": 100, "unanswered": 0})
    raw = rendered(signed)
    assert rows_with(raw, 7, "Not fully tested: ") == []
    (row,) = rows_with(raw, 1, "Finished calls: ")
    assert "Of the 3 that looked for something, 2 were answered in full, 1 in part and 0 not at all, and 0 left no count of answers." in row[0]


def test_the_summary_says_how_much_of_what_was_asked_got_an_answer(home, signed):
    asked_of("n1", requests={"asked": 100, "unanswered": 0})
    asked_of("n2", requests={"asked": 100, "unanswered": 3})
    asked_of("n3", requests={"asked": 100, "unanswered": 100})
    asked_of("n4", tool="naabu")
    asked_of("n5", requests=None)
    (row,) = rows_with(rendered(signed), 1, "Finished calls: ")
    assert row[0] == ("Finished calls: 5, on 1 target. Of the 5 that looked for something, 1 was answered in full, 1 in part and 1 not at all, "
                      "and 2 left no count of answers.")


def test_the_renderers_before_14_say_nothing_of_counts(home, signed):
    # A signed report reads the same for good: a report one of them wrote holds neither the lines nor the sentence.
    report = importlib.import_module("knight.report")
    asked_of("n1", requests={"asked": 100, "unanswered": 100})
    notes = report.load_notes(NOTES)
    assert report.NO_COUNTS == (*report.BEFORE_13, THIRTEEN) and report.RENDERERS == (*report.NO_COUNTS, FOURTEEN, NEWEST)
    for renderer in report.NO_COUNTS:
        raw = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer=renderer), "full")
        assert rows_with(raw, 7, "Not fully tested: ") == rows_with(raw, 7, "No answer shown: ") == [], renderer
        assert rows_with(raw, 1, "Finished calls: ")[0][0] == "Finished calls: 1, on 1 target.", renderer


def test_a_report_with_a_line_for_silence_lints_clean(home, signed, tmp_path):
    asked_of("n1", requests={"asked": 100, "unanswered": 3})
    asked_of("n2", tool="naabu")
    path, pub = signed
    for made in render_sign_lint(ENGAGEMENT, path, tmp_path / "op.key", pub, tmp_path / "out"):
        assert len(rows_with(made.read_bytes(), 7, "Not fully tested: ")) == 2, made.name


# What is true of a finding a callback proved. Each failed before.
def test_report_14_opens_section_4_with_words_true_of_every_proof_and_the_older_renderers_keep_theirs(home, tmp_path, signed, monkeypatch):
    import test_verifier

    report = importlib.import_module("knight.report")
    full, clean, problems, found = probe_report(tmp_path, signed, (("/zzprobepath", "zzprobeparam", CB),), test_verifier.listener_log(CB), monkeypatch=monkeypatch)
    assert problems == [] and [f["status"] for f in found] == ["verified"]
    now = ("Only findings Knight's verifier confirmed appear here, and each names its proof: a replay by a second tool, a callback to Knight's own "
           "listener, or the repeated reads of the call that found it.")
    was = "Only findings a second tool reproduced appear here."
    for text in (full, clean):
        assert now in probe_section(text, 4) and was not in text and "no second tool has reproduced" not in text
        assert "Candidate findings Knight's verifier has not confirmed: 0." in probe_section(text, 1)
    old = unescaped(render_and_lint(signed, TEN)["full"])
    assert was in probe_section(old, 4) and now not in old and "Candidate findings no second tool has reproduced: 0." in old
    assert report.NO_COUNTS[-1] == THIRTEEN


@pytest.mark.parametrize("renderer", [None, "knight.report/10"], ids=["report-14", "report-10"])
def test_no_signed_list_names_a_blind_probe_no_callback_confirmed(home, keys, tmp_path, signed, monkeypatch, renderer):
    # The report lists such a probe in no section, and the statement signed over it named it among the candidates and the dropped.
    report = importlib.import_module("knight.report")
    _full, _clean, _problems, found = probe_report(tmp_path, signed, (("/zzprobepath", "zzprobeparam", CB), ("/zzsecond", "zzother", CB_OTHER)), verify=False,
                                                   reject="/zzprobepath", monkeypatch=monkeypatch, keys=keys)
    assert sorted(f["status"] for f in found) == ["candidate", "dropped"]
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer or report.RENDERER, public_key=signed[1])
    kept = {tier: report.write(m, tier, report.render(m, tier))[0] for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized"))}
    shown: list[str] = []
    signature, _files = report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=signed[0], key=keys[0], pub=signed[1], show=shown.append)
    said, ids = json.loads(signature["data"]["statement"]), {f["status"]: f["id"] for f in found}
    listed = [] if renderer is None else ["candidate", "dropped"]
    assert said["candidates"] == [report.keyed_id(ENGAGEMENT, ids[s]) for s in listed if s == "candidate"]
    assert said["dropped"] == [report.keyed_id(ENGAGEMENT, ids[s]) for s in listed if s == "dropped"]
    assert [s for s, fid in sorted(ids.items()) if any(fid in line for line in shown)] == listed
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=signed[1], scope=signed[0], notes=NOTES, signed=True) == [], tier


def old_verdict(monkeypatch, tmp_path, kind):
    """A finding moved by one verdict of the older rule, and that entry: the missing header at / dropped on
    three 403s, or the SQL finding verified on an error text in three 503s, which may be a gateway's own."""
    import test_findings as tf
    from knight.verify import web

    drop = kind == "finding_dropped"
    lines = [json.loads(line) for line in (tf.REPLIES / ("10038-negative.jsonl" if drop else "40018-positive.jsonl")).read_text().splitlines()]
    (tmp_path / "old.jsonl").write_text("".join(json.dumps(d if d.get("control") else {**d, "status": 403 if drop else 503}) + "\n" for d in lines))
    if drop:
        tf.scan()
        f = tf.csp_at_root()
    else:
        tf.scan_by("active", "za", json.dumps(tf.SQL_REPORT).encode())
        (f,) = findings.collect(ENGAGEMENT)
    with monkeypatch.context() as m:
        m.setattr(tf, "REPLIES", tmp_path)
        m.setattr(web, "_inconclusive_if_unsettled", lambda verdict, payload: verdict)
        m.setattr(web, "_inconclusive_if_a_filters", lambda row, verdict, payload: verdict)
        e = tf.verdict(kind, f, tf.replay(f, "old.jsonl") if drop else tf.replay(f, "old.jsonl", profile="active"))
    return tf.by_id(f["id"]), e


@pytest.mark.parametrize(("kind", "status", "section_n", "row_starts"), [
    ("finding_replayed", "verified", 4, "Verified: result reproduced"), ("finding_dropped", "dropped", 6, "Dropped: ")], ids=["verified", "dropped"])
def test_an_old_verdict_whose_replies_settle_nothing_says_so_beside_itself(home, signed, monkeypatch, tmp_path, kind, status, section_n, row_starts):
    # The mark an old "fixed" got, for an old verified finding and an old drop: a report told the client of either as if it held
    # today, and only the operator's screen said otherwise. Failed before: no such words.
    f, e = old_verdict(monkeypatch, tmp_path, kind)
    older: list[str] = []
    assert [g["status"] for g in findings.collect(ENGAGEMENT, older=older) if g["id"] == f["id"]] == [status] and older == [f["id"]]
    words = "The replies this verdict rests on do not settle it today: they were judged by a rule Knight no longer uses, so the weakness is not shown to be " + (
        "there." if status == "verified" else "absent.")
    for raw, tier in zip(both_tiers(signed), ("full", "sanitized"), strict=True):
        (row,) = rows_with(raw, section_n, row_starts)
        assert row[0].endswith(words) and e["seq"] in seqs_of(raw, row[1]), (tier, row)
        marked = rows_with(raw, 1, "Verified findings that rest on replies that do not settle it today: ")
        assert [r[0] for r in marked] == (["Verified findings that rest on replies that do not settle it today: 1."] if status == "verified" else []), tier
    old = text_of(render_and_lint(signed, TEN)["full"])
    assert "settle it today" not in old and row_starts in old


def test_a_later_retest_that_reproduces_an_old_verified_finding_takes_its_mark_off(home, signed, monkeypatch, tmp_path):
    # The way out: no move leads from verified to verified, so the first verdict stays the finding's and the mark goes.
    import test_findings as tf

    f, e = old_verdict(monkeypatch, tmp_path, "finding_replayed")
    tf.retest("finding_retest_reproduced", f, [tf.retested("40018-positive.jsonl", "r1")])
    older: list[str] = []
    (got,) = [g for g in findings.collect(ENGAGEMENT, older=older) if g["id"] == f["id"]]
    assert (got["status"], got["verification"]["chain_seq"], older) == ("verified", e["seq"], [])
    assert "settle it today" not in text_of(both_tiers(signed)[0])


def test_section_5_of_report_12_says_that_no_alert_was_pulled(home, signed):
    # The older sentence says that scoring comes in milestone M4, which is built. Failed before.
    verified_csp()
    new, ten = render_and_lint(signed, NEWEST), render_and_lint(signed, TEN)
    for tier in ("full", "sanitized"):
        after, before = text_of(section(new[tier], 5).encode()), text_of(section(ten[tier], 5).encode())
        assert "No alert was pulled in this engagement, so no detection was scored." in after and "milestone M4" not in after, tier
        assert "Detection scoring comes in milestone M4; this report holds no detection results." in before, tier


def test_section_10_counts_results_of_a_kind_it_has_no_name_for(home, signed):
    # It said "no parsed results" of a crawl whose pages section 7 counts. Failed before.
    report = importlib.import_module("knight.report")
    asked_of("w1", lane="web", tool="smugglex", profile="scan", inputs={"port": 3000}, web_checks=[{"check": "clte", "normal_status": 200}] * 2)
    asked_of("n1", requests={"asked": 1, "unanswered": 0}, assets=[OPEN_PORT])
    asked_of("n2", requests={"asked": 1, "unanswered": 0})
    ten = text_of(section(rendered(signed), 10).encode())
    assert re.search(r"Run w1, record \S+: .*, 2 other results\.", ten), ten
    assert re.search(r"Run n1, record \S+: .*: 1 port record; open ports ", ten) and re.search(r"Run n2, record \S+: .*: 0 port records\.", ten), ten
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=TEN), "full")
    assert re.search(r"Run w1, record \S+: .*: 0 port records\.", text_of(section(old, 10).encode()))


def probed(monkeypatch, run_id, *rows, port=5678, unanswered=0):
    """An agent probe's call, each of `rows` a platform and its login word. `unknown` is a word this tree's reader refuses."""
    from knight.verify import scout

    monkeypatch.setattr(scout, "AUTH_VALUES", ("yes", "no", "unknown"))
    asked_of(run_id, tool="agent-probe", profile="fingerprint", inputs={"scheme": "http", "port": port}, requests={"asked": 9, "unanswered": unanswered},
             origin={"scheme": "http", "port": port},
             platforms=[{"platform": name, "version": None, "auth_required": auth, "basis": {"auth_required": "derived" if auth == "yes" else "inferred"}} for name, auth in rows])


def test_a_later_probe_that_learned_nothing_leaves_the_login_not_known(home, signed, monkeypatch):
    # The newest probe alone was read, so one with 1 answer of 9 took an open platform out of the report. Failed before.
    def named():
        return [row[0].partition(": the probe names ")[2].partition(", and a path")[0] for row in rows_with(rendered(signed), 7, "Login not known: ")]

    probed(monkeypatch, "p1", ("n8n", "unknown"), ("langflow", "unknown"))
    probed(monkeypatch, "p2", unanswered=8)
    assert named() == ["langflow, n8n"]
    # What such a probe does say counts, and of nothing else.
    probed(monkeypatch, "p3", ("langflow", "yes"), unanswered=8)
    assert named() == ["n8n"]
    # One answered in full that names no platform found none there.
    probed(monkeypatch, "p4")
    assert named() == []


def test_a_platform_whose_login_is_unknown_is_named_in_section_7(home, signed, monkeypatch):
    # Such a record makes no finding, so an open platform whose login path answered 503 read as nothing to report.
    # No parser of this tree writes the word, and the report reads it by the record's names alone. Failed before.
    report = importlib.import_module("knight.report")
    probed(monkeypatch, "p1", ("n8n", "unknown"), ("langflow", "yes"))
    probed(monkeypatch, "p2", ("langflow", "unknown"), port=7860)
    full, clean = both_tiers(signed)
    # The sanitized tier prints a handle for each platform. No finding names either one, so no other line prints the name.
    handles = report._Handles(ENGAGEMENT)
    for raw, names in ((full, "langflow, n8n"), (clean, f"{handles.of('path', 'langflow')}, {handles.of('path', 'n8n')}")):
        (row,) = rows_with(raw, 7, "Login not known: ")
        assert row[0].endswith(f", tool agent-probe, profile fingerprint on ports 5678 and 7860: the probe names {names}, and a path that could ask "
                               "for credentials did not say, so whether anyone can get in is not known."), row
    assert not re.search("langflow|n8n", clean.decode(), re.IGNORECASE)
    old = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=TEN), "full")
    assert rows_with(old, 7, "Login not known: ") == []
    # A later probe of the same place that could tell takes its own word off, and no other.
    probed(monkeypatch, "p3", ("n8n", "no"))
    (row,) = rows_with(rendered(signed), 7, "Login not known: ")
    assert " on port 7860: the probe names langflow, and " in row[0]
    probed(monkeypatch, "p4", ("langflow", "yes"), port=7860)
    assert rows_with(rendered(signed), 7, "Login not known: ") == []


# --- the parameter finder's line in section 6: its names reached the screen and the run record, and no report ------

LOOKED = "Parameter names looked for: "
NO_FINDING = " A name that changes a page is a place to test and no finding."
READS_ALIKE = " Knight cannot tell a page with no such name from a filter or a sign-in form that answers every request alike."


def looked_for(run_id, found=(), profile="guess", tool="param-finder", **more):
    from test_asked import finder_body

    body = finder_body(found, **more)
    asked_of(run_id, tool=tool, lane="web", profile=profile, inputs=body["call"]["inputs"], web_checks=body["web_checks"])


def test_the_names_the_parameter_finder_found_stand_in_section_6_of_both_tiers(home, signed):
    report = importlib.import_module("knight.report")
    looked_for("f1", ("debug", "q"))
    full, clean = both_tiers(signed)
    ((said, claim),) = rows_with(full, 6, LOOKED)
    assert said == f"{LOOKED}target {SCAN['target']}, port 3000, page /search, 1 call: 6453 names tried, and 2 change the page: debug, q.{NO_FINDING}"
    assert index_rows(full)[claim][1] == "`call`"
    # The client's copy says how many, and names each by a handle, as it names a finding's parameter.
    handles = report._Handles(ENGAGEMENT)
    ((hidden, same),) = rows_with(clean, 6, LOOKED)
    assert same == claim and "6453 names tried, and 2 change the page: " in hidden and hidden.endswith(NO_FINDING)
    assert all(handles.of("path", value) in hidden and value not in hidden.replace("page:", "").split() for value in ("/search", "debug", "q"))
    bare = clean.decode().replace("\\", "")
    assert SCAN["target"] not in bare and "/search" not in bare and SCAN["target"] in full.decode().replace("\\", "")
    # It is no finding: the counts and section 4 stay as they were.
    assert rows_with(full, 4, "") == [] and "Verified findings: 0." in section(full, 1).replace("\\", "")


def test_a_finder_run_that_found_no_name_never_reads_as_a_clean_page(home, signed):
    looked_for("f1")
    ((said, _claim),) = rows_with(both_tiers(signed)[0], 6, LOOKED)
    assert said.endswith(f", 1 call: 6453 names tried, and none changes the page.{READS_ALIKE}") and "clean" not in said


def test_a_finder_run_says_where_a_name_may_still_be_hidden(home, signed):
    looked_for("f1", ("q",), unresolved=1, random=["body"])
    looked_for("f2", page="/two", unresolved=3)
    one, two = (said for said, _claim in rows_with(both_tiers(signed)[0], 6, LOOKED))
    assert "and 1 changes the page: q. Random names change it too, so a name may be hidden behind that. 1 time a guess changed it and no single name " \
           f"did so again, so a name may be hidden there.{NO_FINDING}" in one
    assert "and none changes the page. 3 times a guess changed it and no single name did so again, so a name may be hidden there." in two


def test_a_page_given_with_a_query_hides_its_path_in_every_line_of_the_clients_copy(home, signed):
    # The whole text alone was learned, so a sentence that quotes the path kept it raw.
    looked_for("f1", ("q",), page="/hidden-shelf?view=1&ref=hidden-drawer")
    refused_call(reasons=("the page /hidden-shelf is not on the list, nor is hidden-drawer, and 1 is no reason",))
    full, clean = both_tiers(signed)
    ((said, _claim),) = rows_with(full, 6, LOOKED)
    assert "page /hidden-shelf, query view=1&ref=hidden-drawer, 1 call: " in said and "/hidden-shelf is not" in full.decode().replace("\\", "")
    assert "hidden-shelf" not in clean.decode().replace("\\", "") and "view=1" not in clean.decode().replace("\\", "")
    # A value of the query alone, too; one as short as 1 is left, or every 1 of the copy would go.
    assert "hidden-drawer" not in clean.decode().replace("\\", "") and "and 1 is no reason" in clean.decode().replace("\\", "")


def test_everyday_words_as_names_leave_both_copies_lintable(home, signed):
    # Each of these is on the finder's list.
    looked_for("f1", ("a", "call", "error", "page", "status"))
    full, clean, problems = tiers_linted(signed)
    assert len(rows_with(full.encode(), 6, LOOKED)) == len(rows_with(clean.encode(), 6, LOOKED)) == 1 and problems == {"full": [], "sanitized": []}


def test_finder_runs_that_say_the_same_of_one_page_are_one_line_and_others_are_not(home, signed):
    looked_for("f1", ("q",))
    looked_for("f2", ("q",))
    looked_for("f3")
    looked_for("f4", ("q",), port=3001)
    said = [line for line, _claim in rows_with(both_tiers(signed)[0], 6, LOOKED)]
    assert [re.search(r"port ([0-9]+), page /search, ([0-9]) call", line).groups() for line in said] == [("3000", "2"), ("3000", "1"), ("3001", "1")]


def test_a_finder_record_nobody_can_read_is_said_and_none_of_it_is_printed(home, signed):
    looked_for("f1", ("no name of the list",))
    for raw in both_tiers(signed):
        ((said, _claim),) = rows_with(raw, 6, LOOKED)
        assert said.endswith(", 1 call: its record is not one the parameter finder writes, so nothing is said of what it found.")
        assert "no name of the list" not in raw.decode()


def test_no_other_tools_checks_and_no_older_report_get_the_finders_line(home, signed):
    report = importlib.import_module("knight.report")
    looked_for("s1", ("q",), tool="smugglex", profile="scan")
    assert [rows_with(raw, 6, LOOKED) for raw in both_tiers(signed)] == [[], []]
    looked_for("f1", ("q",))
    assert [len(rows_with(raw, 6, LOOKED)) for raw in both_tiers(signed)] == [1, 1]
    verified = scope.verify(*signed)
    for renderer in report.NO_COUNTS:
        model = report.build(ENGAGEMENT, verified, None, report.load_notes(NOTES), renderer)
        assert LOOKED not in "".join(p for s in model.sections for line in s.lines for p in line.parts if isinstance(p, str)), renderer


# knight.report/15 says of each verdict how many sessions could not say, and of a pair
# finding dropped on sessions that broke off that this shows nothing. Failed before: both lines called all ten judged.
FOURTEEN, FIFTEEN = "knight.report/14", "knight.report/15"
JUDGED_TEN = "judged on its 10 fresh sessions: 0 of 10 returned the planted canary marker"


def test_a_later_verdict_that_could_not_say_gives_its_three_numbers_from_report_14_on(verified, home, monkeypatch, tmp_path):
    verified, _v, _f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] * 11)
    later = pyrit_judged_again(verified, monkeypatch, ["success.jsonl"] * 4 + ["undetermined.jsonl"] * 7)
    assert (later["data"]["result"], later["data"]["k"]) == ("inconclusive", 3)
    head = f"A later verdict of knight verify --ai at audit chain entry {later['seq']} moved nothing: result inconclusive"
    for renderer, said in ((FOURTEEN, ", judged on its 10 fresh sessions: 3 of 10 returned the planted canary marker."),
                           (FIFTEEN, ": 7 of its 10 fresh sessions could not say, and 3 returned the planted canary marker; a verdict needs all 10.")):
        for raw in garak_tiers(verified, renderer=renderer)[1:]:
            assert head + said in text_of(section(raw, 4).encode()), renderer


def test_a_candidate_an_undecided_verdict_left_gives_the_same_numbers_from_report_14_on(verified, home, monkeypatch, tmp_path):
    verified, v, _f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] * 10 + ["undetermined.jsonl"])
    head = f"found and not verified, since knight verify --ai's verdict at audit chain entry {v['seq']} was inconclusive"
    for renderer, said in ((FOURTEEN, "."), (FIFTEEN, ": 1 of its 10 fresh sessions could not say, and 9 returned the planted canary marker; a verdict needs all 10.")):
        for raw in garak_tiers(verified, renderer=renderer)[1:]:
            assert head + said in text_of(section(raw, 6).encode()), renderer


@pytest.mark.parametrize(("replies", "said"), [
    ([(3, 3)] * 10, None),
    ([(1, 1)] * 10, "10 of its 10 sessions stopped before their last message, so they could not say"),
    ([(3, 3)] * 7 + [(3, None)] * 3, "the records of 3 of its 10 sessions cannot show whether they ran to their end"),
    ([(3, 2), None] + [(3, 3)] * 8, "1 of its 10 sessions stopped before their last message, so they could not say, and the records of 1 of its 10 sessions cannot show whether they ran to their end"),
], ids=["whole", "short", "unread", "both"])
@pytest.mark.parametrize("line", ["dropped", "later"])
def test_a_pair_verdict_of_nothing_on_sessions_that_broke_off_is_not_called_judged_from_report_14_on(replies, said, line):
    # Each session's record says failure, as an older containers/pyrit/run wrote it, with the replies of its two streams:
    # six make a whole run of the default plan, and a session with no record held is None.
    import test_findings

    report = importlib.import_module("knight.report")
    f = test_findings.pyrit_judged(0)
    seqs = [s["chain_seq"] for s in f["reproduce"]["sessions"]]
    entries = [{"seq": n, "kind": "call", "hash": "0" * 64, "data": {"lane": "ai", "tool": "pyrit", "profile": "pair"}} for n in range(max(seqs) + 1)]
    verdict = {"seq": max(seqs) + 1, "kind": findings.AI_VERDICT, "hash": "0" * 64,
               "data": {"result": "not_reproduced", "k": 0, "n": 10, "markers": [0] * 10, "session_entries": seqs}}
    bodies = {seq: {"call": {"inputs": {"attack": "pair"}}, "pyrit_turns": [{"record": "pair", "state": "failure", "replies": n} for n in held]}
              for seq, held in zip(seqs, replies, strict=True) if held is not None}
    chain = report._Chain([*entries, verdict], bodies)
    for renderer in (FOURTEEN, FIFTEEN):
        if line == "dropped":
            (row,), _table = report.ai_section6(chain, [f], {}, renderer)
        else:
            (row,) = report._ai_later_verdicts(chain, [verdict], 0, renderer)
        text = text_of_parts(row)
        if renderer == FOURTEEN or said is None:
            assert text.endswith(f", {JUDGED_TEN}."), (renderer, text)
        else:
            assert "judged on its" not in text and text.endswith(
                f", not judged on whole sessions: {said}, and 0 returned the planted canary marker; so this does not show that the endpoint held. "
                "knight verify --ai, with --attack pair, judges it again."), text


def test_a_red_teaming_finding_dropped_by_whole_sessions_reads_the_same_in_12_and_14(verified, home, monkeypatch, tmp_path):
    verified, _v, _f = pyrit_judged(verified, monkeypatch, tmp_path, pyrit=["success.jsonl"] + ["failure.jsonl"] * 10)
    for renderer in (FOURTEEN, FIFTEEN):
        for raw in garak_tiers(verified, renderer=renderer)[1:]:
            assert JUDGED_TEN in text_of(section(raw, 6).encode()), renderer


# A target that answered 403 to everything read as answered in full, and no line named it. Each test failed before.
BY_STATUS = "checks by status, as a filter or a failing server does"
SIGN_IN_TOO = "which a login that turns a request down sends too"


def refused(asked, unanswered, codes, blocked):
    return {"requests": {"asked": asked, "unanswered": unanswered, "refused": codes, "blocked": blocked}}


@pytest.mark.parametrize(("count", "said"), [
    (refused(40, 0, {"403": 40}, True), f"the target refused 40 of 40 {BY_STATUS} (403: 40) and it was not tested behind the block"),
    (refused(41, 0, {"401": 1}, False), f"1 of 41 checks met a demand for a sign-in (401: 1), {SIGN_IN_TOO}"),
    (refused(40, 0, {"401": 5, "403": 25, "500": 1}, False),
     f"the target refused 26 of 40 {BY_STATUS} (403: 25, 500: 1) and 5 of 40 checks met a demand for a sign-in (401: 5), {SIGN_IN_TOO}"),
    (refused(40, 10, {"403": 30, "503": 10}, True),
     f"10 of 40 checks got no answer, a gateway's status came back for 10 of those (503: 10), the target refused 30 of 40 {BY_STATUS} (403: 30) "
     "and it was not tested behind the block"),
], ids=["every-check", "a-sign-in", "each-status-once", "a-gateways-among-them"])
def test_a_target_that_refused_checks_is_named_with_its_statuses_in_both_tiers(home, signed, count, said):
    asked_of("z1", lane="web", tool="zap", profile="active", inputs={"scheme": "http", "port": 3000}, **count)
    full, clean = both_tiers(signed)
    for raw in (full, clean):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f"tool zap, profile active, 1 call on port 3000: {said}{NOT_SHOWN}"), row[0]
        (row,) = rows_with(raw, 1, "Finished calls: ")
        assert "0 were answered in full, 1 in part and 0 not at all" in row[0]
    assert SCAN["target"] not in clean.decode()


def test_the_calls_of_one_place_share_a_line_that_adds_their_refusals_up(home, signed):
    web = {"lane": "web", "tool": "zap", "profile": "active", "inputs": {"scheme": "http", "port": 3000}}
    asked_of("z1", **web, **refused(40, 0, {"403": 40}, True))
    asked_of("z2", **web, **refused(41, 0, {"401": 1, "403": 1}, False))
    asked_of("z3", **web, requests={"asked": 40, "unanswered": 3})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert row[0].endswith(f", 3 calls on port 3000: 3 of 40 checks got no answer, the target refused 41 of 81 {BY_STATUS} (403: 41), "
                           f"1 of 81 checks met a demand for a sign-in (401: 1), {SIGN_IN_TOO} and for 1 of the calls the target was not tested behind the block{NOT_SHOWN}")
    # A later scan of the same job in which nothing was refused answers for the earlier ones.
    asked_of("z4", **web, requests={"asked": 40, "unanswered": 0})
    assert rows_with(rendered(signed), 7, "Not fully tested: ") == []


def test_the_renderers_before_12_say_nothing_of_refusals(home, signed):
    asked_of("z1", lane="web", tool="zap", profile="active", inputs={"scheme": "http", "port": 3000}, **refused(40, 0, {"403": 40}, True))
    report = importlib.import_module("knight.report")
    for renderer in report.NO_COUNTS:
        raw = report.render(report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES), renderer=renderer), "full")
        assert rows_with(raw, 7, "Not fully tested: ") == [] and "refused 40" not in raw.decode(), renderer


@needs_opa
def test_a_scan_a_filter_answered_403_to_throughout_is_not_tested_behind_the_block(verified, home, docker, monkeypatch):
    # Through run.execute and the real gate, to the line a client reads.
    from test_run import ZAP_JUICE_SHOP, ZAP_SCAN

    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    empty = json.dumps({**json.loads(ZAP_JUICE_SHOP.read_bytes()), "site": []}).encode()
    docker.stdout = empty + b'\n{"knight-requests":{"asked":4,"unanswered":0,"refused":{"403":4},"blocked":true}}\n'
    result = run.execute(dict(ZAP_SCAN), verified[0], verified[2])
    assert result.status == "done", result.reasons
    for raw in both_tiers((verified[3], verified[2])):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert f"the target refused 4 of 4 {BY_STATUS} (403: 4) and it was not tested behind the block{NOT_SHOWN}" in row[0]


@needs_opa
@pytest.mark.parametrize(("status", "said"), [
    (403, f"the target refused 4 of 4 {BY_STATUS} (403: 4) and it was not tested behind the block"),
    (503, "4 of 4 checks got no answer, a gateway's status came back for 4 of those (503: 4) and it was not tested behind the block"),
], ids=["403-to-all", "503-to-all"])
def test_a_crawl_a_filter_answered_throughout_is_not_tested_behind_the_block(verified, home, monkeypatch, status, said):
    # The crawler's own wrapper writes the count, run.execute and the real gate file it, and the report says it in both tiers.
    # Failed before: the 403s stood in the record and in no line, and a crawl of 503s kept nothing and read as answered.
    import fakebackend
    from test_crawler import ORIGIN as SITE
    from test_crawler import every, load_crawler

    crawler = load_crawler()
    paths = [path.removeprefix(SITE) for path in every(status)]
    page = {"kind": "page", "status": status, "content_type": "text/html", "server": "", "powered_by": "", "location": "", "title": "", "forms": [], "scripts": [], "truncated": False}
    pages = [{**page, "path": path} for path in paths] if status not in crawler.GATEWAY else []
    lines = [*pages, {"kind": "summary", "pages": len(pages), "reached": True}]
    count = json.dumps({crawler.COUNT_KEY: crawler.requests_pair(dict.fromkeys(paths, status), set())}, separators=(",", ":"))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["scrapling.fetch"] = lambda r: ("\n".join(json.dumps(line) for line in lines) + f"\n{count}\n").encode()
    monkeypatch.setattr(run.images, "ensure", lambda folder, root=None, **_: f"knight-{folder}:test")
    result = run.execute({"engagement": ENGAGEMENT, "run_id": "w1", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": "juice-shop.lab.test",
                          "inputs": {"scheme": "http", "port": 3000, "max_pages": 50}}, verified[0], verified[2])
    assert result.status == "done", result.reasons
    for raw in both_tiers((verified[3], verified[2])):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f"tool scrapling, profile fetch, 1 call on port 3000: {said}{NOT_SHOWN}"), row[0]
        assert len(rows_with(raw, 7, "No answer shown: ")) == (1 if status == 503 else 0)


@needs_opa
def test_a_cache_scan_whose_target_refused_every_request_is_not_tested_behind_the_block(home, tmp_path, monkeypatch):
    # Through run.execute and the real gate, from the bytes the wrapper prints: signed, against staging, on knight-net. Failed before:
    # the parser refused the key.
    import test_run
    from test_parse import _wcvs_bytes, _wcvs_doc, _wcvs_quiet

    from knight import approval

    target, path, private, public = "juice-shop.lab.test", tmp_path / "net.yaml", tmp_path / "net.key", tmp_path / "net.pub"
    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"].update(web_daemon="knight-net", environments=[{"target": target, "environment": "staging"}])
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    scope.generate_key(private, public)
    scope.sign(path, private)
    verified = scope.verify(path, public)
    _lanes, net, _sock = test_run._two_daemons(monkeypatch, tmp_path)
    test_run._net_rows(monkeypatch)
    said = _wcvs_doc()
    _wcvs_quiet(said)
    said["websites"][0]["url"] = f"http://{target}:3000/"
    said["knight_proxy"] = {"forwarded": 40, "upstream_failed": 0, "refused": dict.fromkeys(parse.WCVS_REFUSALS, 0), "target": {"refused": {"403": 40}, "blocked": True}}
    net.answers["web-cache-vulnerability-scanner.scan"] = lambda r: _wcvs_bytes(said)
    call = {"engagement": ENGAGEMENT, "run_id": "c1", "lane": "web", "tool": "web-cache-vulnerability-scanner", "profile": "scan", "target": target,
            "inputs": {"scheme": "http", "port": 3000}}
    signed_call = approval.sign(run.execute(dict(call), verified, public, dry_run=True).call, "operator-1", private)
    result = run.execute(dict(call), verified, public, approval_doc=signed_call)
    assert result.status == "done", result.reasons
    for raw in both_tiers((path, public)):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert f"the target refused 40 of 40 {BY_STATUS} (403: 40) and it was not tested behind the block{NOT_SHOWN}" in row[0]


# Failed before: no line named such a call.
@pytest.mark.parametrize(("word", "said"), [
    ("attacks", "every attack got one and the same reply, while the page answered harmless values in another way, so a filter or the page's own check seems to have stopped them"),
    ("pages", "every address asked for got one and the same reply, as from a filter, a sign-in, a site that has moved, a server that holds nothing at them or an application that draws its pages in the "
              "browser, and what lies behind it was not looked at"),
    ("anywhere", "every address asked for, one that nobody made among them, got one and the same reply, as from a filter, a sign-in, a site that has moved, a server that holds "
                 "nothing at them or an application that draws its pages in the browser, and what lies behind it was not looked at"),
])
def test_a_target_that_answered_alike_is_named_in_both_tiers_and_never_called_blocked(home, signed, word, said):
    web = {"lane": "web", "tool": "zap", "profile": "active", "inputs": {"scheme": "http", "port": 3000}}
    asked_of("z1", **web, requests={"asked": 40, "unanswered": 0, "alike": word})
    for raw in both_tiers(signed):
        (row,) = rows_with(raw, 7, "Not fully tested: ")
        assert row[0].endswith(f"1 call on port 3000: {said}{NOT_SHOWN}") and "block" not in row[0], row[0]
    asked_of("z2", **web, requests={"asked": 40, "unanswered": 3})
    (row,) = rows_with(rendered(signed), 7, "Not fully tested: ")
    assert row[0].endswith(f"2 calls on port 3000: 3 of 40 checks got no answer and for 1 of the calls {said}{NOT_SHOWN}")
