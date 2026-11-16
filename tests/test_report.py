"""The report: `knight report render` builds one model from the audit chain and the records it vouches for, pinned
at one chain head, and writes the full tier from it, every fact line carrying a claim that resolves to a chain entry.

The setup writes records and chain entries the way the run loop and `knight verify` do (the helpers of
tests/test_findings.py), so what each test exercises is the reporter. Rendered Markdown is read back through
markdown-it-py, the dev dependency, as a reader's viewer would show it."""

import ast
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

from knight import anchor, audit, cli, credential, decision, findings, parse, passkey, records, run, scope
from knight.verify import web as verify_web
from test_findings import (APPROVED, ENGAGEMENT, REPLIES, SCAN, ZAP_JUICE_SHOP, csp_at_root, last_call, replay, replay_one, request_of, scan, three, three_verdict,
                           verdict)
from realknight import real_knight_untouched  # noqa: F401 - a fixture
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


def test_a_report_rendered_as_report_1_still_lints_and_cites_one_entry(home, keys, signed, monkeypatch):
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
    assert report.RENDERERS == ("knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4") and report.RENDERER == "knight.report/4"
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
    # The same chain under knight.report/4, the renderer new reports take, names every replay entry, and lints too.
    new = report.build(ENGAGEMENT, scope.verify(*signed), None, notes)
    raw = report.render(new, "full")
    assert b"Renderer\\: `knight.report/4`" in raw
    (ver,) = rows_with(raw, 4, "Verified: ")
    assert f", judged on replay entries {entries_said(seqs)}: " in ver[0] and seqs_of(raw, ver[1]) == {v["seq"], *seqs}
    (again,) = rows_with(raw, 4, "Reproduced again: ")
    assert seqs_of(raw, again[1]) == {later["seq"], *(r["seq"] for r in c["again"])}
    (row,) = rows_with(raw, 6, f": the verifier could not decide at audit chain entry {stuck['seq']}: ")
    assert {r["seq"] for r in c["tried"]} <= seqs_of(raw, row[1])
    kept_new, entry = report.write(new, "full", raw)
    assert entry["data"]["renderer"] == "knight.report/4"
    assert report.lint(kept_new, ENGAGEMENT, pub=pub, scope=path, notes=NOTES) == []
    # A renderer this version does not hold renders nothing.
    with pytest.raises(report.ReportError, match="knight.report/5"):
        report.build(ENGAGEMENT, scope.verify(*signed), None, notes, renderer="knight.report/5")


def steady(raw: bytes) -> str:
    """The SHA-256 of a rendered tier with the renderer its header names put back to one text, so two versions compare."""
    return hashlib.sha256(re.sub(rb"`knight\.report/[0-9]+`", b"`knight.report/N`", raw, count=1)).hexdigest()


def test_a_verdict_with_one_replay_entry_renders_as_it_did(home, signed, monkeypatch):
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
    assert [steady(full), steady(clean)] == [steady(raw) for raw in at_main]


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
    assert d["tier"] == "full" and d["renderer"] == "knight.report/4"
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
    (name,) = re.findall(r'the LIMITATIONS row "([^"]+)"', cli.SANITIZED_WARNING)
    gaps = (ROOT / "LIMITATIONS.md").read_text().split("## Known gaps", 1)[1].split("\n## ", 1)[0]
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


def refused_call(target="juice-shop.lab.test", reasons=("refused for the test",), failure_class=None, run_id="rx", lane="web", tool="zap", profile="baseline"):
    """A refused call's record and chain entry, as the run loop writes them; its entry."""
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": lane, "tool": tool, "profile": profile, "target": target}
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
        f"At audit chain entry {halt['seq']}, written {halt['time']}: halt by tester: drill.",
        f"At audit chain entry {lane['seq']}, written {lane['time']}: lane web stopped after a call to decoy.lab.test: the target is a flagged decoy.",
        f"At audit chain entry {revoke['seq']}, written {revoke['time']}: the run credential of run z1 was revoked: the owner's proof went stale; cause proof_stale.",
        f"At audit chain entry {repair['seq']}, written {repair['time']}: the audit chain was repaired by op: a torn tail of 17 bytes after entry {halt['seq']} was cut.",
    ]
    assert [seqs_of(raw, cid) for _shown, cid in rows] == [{halt["seq"]}, {lane["seq"]}, {revoke["seq"]}, {repair["seq"]}]
    assert {index_rows(raw)[cid][1] for _s, cid in rows} == {"`stop`"}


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
    table = hashlib.sha256(json.dumps(report.BY_DESIGN, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert report.BY_DESIGN_SHA256 == table and table in seven
    areas = [area for area, _reason in report.BY_DESIGN]
    assert {"Denial of service", "Social engineering, including phishing", "Authenticated testing"} <= set(areas)
    for area, reason in report.BY_DESIGN:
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
    notes = yaml.safe_load(NOTES.read_text())
    if prose:
        notes["summary"] = "\n".join(f"The tester looked at {q} by hand." for q in quoted)
    notes_path = tmp_path / "notes.yaml"
    notes_path.write_text(yaml.safe_dump(notes))
    model = report.build(ENGAGEMENT, verified_scope, None, report.load_notes(notes_path))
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
    assert f"halted over {short}" in clean.decode("utf-8")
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
    if case == "failed_detail":
        record_of("f1", status="failed", tool="zap", profile="baseline", reasons=["the tool exited with an error"], failure_class="tool_exit",
                  detail=["zzdetail the target closed the stream"])
        return "zzdetail the target closed the stream"
    osint_fact("zzfactvalue")
    return "zzfactvalue"


@pytest.mark.parametrize("case", ["crawl_page", "replay_header_value", "nmap_product", "failed_detail", "osint_fact"])
def test_a_value_only_a_run_record_holds_is_not_in_the_sanitized_tier(home, tmp_path, signed, monkeypatch, case):
    # Hole 4 of row X-sanitized-tier: a crawl's pages, a replay's replies, nmap's service text, a failed call's detail
    # and an OSINT record's facts were never read for the sanitized tier, so a value only they hold, quoted in a halt
    # or the tester's prose, stood in it as written. Now every list field of a vouched record's result is learned.
    # A browser capture or a WebSocket capture has no case: run.REFUSED_FIELDS keeps both out of every run record.
    report = importlib.import_module("knight.report")
    scan()
    value = plant_record_only(case, tmp_path, monkeypatch)
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": f"halted over {value}"})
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
        probes: list[dict] | None = None

    body = {"probes": [{"answer": "zzprobeanswer"}]}
    assert report.Value("zzprobeanswer", "param") not in report._record_values([({}, {}, body)], [], [], set())
    monkeypatch.setattr(run, "Result", Wider)
    assert report.Value("zzprobeanswer", "param") in report._record_values([({}, {}, body)], [], [], set())


def test_a_short_value_only_a_record_holds_is_left_alone_unless_it_reads_as_a_path(home, signed):
    # The short value rule (option A, until the owner rules): a record-only value under four characters is left alone in
    # free text, so "sid" stays as written; one that reads as a path, "/sid", is replaced. LIMITATIONS names the limit.
    report = importlib.import_module("knight.report")
    scan()
    record_of("c1", pages=[{"path": "/sid", "status": 200, "title": "sid"}])
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": "the login page passes a sid query parameter at /sid"})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert re.search(r"the login page passes a sid query parameter at P-[0-9a-f]{12}", raw)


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
    # quoted one so. Without that decoded form, a halt that quotes "zzplus secret" stands as written.
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzq?k=zzplus+secret")
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": "halted over zzplus secret"})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "zzplus secret" in report.render(model, "full").decode("utf-8")
    assert "zzplus secret" not in raw and re.search(r"halted over P-[0-9a-f]{12}", raw)


def halted_over(signed, uri: str, said: str) -> tuple[str, str]:
    """A finding at `uri` and a halt whose reason quotes `said`: the full and the sanitized tier, as text."""
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri=uri)
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": f"halted over {said}"})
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
    full, raw = halted_over(signed, f"http://juice-shop.lab.test:3000{learned}", said)
    assert f"halted over {said}" in full
    assert "zzadminx" not in raw.lower() and re.search(r"halted over P-[0-9a-f]{12}", raw), raw


@pytest.mark.parametrize("form", ["NFD", "NFC"])
def test_a_path_quoted_in_another_unicode_form_is_not_in_the_sanitized_tier(home, signed, form):
    # X-sanitized fix round, candidate 3 (confirmed by a run): a path learned in one Unicode form (the target
    # sent /zzpct%C3%BCx, which decodes to Normalization Form C (NFC)) and quoted in another (Normalization Form D (NFD), as text copied from some file managers is)
    # stood in the sanitized tier. The NFD case failed before the fix; NFC held and pins it.
    said = unicodedata.normalize(form, "/zzpctüx")
    full, raw = halted_over(signed, "http://juice-shop.lab.test:3000/zzpct%C3%BCx", said)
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
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (reason,), hidden=hidden)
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
    assert report.REASON_WITHHELD in raw
    assert problems == {"full": [], "sanitized": []}


def test_a_proof_reason_that_is_another_librarys_message_is_withheld_in_the_sanitized_tier(home, signed):
    # Prover.check's catch-all writes `type(exc).__name__: exc` for any exception, whose words no one at Knight chose.
    # Failed before the fix.
    report = importlib.import_module("knight.report")
    scan()
    proof(SCAN["target"], verified=False, method="dns", reason="ValueError: zzlibraryword at zzsomewhere.example.org")
    full, raw, problems = tiers_linted(signed)
    assert "zzlibraryword" in full and "zzlibraryword" not in raw and "zzsomewhere" not in raw
    assert report.REASON_WITHHELD in raw and problems["sanitized"] == []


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
    assert f"by `attested`\\: not proven\\, `{report.REASON_WITHHELD}`" in raw, [line for line in raw.splitlines() if "not proven" in line]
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
    assert report.REASON_WITHHELD in raw
    assert problems == {"full": [], "sanitized": []}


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
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (said,), hidden=(report.Value(value, kind),))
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
    model = report.Model(ENGAGEMENT, {"seq": 1, "hash": "0" * 64}, "t", "0" * 64, "0" * 64, (said,), hidden=hidden)
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert re.search(r"see P-[0-9a-f]{12} today", raw), [line for line in raw.splitlines() if "today" in line]
    assert "q3-board-minutes" not in raw


def test_a_path_that_starts_a_longer_path_leaves_no_tail(home, signed):
    # Two paths that start at one place, the longer one is replaced whole.
    # Taking the shorter first would leave /zztailsecret after its handle.
    report = importlib.import_module("knight.report")
    scan_instance("z1", uri="http://juice-shop.lab.test:3000/zzpre")
    scan_instance("z2", uri="http://juice-shop.lab.test:3000/zzpre/zztailsecret")
    audit.append(ENGAGEMENT, "halt", {"by": "tester", "reason": "halted over /zzpre/zztailsecret"})
    model = report.build(ENGAGEMENT, scope.verify(*signed), None, report.load_notes(NOTES))
    raw = report.render(report.sanitize(model, ENGAGEMENT), "sanitized").decode("utf-8")
    assert "zztailsecret" in report.render(model, "full").decode("utf-8")
    assert "zztailsecret" not in raw and re.search(r"halted over P-[0-9a-f]{12}", raw)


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
    assert data["tiers"] == sha and data["at"] == rendered_at and data["signer"]["kind"] == "ed25519"
    said = json.loads(data["statement"])
    # One signed statement covers the validated set, the not tested list and both tiers.
    assert set(said) == {"engagement", "at", "renderer", "tiers", "verified", "dropped", "candidates", "not_tested_sha256", "notes_sha256",
                         "tester", "operator", "time"}
    assert data["statement"] == json.dumps(said, sort_keys=True, separators=(",", ":"))
    assert (said["engagement"], said["at"], said["renderer"], said["tiers"]) == (ENGAGEMENT, rendered_at, "knight.report/4", sha)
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
    scope._public_key(pub).verify(bytes.fromhex(data["signature"]), data["statement"].encode())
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

    box = types.SimpleNamespace(egress_subnets=lambda: [], lab_subnets=lambda: [], lab_gateways=lambda: [])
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

    def rewritten(text):
        return [{**e, "hash": "0" * 64} if e["seq"] == at["seq"] else e for e in read(text)]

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
    import base64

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
    signature = base64.b64encode(bytes.fromhex(data["signature"])).decode("ascii")
    alone = audit.append(ENGAGEMENT, "report_signed", {**data, "signer": {"kind": "ed25519", "signature_sha256": passkey.digest_json({"ed25519": signature})}})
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
    import base64

    path, pub = signed
    verified_csp()
    refused_call(target="offscope.lab.test", run_id="off", reasons=('target "offscope.lab.test" is not in scope',))
    full, clean = render_both(path, pub, tmp_path / "out")
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    (first,) = signatures()
    said = json.loads(first["data"]["statement"])
    said["not_tested_sha256"] = hashlib.sha256(section(full.read_bytes(), 7).encode("utf-8")).hexdigest()
    statement = json.dumps(said, sort_keys=True, separators=(",", ":"))
    signature = scope._private_key(keys[0]).sign(statement.encode())
    signer = {"kind": "ed25519", "signature_sha256": passkey.digest_json({"ed25519": base64.b64encode(signature).decode("ascii")})}
    forged = audit.append(ENGAGEMENT, "report_signed", {**first["data"], "statement": statement, "signature": signature.hex(), "signer": signer})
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
    # A scope whose approval_signers lists ed25519 beside webauthn takes the key file alone.
    (tmp_path / "b").mkdir()
    both = enrolled(tmp_path / "b", keys, owner, approval_signers=["webauthn", "ed25519"])
    full, clean = render_both(both, keys[1], tmp_path / "out-b")
    assert cli.main(sign_args(both, keys, full, clean, "--no-passkey")) == 0
    assert signatures()[-1]["data"]["signer"]["kind"] == "ed25519"


# --- the golden lab report pair ----------------------------------------------------------------------------------------

GOLDEN = ROOT / "tests" / "fixtures" / "report"
# Both tiers knight.report/1 renders for two chains: the bytes an older Knight rendered. They never move.
MAIN_RENDERS = frozenset(f"report-1-{chain}-{tier}.md" for chain in ("one-entry", "three-entries") for tier in ("full", "sanitized"))
NMAP_LAB = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
NAABU_LAB = ROOT / "tests" / "fixtures" / "naabu" / "connect-scan.jsonl"


def held_clock(monkeypatch) -> None:
    """parity.freeze, with a wall clock that moves one millisecond at each reading, so each run record keeps a name of its own."""
    import itertools
    from datetime import datetime, timedelta

    import parity

    parity.freeze(monkeypatch)
    tick = itertools.count()

    class Ticking(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
            return datetime(2026, 10, 29, 10, 0, 0, tzinfo=tz) + timedelta(milliseconds=next(tick))

    for module in (audit, credential, run):
        monkeypatch.setattr(module, "datetime", Ticking)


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
    assert cli.main(["verify", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--run-id", "v1", "--workers", "1"]) == 0


def render_sign_lint(engagement: str, path: Path, private: Path, pub: Path, out: Path, notes: Path = NOTES) -> tuple[Path, Path]:
    """Render both tiers with the command, sign them as the tester of record and lint each as signed; the full and the
    sanitized file. The M3 exit test in tests/test_m3_exit.py runs this same sequence on a report of the real lab."""
    common = ["--scope", str(path), "--pub", str(pub), "--notes", str(notes)]
    assert cli.main(["report", "render", engagement, *common, "-o", str(out)]) == 0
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
    full, clean = render_sign_lint(ENGAGEMENT, path, keys[0], pub, tmp_path / "out")
    golden("golden-lab-full.md", full.read_bytes())
    golden("golden-lab-sanitized.md", clean.read_bytes())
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
            f["lane"] = "ai"
        return found

    monkeypatch.setattr(findings, "collect", relaned)
    with pytest.raises(importlib.import_module("knight.report").ReportError) as err:
        rendered(signed)
    assert str(err.value) == f"the report is not rendered: {said} of lane 'ai', which the lane table does not hold"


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
    monkeypatch.setitem(findings.LANES, "web", dataclasses.replace(findings.LANES["web"], section4_intro="An opening line of this test"))
    # Section 4 is Markdown, which escapes a closing full stop, so the lines are matched without one.
    four = section(rendered(signed), 4)
    assert "An opening line of this test" in four and "Only findings a second tool reproduced appear here" not in four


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
