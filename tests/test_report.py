"""The report: `knight report render` builds one model from the audit chain and the records it vouches for, pinned
at one chain head, and writes the full tier from it, every fact line carrying a claim that resolves to a chain entry.

The setup writes records and chain entries the way the run loop and `knight verify` do (the helpers of
tests/test_findings.py), so what each test exercises is the reporter. Rendered Markdown is read back through
markdown-it-py, the dev dependency, as a reader's viewer would show it."""

import hashlib
import html
import importlib
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml
from markdown_it import MarkdownIt
from opabin import needs_opa

from knight import audit, cli, decision, findings, parse, records, run, scope
from test_findings import APPROVED, ENGAGEMENT, SCAN, ZAP_JUICE_SHOP, csp_at_root, replay, scan, verdict
from test_run import home  # noqa: F401 - fixture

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
    _, digest = records.write_osint_record(ENGAGEMENT, "20261020T000000000000Z-crtsh.json", raw)
    run.store_evidence(raw)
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
    for folder in ("audit", "runs", "evidence", "osint"):
        shutil.copytree(home / folder, fresh / folder)
    monkeypatch.setenv("KNIGHT_HOME", str(fresh))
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


def test_hostile_alert_text_renders_inert(home, signed):
    # KN-AGT-20, the_report_renders_no_target_link: text a target wrote becomes no link, image or HTML.
    hostile = json.loads(HOSTILE.read_text())
    raw = ZAP_JUICE_SHOP.read_bytes()
    ev = run.store_evidence(raw)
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
    assert cli.main(["plan", ENGAGEMENT, "--scope", str(path), "--pub", str(pub)]) == 0
    (plan_record,) = sorted((home / "plans" / ENGAGEMENT).iterdir())
    plan_entry = audit.entries(ENGAGEMENT)[-1]
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    (copy,) = out.iterdir()
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered"]
    d = entry["data"]
    assert d["tier"] == "full" and d["renderer"] == "knight.report/1"
    assert d["at"] == {"seq": plan_entry["seq"], "hash": plan_entry["hash"]}
    assert d["sha256"] == hashlib.sha256(copy.read_bytes()).hexdigest()
    assert d["notes_sha256"] == hashlib.sha256(NOTES.read_bytes()).hexdigest()
    assert d["scope_sha256"] == decision.scope_sha256(scope.verify(path, pub))
    # The report is kept owner-only under $KNIGHT_HOME/reports/<engagement>/, and -o writes a copy.
    kept = records.report_dir(ENGAGEMENT) / copy.name
    assert kept.read_bytes() == copy.read_bytes() and kept.stat().st_mode & 0o777 == 0o600
    assert kept.parent == home / "reports" / ENGAGEMENT
    shown = capsys.readouterr().out
    assert d["sha256"] in shown and f"entry {entry['seq']}" in shown
    # Rendering a report changes no fact a plan was made from.
    assert "report_rendered" in decision.NO_FACT
    assert cli.main(["plan", "--check", str(plan_record), "--pub", str(pub)]) == 0
    assert "stale" not in capsys.readouterr().out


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
