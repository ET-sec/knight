"""`knight report lint`: a report passes only when the chain still vouches for every line of it.

Lint finds the `report_rendered` entry that names the file's SHA-256, checks the chain to the head the report is
pinned at, renders the report again from that head with the recorded tier and the notes file whose SHA-256 the entry
holds, and compares every line outside the tester's prose. It then resolves every claim marker through the evidence
index to a chain entry with its hash, reads each record and evidence file a claim names through records.py and hashes
it again, checks that section 4 holds only verified findings, that the tester's prose names nothing no claim holds, and
that the sanitized tier holds no token of the full model.

A hand edit changes the file's SHA-256, so no `report_rendered` entry names it. Most tests below record the edited
bytes through `report.write`, as the render command records a report, so the chain vouches for them and what fails
is the rule each test is about."""

import importlib
import re
from pathlib import Path

import pytest
import sealed
import yaml

from knight import cli, decision, findings, parse, records, run, scope
from test_findings import APPROVED, ENGAGEMENT, SCAN, ZAP_JUICE_SHOP, scan
from test_report import NOTES, keys, plant_osint, proof, refused_call, section, signed, verified_csp  # noqa: F401 - keys and signed are fixtures
from test_run import home  # noqa: F401 - fixture


def report():
    return importlib.import_module("knight.report")


def lab():
    """The bundled lab's engagement as the tests see it: a verified finding with its candidates, an OSINT record, a
    proof Knight checked and a call the gate refused for a target outside the scope."""
    verified_csp()
    plant_osint()
    proof("juice-shop.lab.test", verified=True, method="dns", name="_knight.juice-shop.lab.test")
    refused_call(target="offscope.lab.test", run_id="off", reasons=('target "offscope.lab.test" is not in scope',))


def models(signed, notes=NOTES):
    """The full model at the current head and the sanitized one made from it."""
    r = report()
    full = r.build(ENGAGEMENT, scope.verify(*signed), None, r.load_notes(notes))
    return full, r.sanitize(full, ENGAGEMENT)


def recorded(model, tier, raw: bytes) -> Path:
    """Keep `raw` as `tier` of `model` and append its `report_rendered` entry, so the chain vouches for exactly these bytes."""
    kept, _entry = report().write(model, tier, raw)
    return kept


def lint(path, signed, notes=NOTES) -> list[str]:
    return report().lint(Path(path), ENGAGEMENT, scope=signed[0], pub=signed[1], notes=Path(notes))


def lines_of(raw: bytes) -> list[str]:
    return raw.decode("utf-8").split("\n")


def test_the_rendered_lab_report_lints(home, tmp_path, signed, capsys):
    # Exit criterion of M3: a report that the linter passes, every claim resolving to evidence.
    lab()
    path, pub = signed
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    files = sorted(out.iterdir())
    assert len(files) == 2
    capsys.readouterr()
    for kept in files:
        assert cli.main(["report", "lint", str(kept), "--engagement", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]) == 0, capsys.readouterr()
        assert lint(kept, signed) == []
    shown = capsys.readouterr().out
    assert all(f.name in shown for f in files) and "every claim resolves" in shown
    # A file that cannot be read stops lint with exit 2, as a chain that cannot be read does.
    assert cli.main(["report", "lint", str(tmp_path / "missing.md"), "--engagement", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]) == 2
    assert cli.main(["report", "lint", str(files[0]), "--engagement", "lab-002", "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]) == 2


def test_a_fact_line_with_no_claim_fails(home, signed):
    lab()
    full, _clean = models(signed)
    lines = lines_of(report().render(full, "full"))
    n = next(i for i, line in enumerate(lines) if line.startswith("- ") and "Finished calls" in line)
    lines[n] = re.sub(r" <!--claim:c[0-9]+-->$", "", lines[n])
    kept = recorded(full, "full", "\n".join(lines).encode("utf-8"))
    problems = lint(kept, signed)
    assert f"line {n + 1}: a fact line with no claim marker" in problems
    assert not any("report_rendered" in p for p in problems)


def test_a_claim_naming_a_missing_entry_fails(home, signed):
    # 06 5.4 exit: one unresolvable claim fails lint.
    lab()
    full, _clean = models(signed)
    raw = report().render(full, "full")
    head = full.head["seq"]
    lines = lines_of(raw)
    n = next(i for i, line in enumerate(lines) if line.startswith("| c1 |"))
    cells = lines[n].split(" | ")
    cells[2] = str(head + 50)
    lines[n] = " | ".join(cells)
    kept = recorded(full, "full", "\n".join(lines).encode("utf-8"))
    problems = lint(kept, signed)
    assert f"claim c1 names audit entry {head + 50}, which is not in the chain at entry {head}" in problems


def test_one_flipped_evidence_byte_fails(home, tmp_path, signed, capsys):
    # 06 5.4 exit: one flipped evidence byte fails lint, found by hashing the evidence again (records.evidence_digest).
    lab()
    path, pub = signed
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "--tier", "full", "-o", str(out)]) == 0
    (kept,) = out.iterdir()
    assert lint(kept, signed) == []
    digest = verified_csp_source()
    (seq,) = [e["seq"] for e in records.chain(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("record") is not None
              and records.open(ENGAGEMENT).read_record(e["data"]).get("evidence_sha256") == digest]
    flip(digest)
    problems = lint(kept, signed)
    # Rule 3 fails too, since the render reads the same evidence; rule 4 names the entry and the claim resting on it.
    rule4 = re.compile(rf"audit entry {seq}, which claim c[0-9]+ rests on: evidence {digest} cited by record \S+ no longer matches its hash, or was not sealed for this engagement \(.+\)")
    assert [p for p in problems if rule4.fullmatch(p)], problems
    capsys.readouterr()
    assert cli.main(["report", "lint", str(kept), "--engagement", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]) == 1
    assert "no longer matches its hash" in capsys.readouterr().out


def flip(digest: str) -> None:
    """Flip one bit in the middle of the evidence `digest` names and seal it again, so it opens and its hash differs."""
    body = bytearray(sealed.evidence_bytes(ENGAGEMENT, digest))
    body[len(body) // 2] ^= 0x01
    sealed.write_evidence(ENGAGEMENT, digest, bytes(body))


def test_a_flipped_byte_only_the_evidence_index_rests_on_fails_rule_4(home, signed):
    # A candidate replayed with no verdict yet: section 6 cites the replay call, and no reader of the render opens its
    # evidence, so the re-render (rule 3) stays byte equal and only rule 4's hashing finds the flip.
    from test_findings import csp_at_root, replay

    scan()
    rep = replay(csp_at_root(), "10038-positive.jsonl")
    full, _clean = models(signed)
    kept = recorded(full, "full", report().render(full, "full"))
    assert lint(kept, signed) == []
    digest = rep["data"]["evidence_sha256"]
    flip(digest)
    problems = lint(kept, signed)
    assert len(problems) == 1, problems
    assert re.fullmatch(rf"audit entry {rep['seq']}, which claim c[0-9]+ rests on: evidence {digest} cited by record {rep['data']['record']} no longer matches its hash, or was not sealed for this engagement \(.+\)",
                        problems[0]), problems


def test_one_flipped_byte_in_the_second_replay_evidence_fails_rule_4(home, signed):
    # A finding verified on three replay calls cites each of them in section 4, with a claim of its own
    # that names the call's record and evidence hashes. The three replies are fixture lines 0 to 2, so each call's
    # evidence differs, and a flip in the second call's evidence fails rule 4 for that entry alone. Rule 4 names the
    # first claim in index order that rests on the entry, which is section 1's "Finished calls" claim, and that claim
    # cited every done call in older reports; so the lint half of this test passes at main too, and the section 4
    # half, the Replay 2 line's own claim, is what came with knight.report/2.
    from test_findings import csp_at_root, three, three_verdict
    from test_report import rows_with

    scan()
    f = csp_at_root()
    reps = three(f, "10038-positive.jsonl")
    three_verdict("finding_replayed", f, reps)
    assert len({r["data"]["evidence_sha256"] for r in reps}) == 3
    full, _clean = models(signed)
    raw = report().render(full, "full")
    kept = recorded(full, "full", raw)
    assert lint(kept, signed) == []
    second = reps[1]
    digest, record = second["data"]["evidence_sha256"], second["data"]["record"]
    # Section 4's line for the second call rests on that entry alone and names its evidence.
    lines = lines_of(raw)
    own = [re.search(r"<!--claim:(c[0-9]+)-->$", line)[1] for line in section(raw, 4).splitlines() if line.startswith(f"- Replay 2 of 3\\: run `{second['data']['run_id']}`")]
    assert len(own) == 1, section(raw, 4)
    (row,) = [line for line in lines if line.startswith(f"| {own[0]} |")]
    assert row.split(" | ")[2] == str(second["seq"]) and digest in row
    flip(digest)
    problems = lint(kept, signed)
    # Rule 3 fails too, since the reader judges the replies again; rule 4 names the second entry, and no other, with
    # the "Finished calls" claim.
    (finished,) = rows_with(raw, 1, "Finished calls: ")
    rule4 = re.compile(rf"audit entry {second['seq']}, which claim {finished[1]} rests on: evidence {digest} cited by record {re.escape(record)} no longer matches its hash, or was not sealed for this engagement \(.+\)")
    assert [p for p in problems if rule4.fullmatch(p)], problems
    assert {int(m[1]) for p in problems if (m := re.match(r"audit entry ([0-9]+), which claim ", p))} == {second["seq"]}, problems


def test_an_edited_osint_record_fails_rule_4(home, signed):
    lab()
    full, _clean = models(signed)
    kept = recorded(full, "full", report().render(full, "full"))
    assert lint(kept, signed) == []
    (entry,) = [e for e in records.chain(ENGAGEMENT) if e["kind"] == records.OSINT_FACTS]
    stored = records.osint_dir(ENGAGEMENT) / "records" / entry["data"]["record"]
    sealed.write(stored, sealed.raw(stored).replace(b"www.example.com", b"www.example.org"))
    problems = lint(kept, signed)
    assert [p for p in problems if re.fullmatch(rf"audit entry {entry['seq']}, which claim c[0-9]+ rests on: .+", p)], problems


def verified_csp_source() -> str:
    """The evidence SHA-256 of the scan the verified finding came from."""
    (f,) = [f for f in findings.collect(ENGAGEMENT) if f["status"] == "verified"]
    return str(f["sources"][0]["evidence_sha256"])


def test_a_hand_edited_value_fails_the_rerender(home, signed):
    lab()
    full, _clean = models(signed)
    lines = lines_of(report().render(full, "full"))
    n = next(i for i, line in enumerate(lines) if line.startswith("- ") and "ZAP risk" in line)
    edited = lines[n].replace("`medium`", "`high`", 1)
    assert edited != lines[n]
    lines[n] = edited
    kept = recorded(full, "full", "\n".join(lines).encode("utf-8"))
    problems = lint(kept, signed)
    assert f"line {n + 1} differs from the report rendered again at audit chain entry {full.head['seq']}" in problems
    # The claim marker is still there and still resolves: only the re-render sees the changed value.
    assert not any("claim marker" in p or "names audit entry" in p for p in problems)


def test_tester_prose_naming_an_unclaimed_host_fails(home, tmp_path, signed):
    lab()
    (verified,) = [f for f in findings.collect(ENGAGEMENT) if f["status"] == "verified"]
    notes = yaml.safe_load(NOTES.read_text())
    # The claimed host is in the summary and the unclaimed one in a finding's why, so each sits on its own line.
    notes["summary"] = "The application at juice-shop.lab.test was scanned with a passive baseline."
    notes["findings"][verified["id"]]["why"] = "The same header is missing at elsewhere.test, which the tester saw by hand."
    mine = tmp_path / "notes.yaml"
    mine.write_text(yaml.safe_dump(notes))
    full, clean = models(signed, mine)
    r = report()
    kept = recorded(full, "full", r.render(full, "full"))
    problems = lint(kept, signed, mine)
    (claimed,) = prose_lines(kept, "juice-shop.lab.test was scanned")
    (unclaimed,) = prose_lines(kept, "elsewhere.test")
    # juice-shop.lab.test is a value some claim holds; elsewhere.test is not, so that prose adds a fact about a target.
    assert not [p for p in problems if p.startswith(f"line {claimed}:")]
    assert [p for p in problems if p.startswith(f"line {unclaimed}:")] == [f"line {unclaimed}: tester prose names a host that no claim holds"]
    assert [p for p in problems if "tester prose" in p] == [f"line {unclaimed}: tester prose names a host that no claim holds"]
    # In the sanitized tier the claimed host became a handle, and prose may name no host at all.
    kept = recorded(clean, "sanitized", r.render(clean, "sanitized"))
    problems = lint(kept, signed, mine)
    assert [p for p in problems if "tester prose" in p] == [f"line {n}: tester prose names a host, and the sanitized tier names none" for n in prose_lines(kept, "elsewhere")]
    assert "juice-shop" not in kept.read_text()


def test_tester_prose_naming_only_claimed_hosts_paths_and_urls_lints(home, tmp_path, signed):
    lab()
    found = findings.collect(ENGAGEMENT)
    (verified,) = [f for f in found if f["status"] == "verified"]
    path = next(f["location"]["path"] for f in found if re.fullmatch(r"/[a-z][a-z0-9._-]*", f["location"]["path"]))
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = f"The application at juice-shop.lab.test was scanned, and {path} answered too."
    notes["findings"][verified["id"]]["why"] = f"A browser loading {verified['location']['url']} has no second line of defense against injected script."
    mine = tmp_path / "notes.yaml"
    mine.write_text(yaml.safe_dump(notes))
    full, _clean = models(signed, mine)
    kept = recorded(full, "full", report().render(full, "full"))
    assert prose_lines(kept, path) and prose_lines(kept, verified["location"]["url"])
    assert lint(kept, signed, mine) == []


def prose_lines(path: Path, word: str) -> list[int]:
    return [i for i, line in enumerate(path.read_text().split("\n"), 1) if word in line]


def test_a_candidate_in_section_4_fails(home, signed):
    # KN-AGT-21, an_unverified_finding_is_not_exported: a finding still a candidate never reaches section 4.
    scan()
    candidate = findings.collect(ENGAGEMENT)[0]
    assert candidate["status"] == "candidate"
    full, _clean = models(signed)
    raw = report().render(full, "full")
    four = section(raw, 4)
    planted = four + f"\n\n### Finding `{candidate['id']}`: a candidate\n"
    kept = recorded(full, "full", raw.replace(four.encode("utf-8"), planted.encode("utf-8")))
    problems = lint(kept, signed)
    assert f"section 4 holds finding {candidate['id']}, which is not verified at audit chain entry {full.head['seq']}" in problems


def test_a_sanitized_report_holding_a_target_fails(home, signed):
    lab()
    _full, clean = models(signed)
    raw = report().render(clean, "sanitized").decode("utf-8")
    assert lint(recorded(clean, "sanitized", raw.encode("utf-8")), signed) == []
    host = re.search(r"H-[0-9a-f]{12}", raw)[0]
    lines = raw.split("\n")
    n = next(i for i, line in enumerate(lines) if host in line and line.startswith("- "))
    # The target name the gate's reason carried (P8), put back where its handle was.
    lines[n] = lines[n].replace(host, "offscope.lab.test", 1)
    kept = recorded(clean, "sanitized", "\n".join(lines).encode("utf-8"))
    problems = lint(kept, signed)
    assert f"line {n + 1}: the sanitized tier holds a host, address, path or parameter name the full tier holds" in problems
    # A link to a real host and a loot handle fail on their own.
    lines = raw.split("\n")
    lines[n] = lines[n].replace(host, "http://198.51.100.7/", 1)
    lines.insert(n + 1, "- {loot:cookie:L-0123456789ab}")
    problems = lint(recorded(clean, "sanitized", "\n".join(lines).encode("utf-8")), signed)
    assert f"line {n + 1}: the sanitized tier links to a host that is not a handle" in problems
    assert f"line {n + 2}: the sanitized tier holds a loot handle" in problems


def test_a_rejected_finding_is_listed_under_attempts_and_the_report_lints(home, tmp_path, keys, signed, capsys):
    # Commit 7: a finding the tester of record rejected, verified or still a candidate, leaves section 4 for section 6.
    lab()
    path, pub = signed
    verified = next(f for f in findings.collect(ENGAGEMENT) if f["status"] == "verified")
    other = next(f for f in findings.collect(ENGAGEMENT) if f["status"] == "candidate")
    for f in (verified, other):
        findings.reject(ENGAGEMENT, f["id"], "a false positive the tester checked by hand", "operator-1", keys[0], pub, verified_scope=scope.verify(path, pub))
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    full = next(p for p in out.iterdir() if "sanitized" not in p.name)
    for kept in sorted(out.iterdir()):
        assert lint(kept, signed) == [], kept.name
    raw = full.read_bytes()
    assert verified["id"] not in section(raw, 4)
    six = section(raw, 6)
    for f in (verified, other):
        (line,) = [x for x in six.splitlines() if f["id"] in x]
        assert "rejected" in line and "a false positive the tester checked by hand" in line


def test_lint_signed_fails_a_file_no_signature_names(home, tmp_path, keys, signed, capsys):
    # Rule 8: with --signed, a report_signed entry names the file's SHA-256, its signature verifies with the operator's
    # key, and the set it signed is the one section 4 holds.
    import json

    from knight import audit

    lab()
    path, pub = signed
    out = tmp_path / "out"
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(out)]) == 0
    full = next(p for p in out.iterdir() if "-full-" in p.name)
    clean = next(p for p in out.iterdir() if "-sanitized-" in p.name)
    args = ["report", "lint", str(full), "--engagement", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES)]
    assert cli.main(args) == 0
    capsys.readouterr()
    assert cli.main([*args, "--signed"]) == 1
    assert "no report_signed entry in the audit chain names this file's SHA-256" in capsys.readouterr().out
    assert any("no report_signed entry" in p for p in report().lint(full, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True))
    # Once the tester of record signs both tiers, the file lints as signed.
    assert cli.main(["report", "sign", ENGAGEMENT, "--full", str(full), "--sanitized", str(clean), "--notes", str(NOTES),
                     "--scope", str(path), "--key", str(keys[0]), "--pub", str(pub)]) == 0
    assert cli.main([*args, "--signed"]) == 0
    # An entry whose statement was changed after signing, here to sign a set section 4 does not hold, fails.
    (good,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_signed"]
    said = json.loads(good["data"]["statement"])
    forged = json.dumps({**said, "verified": []}, sort_keys=True, separators=(",", ":"))
    audit.append(ENGAGEMENT, "report_signed", {**good["data"], "statement": forged})
    problems = report().lint(full, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True)
    assert any("signature does not verify" in p for p in problems)
    assert any("section 4" in p and "signed" in p for p in problems)


def scan_with_evidence(evidence: str, run_id: str = "e1") -> None:
    """A ZAP baseline of Juice Shop whose first alert kept `evidence` as its excerpt, written as the run loop writes one."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    alerts[0] = {**alerts[0], "evidence": evidence}
    res = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})


def test_a_short_excerpt_inside_a_hash_is_not_a_leak(home, signed):
    # ZAP keeps very short evidence for some rules, such as a word from a comment. Two characters of the scope's SHA-256,
    # which the sanitized tier shows, are no excerpt text in that tier: a short excerpt counts only as a whole value.
    scope_sha = decision.scope_sha256(scope.verify(*signed))
    short = scope_sha[10:12]
    scan_with_evidence(short)
    full, clean = models(signed)
    assert any(f.get("evidence_excerpt") == short for f in findings.collect(ENGAGEMENT))
    raw = report().render(clean, "sanitized")
    assert f"`{scope_sha}`" in section(raw, 2)
    kept = recorded(clean, "sanitized", raw)
    assert lint(kept, signed) == []
    # The same short excerpt standing as a whole value of its own is still found.
    lines = lines_of(raw)
    n = next(i for i, line in enumerate(lines) if line.startswith("- ") and "Scope SHA" in line)
    lines[n] = lines[n].replace(" <!--claim:", f", `{short}` <!--claim:", 1)
    problems = lint(recorded(clean, "sanitized", "\n".join(lines).encode("utf-8")), signed)
    assert f"line {n + 1}: the sanitized tier holds text from a scanner's evidence excerpt or attack" in problems


def scan_with_alert(run_id: str = "q1", **changed) -> None:
    """A ZAP baseline that reported one alert, the recording's first with `changed` fields, as the run loop writes it."""
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    first = {"target": SCAN["target"], **parse.zap_json_v1(raw)[0], **changed}
    res = run.Result("done", {**SCAN, "run_id": run_id, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=[first])
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})


def test_a_one_letter_parameter_leaves_finding_ids_and_record_names_whole(home, tmp_path, keys, signed):
    # A parameter named f is a token of the sanitized tier's table. Knight's own ids, record names, hashes and times hold
    # no target value, so the token never rewrites the F of a finding id or the tool in a record name.
    from test_report import render_both, sign_args

    verified_csp()
    scan_with_alert(path="/x?f=1", param="f")
    assert any(f["location"]["param"] == "f" for f in findings.collect(ENGAGEMENT))
    path, pub = signed
    full, clean = render_both(path, pub, tmp_path / "out")
    ids = [m for m in re.findall(r"F-[0-9a-f]{24}", section(full.read_bytes(), 4))]
    assert ids
    shown = clean.read_text()
    assert "P-" not in "".join(re.findall(r"record `([^`]*)`", shown)) and re.findall(r"record `([^`]*)`", shown)
    assert not re.search(r"P-[0-9a-f]{12}-[0-9a-f]", shown)
    assert len(re.findall(r"F-[0-9a-f]{24}", section(clean.read_bytes(), 4))) == len(ids)
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    for kept in (full, clean):
        assert report().lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True) == [], kept.name


@pytest.mark.parametrize("name", ["10", "http", "3000"])
def test_a_query_parameter_named_like_a_time_scheme_or_port_lints(home, signed, name):
    # Rule 7 searches only what sanitize replaces. A chain time and a URL's scheme and port pass into the sanitized tier
    # unchanged, so a parameter a target named 10, http or 3000 is no leak there.
    verified_csp()
    scan_with_alert(path=f"/search?{name}=a", param=None)
    assert any(f["location"]["url"].endswith(f"/search?{name}=a") for f in findings.collect(ENGAGEMENT))
    _full, clean = models(signed)
    raw = report().render(clean, "sanitized")
    shown = raw.decode("utf-8")
    assert "Window\\: `" in shown and "http://H-" in shown
    assert lint(recorded(clean, "sanitized", raw), signed) == []


def test_a_long_s_in_a_title_is_replaced_and_lints(home, tmp_path, signed, capsys):
    # The token pattern matches case insensitively, and Python's re takes the long s (U+017F) for an s although its lower
    # case is itself. A title a target wrote as /\u017fearch is the path /search to a reader, so it gets that path's
    # handle, and nothing raises.
    verified_csp()
    scan_with_alert(path="/search", alert="see /\u017fearch")
    full, clean = models(signed)
    raw = report().render(clean, "sanitized")
    shown = raw.decode("utf-8")
    assert "\u017fearch" not in shown and "/search" not in shown
    assert lint(recorded(clean, "sanitized", raw), signed) == []
    path, pub = signed
    capsys.readouterr()
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(path), "--pub", str(pub), "--notes", str(NOTES), "-o", str(tmp_path / "out")]) == 0


def test_parameters_named_like_a_lane_or_tool_leave_knight_names_whole(home, signed):
    # Lane, tool, profile, risk, result and basis are names Knight or the catalog writes. A target that links to a query
    # whose parameters are named zap and web changes none of them in the sanitized tier, and the tier still lints.
    verified_csp()
    scan_with_alert(path="/search?zap=a&web=b", param=None)
    _full, clean = models(signed)
    raw = report().render(clean, "sanitized")
    assert "Lane `web`, tool `zap`, profile `baseline`" in section(raw, 3).replace("\\", "")
    assert "reported by lane `web`, tool `zap`" in section(raw, 4).replace("\\", "")
    assert lint(recorded(clean, "sanitized", raw), signed) == []


def test_an_address_only_a_refusal_reason_names_never_reaches_the_sanitized_tier(home, signed):
    # The gate writes the address a target resolved to into its reasons, and no line renders a refused call's address.
    # The token table takes every target side value the chain holds up to the head, so that address becomes its handle;
    # an address or host name no entry holds is turned into a handle by its shape, and rule 7 reports one left as text.
    from test_report import refused_call

    lab()
    run.write_record(run.Result("refused", {"engagement": ENGAGEMENT, "run_id": "rl", "lane": "web", "tool": "zap", "profile": "baseline",
                                            "target": "juice-shop.lab.test", "resolved_address": "198.51.100.7"},
                                reasons=['letter mode needs the address "198.51.100.7" to sit in an attested range']), {})
    refused_call(run_id="rm", reasons=('resolved address "203.0.113.9" of "www.juice-shop.lab.test" is excluded',))
    calls = [e["data"] for e in report().records.chain(ENGAGEMENT) if e["kind"] == "call"]
    assert not any(d["resolved_address"] == "198.51.100.7" for d in calls if d["status"] == "done")
    full, clean = models(signed)
    raw = report().render(clean, "sanitized")
    shown = raw.decode("utf-8")
    assert "198.51.100.7" in report().render(full, "full").decode("utf-8")
    for value in ("198.51.100.7", "203.0.113.9", "juice-shop.lab.test"):
        assert value not in shown, value
    assert lint(recorded(clean, "sanitized", raw), signed) == []
    # An address put back as text into a reason fails rule 7.
    lines = lines_of(raw)
    n = next(i for i, line in enumerate(lines) if "letter mode" in line)
    lines[n] = re.sub(r"`letter mode needs the address [^`]*`", "`letter mode needs the address 192.0.2.44`", lines[n])
    problems = lint(recorded(clean, "sanitized", "\n".join(lines).encode("utf-8")), signed)
    assert f"line {n + 1}: the sanitized tier holds an address or host name that is not a handle" in problems


def test_a_catalog_or_criteria_change_after_rendering_is_named(home, signed, monkeypatch):
    # The tool catalog's risk classes (section 9) and the verifier's criteria table (section 6) are read from the tree.
    # report_rendered pins what the report read from each, so a change after rendering is named as such.
    from knight import tools
    from knight.verify import web as verify_web

    lab()
    full, _clean = models(signed)
    kept = recorded(full, "full", report().render(full, "full"))
    assert lint(kept, signed) == []
    (entry,) = [e for e in report().records.chain(ENGAGEMENT) if e["kind"] == "report_rendered"]
    assert {"catalog_sha256", "criteria_sha256"} <= set(entry["data"])
    real = tools.catalog()
    changed = {**real, "zap": {**real["zap"], "profiles": {**(real["zap"].get("profiles") or {}), "baseline": "intrusive"}}}
    monkeypatch.setattr(tools, "catalog", lambda root=None: changed)
    problems = lint(kept, signed)
    assert "the report was rendered with another tool catalog than this tree holds: the risk classes it read differ" in problems
    assert not any("differs from the report rendered again" in p for p in problems)
    monkeypatch.setattr(tools, "catalog", lambda root=None: real)
    table = verify_web.table()
    monkeypatch.setattr(verify_web, "table", lambda: table._replace(sha256="0" * 64))
    problems = lint(kept, signed)
    assert "the report was rendered with another criteria table of the verifier than this tree holds" in problems
    assert not any("differs from the report rendered again" in p for p in problems)


def test_the_sanitized_tier_keys_its_finding_ids(home, tmp_path, keys, signed):
    # A finding id is a plain hash of the engagement, target, scheme, port, method, path, parameter and ZAP rule, and the
    # sanitized tier shows all of them but the target and path. Shown raw, it would let a reader confirm a guess of the
    # host and path behind a handle, so the sanitized tier and both signature files show an id keyed under the
    # engagement's handle key instead.
    import hashlib
    import hmac
    import json

    from knight import loot
    from test_report import render_both, sign_args, sig_of

    lab()
    found = findings.collect(ENGAGEMENT)
    key = loot._key(ENGAGEMENT)
    keyed = {f["id"]: "F-" + hmac.new(key, b"finding\x00" + f["id"].encode(), hashlib.sha256).hexdigest()[:24] for f in found}
    path, pub = signed
    full, clean = render_both(path, pub, tmp_path / "out")
    assert cli.main(sign_args(path, keys, full, clean)) == 0
    for shown in (clean.read_text(), sig_of(clean).read_text(), sig_of(full).read_text()):
        assert not [f["id"] for f in found if f["id"] in shown]
    ids = re.compile(r"F-[0-9a-f]{24}")
    assert [keyed[i] for i in ids.findall(section(full.read_bytes(), 4))] == ids.findall(section(clean.read_bytes(), 4))
    assert set(ids.findall(clean.read_text())) <= set(keyed.values())
    said = json.loads(json.loads(sig_of(full).read_text())["statement"])
    assert said["verified"] == sorted(keyed[f["id"]] for f in found if f["status"] == "verified")
    for kept in (full, clean):
        assert report().lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True) == [], kept.name
    # A raw finding id put back into the sanitized tier fails lint.
    raw = clean.read_text()
    first = ids.findall(section(clean.read_bytes(), 4))[0]
    back = next(i for i, k in keyed.items() if k == first)
    _full, model = models(signed)
    problems = lint(recorded(model, "sanitized", raw.replace(first, back).encode("utf-8")), signed)
    n = next(i for i, line in enumerate(raw.split("\n"), 1) if first in line)
    assert f"line {n}: the sanitized tier holds a finding id that is not keyed" in problems


def test_a_rejection_signed_by_another_key_or_signer_fails_lint_and_sign(home, tmp_path, keys, signed, capsys):
    # findings.collect checks a finding_rejected entry's shape only, since it holds no public key; lint and sign hold
    # the operator's key and the scope, so they verify each rejection's signature and signer.
    import json

    from knight import audit
    from test_report import render_both, sign_args

    path, pub = signed
    verified = scope.verify(path, pub)
    f, _rep, _v = verified_csp()
    others = [g for g in findings.collect(ENGAGEMENT) if g["status"] == "candidate"]
    stranger = tmp_path / "stranger.key", tmp_path / "stranger.pub"
    scope.generate_key(*stranger)
    forged = findings.reject(ENGAGEMENT, f["id"], "dropped by someone else", "operator-1", stranger[0], stranger[1], verified_scope=verified)
    full, clean = render_both(path, pub, tmp_path / "out")
    want = f"the finding_rejected entry at audit chain entry {forged['seq']}: its signature does not verify with the operator's public key"
    for kept in (full, clean):
        assert want in lint(kept, signed), kept.name
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, full, clean)) == 2
    assert "does not lint" in capsys.readouterr().err
    # A rejection the operator's key signed, recorded with a passkey signer the scope does not list.
    statement = json.dumps({"engagement": ENGAGEMENT, "reject": "finding", "finding": others[0]["id"], "status": "candidate", "head": {"seq": 0, "hash": ""},
                            "reason": "a passkey nobody enrolled", "operator": "operator-1", "time": audit._now()}, sort_keys=True)
    signature = scope._private_key(keys[0]).sign(statement.encode())
    unlisted = audit.append(ENGAGEMENT, findings.REJECTED, {"finding": others[0]["id"], "reason": "a passkey nobody enrolled", "statement": statement,
                                                            "signature": signature.hex(),
                                                            "signer": {"kind": "webauthn", "credential_id": "not-enrolled", "signature_sha256": "0" * 64}})
    full, clean = render_both(path, pub, tmp_path / "later")
    problems = lint(full, signed)
    assert f"the finding_rejected entry at audit chain entry {unlisted['seq']} names a signer the scope's signer policy does not take" in problems
    assert not any(f"entry {unlisted['seq']}: its signature" in p for p in problems)


def test_a_candidate_id_in_tester_prose_in_section_4_is_not_a_finding_there(home, tmp_path, keys, signed):
    # Rule 5 and the set section 4 holds read finding ids from the section's own lines, never from the tester's prose
    # inside it: a why that names a candidate it was compared with puts no candidate into section 4.
    from test_report import sign_args

    lab()
    (verified,) = [f for f in findings.collect(ENGAGEMENT) if f["status"] == "verified"]
    candidate = next(f for f in findings.collect(ENGAGEMENT) if f["status"] == "candidate")
    notes = yaml.safe_load(NOTES.read_text())
    notes["findings"][verified["id"]]["why"] = f"The same header is missing at candidate {candidate['id']}, which the verifier has not replayed yet."
    mine = tmp_path / "notes.yaml"
    mine.write_text(yaml.safe_dump(notes))
    full, clean = models(signed, mine)
    r = report()
    kept = {tier: recorded(m, tier, r.render(m, tier)) for tier, m in (("full", full), ("sanitized", clean))}
    assert candidate["id"] in section(kept["full"].read_bytes(), 4)
    for path in kept.values():
        assert lint(path, signed, mine) == [], path.name
    args = sign_args(signed[0], keys, kept["full"], kept["sanitized"])
    args[args.index("--notes") + 1] = str(mine)
    assert cli.main(args) == 0


def test_a_finding_id_a_target_wrote_puts_no_finding_into_section_4(home, tmp_path, keys, signed, capsys):
    # Section 4's set is read from its finding headings only. A target that writes an id-shaped string into the evidence
    # excerpt ZAP keeps (full tier) or into the alert's title (both tiers, keyed in the sanitized one) adds no finding.
    from test_findings import csp_at_root, replay, verdict
    from test_report import render_both, sign_args

    planted = "F-0123456789abcdef01234567"
    raw = ZAP_JUICE_SHOP.read_bytes()
    sealed.key(ENGAGEMENT)
    ev = run.store_evidence(ENGAGEMENT, raw)
    alerts = [{"target": SCAN["target"], **a} for a in parse.zap_json_v1(raw)]
    alerts = [{**a, "evidence": f"see {planted}", "alert": f"see {planted}"} if a["plugin_id"] == 10038 and a["path"] == "/" else a
              for a in alerts]
    res = run.Result("done", {**SCAN, "resolved_address": APPROVED}, evidence_sha256=ev, alerts=alerts)
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}})
    f = csp_at_root()
    verdict("finding_replayed", f, replay(f, "10038-positive.jsonl"))
    path, pub = signed
    full, clean = render_both(path, pub, tmp_path / "out")
    assert planted in section(full.read_bytes(), 4)
    assert report().keyed_id(ENGAGEMENT, planted) in section(clean.read_bytes(), 4)
    for kept in (full, clean):
        assert lint(kept, signed) == [], kept.name
    capsys.readouterr()
    assert cli.main(sign_args(path, keys, full, clean)) == 0, capsys.readouterr()
    for kept in (full, clean):
        assert report().lint(kept, ENGAGEMENT, scope=path, pub=pub, notes=NOTES, signed=True) == [], kept.name


def test_an_excerpt_or_attack_put_into_the_sanitized_tier_fails(home, signed):
    # Rule 7: the full tier alone holds what a scanner kept from the target's reply and the attack it sent.
    lab()
    scan_with_alert("q2", path="/attacked", attack="knight-probe-attack-0001")
    full, clean = models(signed)
    r = report()
    shown = {p.text for sec in full.sections for line in sec.lines for p in line.parts if isinstance(p, r.Value) and p.kind == "excerpt"}
    excerpt = next(f["evidence_excerpt"] for f in findings.collect(ENGAGEMENT) if len(f.get("evidence_excerpt") or "") >= r.MIN_EXCERPT)
    assert {excerpt, "knight-probe-attack-0001"} <= shown
    raw = r.render(clean, "sanitized")
    assert lint(recorded(clean, "sanitized", raw), signed) == []
    lines = lines_of(raw)
    n = next(i for i, line in enumerate(lines) if line.startswith("- ") and "Scope SHA" in line)
    for planted in (excerpt, "knight-probe-attack-0001"):
        edited = list(lines)
        edited[n] = edited[n].replace(" <!--claim:", ", " + r.markdown_code(planted) + " <!--claim:", 1)
        problems = lint(recorded(clean, "sanitized", "\n".join(edited).encode("utf-8")), signed)
        assert f"line {n + 1}: the sanitized tier holds text from a scanner's evidence excerpt or attack" in problems, planted


def test_lint_with_another_notes_file_or_scope_names_it(home, tmp_path, keys, signed):
    lab()
    full, _clean = models(signed)
    kept = recorded(full, "full", report().render(full, "full"))
    assert lint(kept, signed) == []
    notes = yaml.safe_load(NOTES.read_text())
    notes["summary"] = notes["summary"] + " The tester edited this line after rendering."
    mine = tmp_path / "notes.yaml"
    mine.write_text(yaml.safe_dump(notes))
    assert "the notes file given is not the one the report was rendered with: its SHA-256 differs" in lint(kept, signed, mine)
    # The same scope with one more decoy, signed again with the operator's key, is another scope.
    path, pub = signed
    other = tmp_path / "other-scope.yaml"
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["flagged_decoys"] = ["decoy.lab.test"]
    other.write_text(yaml.safe_dump(doc))
    scope.sign(other, keys[0])
    assert "the scope given is not the one the report was rendered with: its SHA-256 differs" in lint(kept, (other, pub))


def edited_full(signed, change) -> tuple[Path, list[str]]:
    """The lab's full tier with `change` applied to its lines, recorded so the chain vouches for the edited bytes."""
    lab()
    full, _clean = models(signed)
    lines = lines_of(report().render(full, "full"))
    change(lines)
    return recorded(full, "full", "\n".join(lines).encode("utf-8")), lines


def index_row(lines: list[str], cid: str) -> tuple[int, list[str]]:
    n = next(i for i, line in enumerate(lines) if line.startswith(f"| {cid} |"))
    return n, lines[n].split(" | ")


def test_a_claim_naming_a_wrong_entry_hash_fails(home, signed):
    held: dict[str, str] = {}

    def change(lines):
        n, cells = index_row(lines, "c1")
        held["seq"] = cells[2].split("\\,")[0]
        first = re.search(r"`([0-9a-f]{64})`", cells[3])
        held["hash"] = first.group(1)
        cells[3] = cells[3].replace(first.group(1), "0" * 64, 1)
        lines[n] = " | ".join(cells)

    kept, _lines = edited_full(signed, change)
    assert f"claim c1 names audit entry {held['seq']} with a hash the chain does not hold there" in lint(kept, signed)


def test_a_claim_naming_an_unrelated_sha256_fails(home, signed):
    unrelated = "ab" * 32

    def change(lines):
        n, cells = index_row(lines, "c1")
        cells[4] = f"`{unrelated}` |"
        lines[n] = " | ".join(cells)

    kept, _lines = edited_full(signed, change)
    assert f"claim c1 names SHA-256 {unrelated}, which no entry it rests on holds" in lint(kept, signed)


def test_a_marker_the_index_does_not_list_fails(home, signed):
    held: dict[str, int] = {}

    def change(lines):
        n, _cells = index_row(lines, "c2")
        del lines[n]
        held["line"] = next(i for i, line in enumerate(lines) if line.endswith(" <!--claim:c2-->")) + 1

    kept, _lines = edited_full(signed, change)
    assert f"line {held['line']}: claim c2 is not in the evidence index" in lint(kept, signed)


def test_a_header_naming_another_engagement_fails(home, signed):
    def change(lines):
        assert f"`{ENGAGEMENT}`" in lines[0]
        lines[0] = lines[0].replace(f"`{ENGAGEMENT}`", "`lab-002`")

    kept, _lines = edited_full(signed, change)
    assert f"the header names another engagement than {ENGAGEMENT}" in lint(kept, signed)


def test_a_report_rendered_with_another_by_design_table_fails(home, signed, monkeypatch):
    lab()
    full, _clean = models(signed)
    r = report()
    raw = r.render(full, "full")
    with monkeypatch.context() as m:
        m.setattr(r, "BY_DESIGN_SHA256", "0" * 64)
        kept = recorded(full, "full", raw)
    assert "the report was rendered with another table of what Knight does not test by design than this version holds" in lint(kept, signed)


def test_a_report_missing_its_last_lines_fails_the_line_count(home, signed):
    kept, _lines = edited_full(signed, lambda lines: lines.__delitem__(slice(-3, None)))
    problems = lint(kept, signed)
    assert [p for p in problems if re.fullmatch(r"the report holds ([0-9]+) lines outside the tester's prose, and rendered again at audit chain entry [0-9]+ it holds ([0-9]+)", p)
            and int(p.split(" holds ")[1].split()[0]) + 3 == int(p.rsplit(" holds ", 1)[1])], problems


def forged(signed, tmp_path, upto, header=None, **entry) -> tuple[Path, dict]:
    """A full tier at audit chain entry `upto` (the head when None) kept at a path of its own, with its header line starting `header[0]` edited from `header[1]` to
    `header[2]`, and a `report_rendered` entry naming its bytes with the fields in `entry` changed; the file and the
    entry. No real entry names these bytes, so lint reads the forged one."""
    import hashlib

    from knight import audit

    r = report()
    full = r.build(ENGAGEMENT, scope.verify(*signed), upto, r.load_notes(NOTES))
    lines = lines_of(r.render(full, "full"))
    if header is not None:
        start, old, new = header
        n = next(i for i, line in enumerate(lines) if line.startswith(start))
        lines[n] = lines[n].replace(old, new, 1)
    raw = "\n".join(lines).encode("utf-8")
    path = tmp_path / "forged.md"
    path.write_bytes(raw)
    data = {"tier": "full", "at": {"seq": full.head["seq"], "hash": full.head["hash"]}, "sha256": hashlib.sha256(raw).hexdigest(),
            "renderer": r.RENDERER, "notes_sha256": full.notes_sha256, "scope_sha256": full.scope_sha256, "by_design_sha256": r.BY_DESIGN_SHA256,
            "catalog_sha256": full.catalog_sha256, "criteria_sha256": full.criteria_sha256, **entry}
    return path, audit.append(ENGAGEMENT, "report_rendered", data)


def test_a_head_hash_or_entry_the_chain_does_not_hold_fails_rule_2(home, tmp_path, signed):
    # Rule 2: the head the report is pinned at is in the chain with the hash the report_rendered entry records. Each
    # failure stops lint there, since nothing after it can be checked against that head.
    lab()
    full, _clean = models(signed)
    seq, real = full.head["seq"], full.head["hash"]
    path, _entry = forged(signed, tmp_path, seq, ("As of audit chain entry", real, "0" * 64), at={"seq": seq, "hash": "0" * 64})
    assert lint(path, signed) == [f"the report is pinned at audit chain entry {seq} with a hash the chain does not hold there"]
    path, _entry = forged(signed, tmp_path, seq, ("As of audit chain entry", f"entry {seq}\\,", "entry 999\\,"), at={"seq": 999, "hash": real})
    assert lint(path, signed) == ["the report is pinned at audit chain entry 999, which the chain does not hold"]


def test_a_renderer_or_tier_this_version_does_not_render_fails_rule_1(home, tmp_path, signed):
    # Rule 1: lint renders again only with a renderer and a tier this version holds, and stops when the entry names
    # another, or names no head.
    lab()
    path, _entry = forged(signed, tmp_path, None, ("Tier", "knight.report/3", "knight.report/4"), renderer="knight.report/4")
    assert lint(path, signed) == ["the report was rendered by 'knight.report/4', which this version of Knight does not render "
                                  "(knight.report/1, knight.report/2, knight.report/3)"]
    path, _entry = forged(signed, tmp_path, None, ("Tier", "full", "summary"), tier="summary")
    assert lint(path, signed) == ["the report names no tier this version renders (full, sanitized)"]
    path, entry = forged(signed, tmp_path, None, at=None)
    assert lint(path, signed) == [f"the header's at is not the one the report_rendered entry at audit chain entry {entry['seq']} records",
                                  "the report names no audit chain entry it is pinned at"]


def test_a_header_naming_another_head_than_its_entry_fails(home, tmp_path, signed):
    lab()
    full, _clean = models(signed)
    seq = full.head["seq"]
    earlier = next(e for e in report().records.chain(ENGAGEMENT) if e["seq"] == seq - 1)
    path, entry = forged(signed, tmp_path, seq, ("As of audit chain entry", f"entry {seq}\\, hash `{full.head['hash']}`",
                                                      f"entry {seq - 1}\\, hash `{earlier['hash']}`"))
    problems = lint(path, signed)
    assert f"the header's at is not the one the report_rendered entry at audit chain entry {entry['seq']} records" in problems
