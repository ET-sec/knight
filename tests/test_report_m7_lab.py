"""The sample report of a binary: one engagement from the file to both signed reports.

The file is added with Knight's own command path, then re-identify, Ghidra and REA each read it through the real run loop,
the real gate and their own parsers, on a fake knight-re whose tools answer from recorded shapes. It is the first test that
goes from a binary to a report: a record the run loop files in another form than the report reads fails here. The clock, the
keys and the binding hash are held, so the pair in tests/fixtures/report is byte equal at each run, as the M5 lab's is.

`knight plan` cannot plan a binary on this tree (M7's row B), so the ranked places of rule set re-2 are not in the pair yet."""
import hashlib
import importlib
import json
import re
from pathlib import Path

import fakebackend
import pytest
import sealed
import yaml

from knight import audit, binding, daemons, profile, run, scope, signer
from opabin import needs_opa
from test_artifact import NAME_KEY, exported, identified, overview, vm  # noqa: F401 - vm is a fixture, on this module's lab and binary
from test_report import GOLDEN, M5_MLDSA_SEED, M5_SEED, M5_START, golden, held_clock, render_sign_lint, section, text_of
from test_run import home  # noqa: F401 - a fixture
from test_scope import EXAMPLE

ENGAGEMENT = "lab-001"
NOTES = GOLDEN / "notes-m7-lab.yaml"
PAIR = ("golden-m7-lab-full.md", "golden-m7-lab-sanitized.md")
# A binary as a hostile one is written: a string of its own, then Knight's headings, a label and the tester's name, which no
# report may trip over, and every byte there is. Built here, so no binary lies in the repository.
COPIED = "lab record store v7: key 0x4b41 missing"  # from its tenth character on, no plain words
STRINGS = (COPIED, "6. Attempts that did not produce a finding", "Tester's severity: ", "Avery Example", "Finished calls: 3, on 0 targets and 1 artifact.")
BINARY = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x00".join(s.encode() for s in STRINGS) + bytes(range(256))
SHA = hashlib.sha256(BINARY).hexdigest()
NAME = "record-store-amd64"
ROW = {"sha256": SHA, "name": NAME, "kind": "binary", "basis": "lab", "added": "2026-12-01", "provenance": "built from the lab's own sources", "author": "tester"}
# The run loop's own reader of a profile file, taken before the `vm` fixture puts a stand-in in its place for the whole lane.
READ = profile.read


@pytest.fixture
def binary(tmp_path) -> Path:
    path = tmp_path / NAME
    path.write_bytes(BINARY)
    return path


@pytest.fixture
def lab(home, tmp_path, monkeypatch):  # noqa: F811
    """The example scope with the one binary, signed with the M5 lab's fixed pair under the held clock: its path, its public key and the scope."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    held_clock(monkeypatch, start=M5_START)
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    ed_private, ed_public, ml_private, ml_public = signer.pems(signer.PrivatePair(Ed25519PrivateKey.from_private_bytes(M5_SEED), MLDSA65PrivateKey.from_seed_bytes(M5_MLDSA_SEED)))
    private, public, path = tmp_path / "m7.key", tmp_path / "m7.pub", tmp_path / "lab-m7.yaml"
    private.touch(mode=0o600)
    private.write_bytes(ed_private + ml_private)
    public.write_bytes(ed_public + ml_public)
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["artifacts"] = [ROW]
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    return path, public, scope.verify(path, public)


@pytest.fixture
def three(vm, monkeypatch):  # noqa: F811
    """The three tools current in the catalog, and what each answers: re-identify with a key in a section's name, Ghidra, REA."""
    # Each tool by the profile it ships with, REA's static among them: a report names the profile a call ran.
    monkeypatch.setattr(profile, "read", READ)
    catalog = (Path(__file__).resolve().parents[1] / "catalog" / "tools.yaml").read_bytes()
    for tool in ("re-identify", "ghidra", "rea"):
        catalog, n = re.subn(rb"(\n    " + tool.encode() + rb":\n      lanes: \[re\]\n      class: analyze\n      status: )proposed\n", rb"\1current\n", catalog)
        assert n == 1, tool
    monkeypatch.setattr(binding, "read_catalog", lambda root=None: catalog)
    # The one path a chain entry holds: the daemon's socket, under the test's own folder otherwise, so each run's hashes would differ.
    vm.fake.daemon = daemons.Daemon("knight-re", "unix:///knight-test/knight-re.sock")
    monkeypatch.setattr(daemons, "knight_re", lambda: vm.fake.daemon)
    fakebackend.install(monkeypatch, vm.lanes, vm.fake)  # a stand-in is found by its socket, so it is put in place again
    vm.fake.answers = {"re-identify.identify": lambda _r: identified(BINARY, names=(".text", ".k" + NAME_KEY, ".data")),
                       "ghidra.export": lambda _r: exported(SHA), "rea.static": lambda _r: overview(SHA)}
    for run_id, tool, named in (("b1", "re-identify", {"profile": "identify"}), ("b2", "ghidra", {"profile": "export"}), ("b3", "rea", {"profile": "static"})):
        result = vm.go({"engagement": ENGAGEMENT, "run_id": run_id, "lane": "re", "tool": tool, **named, "artifact": SHA, "inputs": {"artifact": SHA}}, call_id=run_id * 16)  # its id is random otherwise
        assert result.status == "done", (tool, result.reasons, result.detail)
        filed = {field for field in run.ARTIFACT_FIELDS if getattr(result, field)}
        assert filed == {{"re-identify": "re_identities", "ghidra": "re_functions", "rea": "re_overviews"}[tool]}, "each by its own profile and its own parser"
    return vm


def exported_in_part(sha256: str) -> bytes:
    """The export of `exported`, whose own header says that its analysis was in part and that 512 bytes more of code stand in no function."""
    lines = [json.loads(line) for line in exported(sha256).splitlines()][:-1]
    lines[0] |= {"analysis": "in_part", "code_bytes": lines[0]["code_bytes"] + 512, "code_unread": lines[0]["code_unread"] + 512}
    body = b"".join(json.dumps(line, sort_keys=True, separators=(",", ":")).encode() + b"\n" for line in lines)
    end = {"functions_dropped": 0, "lines": len(lines), "sha256": hashlib.sha256(body).hexdigest(), "trailer": "end"}
    return body + json.dumps(end, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def reports(lab, tmp_path) -> dict[str, Path]:
    """Both tiers, rendered, signed and linted as signed by Knight's own commands."""
    full, clean = render_sign_lint(ENGAGEMENT, lab[0], tmp_path / "m7.key", lab[1], tmp_path / "out", notes=NOTES)
    return {"full": full, "sanitized": clean}


@needs_opa
def test_a_binary_goes_from_the_file_to_both_signed_reports(three, lab, tmp_path, idle_daemons):
    # Failed before: the run loop files each record under its call's artifact, and the report took it for a forged one.
    kept = reports(lab, tmp_path)
    said = {tier: text_of(path.read_bytes()).replace("`", "") for tier, path in kept.items()}
    handle = importlib.import_module("knight.report")._Handles(ENGAGEMENT).of("artifact", SHA)
    for tier, name in (("full", SHA), ("sanitized", handle)):
        six = text_of(section(kept[tier].read_bytes(), 6).encode()).replace("`", "")
        assert "Finished calls: 3, on 0 targets and 1 artifact." in said[tier]
        assert f"Artifact {name}: format elf, processor x86_64, 64 bit;" in six and f"Artifact {name}: Ghidra listed " in six and f"Artifact {name}: REA counted " in six
        assert f"Artifact {name}: text in the form of a key was found in {'1 section name' if tier == 'full' else '1 to 9 section names'}, taken out of the record and sealed" in six
        assert "since no finished call" not in six and NAME_KEY not in said[tier] and NAME_KEY.encode().hex() not in said[tier]
    assert not any(word in said["sanitized"] for word in (SHA, NAME, ROW["provenance"]))


@needs_opa
def test_an_export_read_in_part_says_so_from_the_run_loop_to_both_reports(three, lab, tmp_path, idle_daemons):
    # By the real loop: Ghidra's own line says in_part, its parser keeps the word, and both reports say it.
    three.fake.answers["ghidra.export"] = lambda _r: exported_in_part(SHA)
    result = three.go({"engagement": ENGAGEMENT, "run_id": "b4", "lane": "re", "tool": "ghidra", "profile": "export", "artifact": SHA, "inputs": {"artifact": SHA}}, call_id="b4" * 16)
    assert result.status == "done", result.reasons
    for path in reports(lab, tmp_path).values():
        six = text_of(section(path.read_bytes(), 6).encode()).replace("`", "")
        assert ": Ghidra read it in part and listed " in six and ": Ghidra listed " not in six and " stand in no listed function: " in six


@needs_opa
def test_the_golden_m7_lab_reports_match(three, lab, tmp_path, idle_daemons):
    kept = reports(lab, tmp_path)
    for name, tier in zip(PAIR, ("full", "sanitized"), strict=True):
        golden(name, kept[tier].read_bytes())


@needs_opa
@pytest.mark.parametrize("control", ["a claim on no entry", "a flipped byte of a tool's evidence", "a string of the binary in the notes"])
def test_the_report_of_a_binary_fails_lint_when_it_is_touched(three, lab, tmp_path, idle_daemons, control):
    report = importlib.import_module("knight.report")
    notes = tmp_path / "notes.yaml"
    notes.write_text(NOTES.read_text())
    if control.startswith("a string"):
        doc = yaml.safe_load(NOTES.read_text())
        notes.write_text(yaml.safe_dump(doc | {"summary": f"It prints {COPIED[10:10 + report.ARTIFACT_RUN]} when it starts."}))
    model = report.build(ENGAGEMENT, lab[2], None, report.load_notes(notes))
    raw = report.render(model, "full")
    if control.startswith("a claim"):
        last = audit.entries(ENGAGEMENT)[-1]
        raw = raw.replace(str(last["hash"]).encode(), b"0" * 64)
    path, _entry = report.write(model, "full", raw)
    if control.startswith("a flipped"):
        digest = [e["data"]["evidence_sha256"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][0]
        held = bytearray(sealed.evidence_bytes(ENGAGEMENT, digest))
        held[len(held) // 2] ^= 1
        sealed.write_evidence(ENGAGEMENT, digest, bytes(held))
    problems = report.lint(path, ENGAGEMENT, scope=lab[0], pub=lab[1], notes=notes)
    want = {"a claim": "claim", "a flipp": "no longer matches its hash", "a strin": "run of the bytes of artifact"}[control[:7]]
    assert any(want in p for p in problems), problems
