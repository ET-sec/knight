"""The recorded demo bundle under demo/: a lab engagement, frozen, with its sealed evidence and no key file.

The bundle comes from the golden lab flow of tests/test_report.py under its held clock (tests/demo_build.py). These
tests hold what is committed: the manifest lists every file with its hash, the chain is whole and ends where the
manifest says, the bundle carries only the allowlisted files and no key of any kind, the keys made at install from
the public seed phrase are the ones the chain names, and a fresh build gives the same file list and chain length."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

import demo_build
import pytest
import yaml
from opabin import needs_opa

from knight import audit, cli, demo, gate, keystore, metrics, records, report, scope
from test_run import docker, home  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
DEMO = demo_build.DEMO
PEM = b"-----BEGIN"


def manifest() -> dict:
    return json.loads((DEMO / demo_build.MANIFEST).read_bytes())


def test_the_committed_manifest_lists_every_bundle_file_with_its_sha256_and_no_other_file_exists():
    doc = manifest()
    assert doc["schema"] == demo_build.SCHEMA and doc["demo_only"] is True and doc["engagement"] == demo_build.ENGAGEMENT
    on_disk = [rel for rel in demo_build.files_under(DEMO) if rel != demo_build.MANIFEST]
    assert sorted(doc["files"]) == on_disk
    for rel, digest in doc["files"].items():
        assert demo_build.sha256(DEMO / rel) == digest, rel
    # The manifest is the builder's canonical bytes, so a hand edit shows.
    assert (DEMO / demo_build.MANIFEST).read_bytes() == demo_build.manifest_bytes(doc)


def test_the_committed_chain_verifies_and_its_head_matches_the_manifest(home):  # noqa: F811 - a fixture
    doc = manifest()
    copied = demo_build.install(DEMO, home)
    assert sorted(copied) == sorted(rel.removeprefix("home/") for rel in doc["files"] if rel.startswith("home/"))
    for rel in copied:
        mode = stat.S_IMODE((home / rel).stat().st_mode)
        assert mode == 0o600, (rel, oct(mode))
    chain = audit.chain_path(demo_build.ENGAGEMENT)
    assert chain == home / demo_build.CHAIN
    assert audit.verify(chain) == doc["entries"]
    last = audit.verified_entries(chain.read_text(encoding="utf-8"))[-1]
    assert {"seq": last["seq"], "hash": last["hash"]} == doc["head"]


def test_the_committed_chain_ends_at_the_head_the_demo_report_is_pinned_at():
    # The build copies the chain before it renders, so the chain holds no report of the build's and no signature made
    # with the build's thrown-away key, and its last entry, the manifest's head, is the head knight demo renders,
    # signs and scores at: the head the builder's own render was pinned at (the builder test holds that).
    entries = demo_build.chain_entries(DEMO / "home" / demo_build.CHAIN)
    kinds = {e["kind"] for e in entries}
    assert not kinds & {report.RENDERED, report.SIGNED}, sorted(kinds & {report.RENDERED, report.SIGNED})
    assert {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} == manifest()["head"]


def test_the_bundle_holds_only_the_allowlisted_files_and_no_pem_armor_and_no_file_named_as_a_private_key():
    # The bundle's home carries the chain and the sealed store only; every key is made at install (the test below).
    every = demo_build.files_under(DEMO)
    top = sorted(rel for rel in every if not rel.startswith("home/"))
    assert top == sorted([demo_build.MANIFEST, *demo_build.WRITTEN])
    held = [rel.removeprefix("home/") for rel in every if rel.startswith("home/")]
    assert held and all(demo_build.allowlisted(rel) for rel in held), [rel for rel in held if not demo_build.allowlisted(rel)]
    for rel in every:
        name = rel.rsplit("/", 1)[-1].lower()
        assert not name.endswith((".key", ".pem", ".p8", ".pub")) and "private" not in name, rel
        assert PEM not in (DEMO / rel).read_bytes(), rel


def test_the_bundle_holds_no_key_encryption_key_no_wrapped_root_and_no_writer_card():
    # No key-shaped file ships in the repository. The three files Knight keeps an engagement's
    # key in are made in the demo's own home at install, from the public seed phrase.
    every = demo_build.files_under(DEMO)
    names = {rel.rsplit("/", 1)[-1] for rel in every}
    assert not names & {keystore.KEK, keystore.WRAPPED, keystore.CARD}, sorted(names & {keystore.KEK, keystore.WRAPPED, keystore.CARD})
    assert not [rel for rel in every if "/keys/" in rel]
    assert not (DEMO / "home" / demo_build.STORE / "keys").exists()


def test_the_seed_is_a_readable_phrase_that_says_it_protects_nothing():
    # The seed is a plain phrase in code, never a hexadecimal or base64 constant, so nothing key-shaped
    # sits in the repository for a scanner or a reader to find.
    text = demo.SEED.decode("ascii")
    assert text.isprintable() and " " in text
    assert "public" in text and "protects nothing" in text
    assert demo.root() == hashlib.sha256(demo.SEED).digest()


def test_the_card_made_at_install_from_the_public_seed_matches_the_recorded_chain_and_the_chain_verifies(home):  # noqa: F811 - a fixture
    doc = manifest()
    copied = demo_build.install(DEMO, home)
    # The install copied no key; it made all three from the seed.
    assert not [rel for rel in copied if rel == keystore.KEK or "/keys/" in rel], copied
    assert audit.verify(audit.chain_path(demo_build.ENGAGEMENT)) == doc["entries"]
    folder = records.keys_dir(demo_build.ENGAGEMENT)
    for path in (home / keystore.KEK, folder / keystore.WRAPPED, folder / keystore.CARD):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
    # writer_card refuses a card whose SHA-256 or public key differs from the chain's evidence_key entry.
    card = keystore.writer_card(demo_build.ENGAGEMENT)
    anchor = next(e for e in audit.entries(demo_build.ENGAGEMENT) if e["kind"] == keystore.KEY)["data"]
    assert card.sha256() == anchor["card_sha256"] and card.fingerprint() == anchor["fingerprint"]
    assert (folder / keystore.CARD).read_bytes() == card.encode()
    # The root made from the seed opens: its private key is the one the evidence was sealed to.
    with keystore.unwrapped(demo_build.ENGAGEMENT, keystore.FileCustody()) as keys:
        assert keys.card == card


def test_a_card_made_from_another_seed_is_refused_by_the_recorded_chain(home, monkeypatch):  # noqa: F811 - a fixture
    monkeypatch.setattr(demo, "SEED", b"another phrase, which the recorded chain never named")
    with pytest.raises(keystore.KeystoreError, match="does not give the public key its audit chain names"):
        demo_build.install(DEMO, home)
    assert not (records.keys_dir(demo_build.ENGAGEMENT) / keystore.CARD).exists()


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_gitleaks_finds_nothing_under_demo_with_the_stock_rules(tmp_path):
    # Run from an empty folder, so no .gitleaksignore is read: the stock rules alone pass the bundle.
    scanned = subprocess.run(["gitleaks", "dir", str(DEMO), "--no-banner", "--redact", "--config", str(ROOT / ".gitleaks.toml")],
                             cwd=tmp_path, capture_output=True, text=True, check=False)
    assert scanned.returncode == 0, scanned.stdout + scanned.stderr


def test_no_gitleaks_allowance_names_the_demo():
    assert "demo" not in (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    ignore = ROOT / ".gitleaksignore"
    if ignore.exists():
        assert "demo/" not in ignore.read_text(encoding="utf-8")


def test_the_readme_says_the_demo_keys_are_made_at_run_time_from_a_public_seed_and_protect_nothing():
    text = " ".join((DEMO / "README.md").read_text(encoding="utf-8").split())
    assert "The demo's keys are generated at run time from a public seed and protect nothing." in text


def test_the_bundle_is_under_four_mebibytes_and_holds_no_link():
    every = demo_build.files_under(DEMO)  # fails on a link
    assert demo_build.MANIFEST in every
    for _folder, dirs, files in os.walk(DEMO, followlinks=False):
        for name in dirs + files:
            assert not (Path(_folder) / name).is_symlink(), Path(_folder) / name
    assert len(every) <= demo_build.MAX_FILES
    assert sum((DEMO / rel).stat().st_size for rel in every) <= demo_build.MAX_BYTES


def test_the_demo_scope_holds_the_example_lab_scope_data_and_the_notes_load():
    assert scope.load(DEMO / "scope.yaml") == scope.load(demo_build.EXAMPLE)
    assert not scope.signature_path(DEMO / "scope.yaml").exists()
    report.load_notes(DEMO / "notes.yaml")


def test_the_notes_summary_names_both_verified_kinds_and_says_the_evidence_key_comes_from_a_public_seed():
    # The demo verifies both the content security policy findings and the cross-domain misconfiguration findings, and
    # its evidence key is made from demo.SEED, which anyone can read, so anyone can open its sealed evidence.
    summary = " ".join(str(yaml.safe_load((DEMO / "notes.yaml").read_text(encoding="utf-8"))["summary"]).split())
    for words in ("content security policy", "cross-domain misconfiguration", "verified", "made from a public seed",
                  "anyone can open the sealed demo evidence"):
        assert words in summary, words


def test_the_bundle_ships_from_the_resource_root():
    # An installed knight reads the bundle from knight/_resources, which setup.py fills from `RESOURCES`.
    assert (gate.repo_root() / "demo" / demo_build.MANIFEST).is_file()


def test_the_bundle_writer_refuses_without_its_switch_and_while_ci_is_set(tmp_path, monkeypatch):
    monkeypatch.delenv(demo_build.WRITE, raising=False)
    with pytest.raises(AssertionError, match="only with KNIGHT_DEMO_WRITE=1"):
        demo_build.write(tmp_path)
    monkeypatch.setenv(demo_build.WRITE, "1")
    monkeypatch.setenv("CI", "true")
    with pytest.raises(AssertionError, match="refused while CI is set"):
        demo_build.write(tmp_path)
    # The goldens' writer refuses the same way, before it writes anything.
    kept = {name: (GOLDENS / name).read_bytes() for name in (*GOLDEN_TIERS.values(), GOLDEN_METRICS) if (GOLDENS / name).exists()}
    with pytest.raises(AssertionError, match="refused while CI is set"):
        golden(GOLDEN_METRICS, b"not the golden\n")
    assert {name: (GOLDENS / name).read_bytes() for name in kept} == kept


def _make_demo():  # noqa: ANN202 - a module loaded from its file
    import importlib.util

    spec = importlib.util.spec_from_file_location("make_demo", ROOT / "scripts" / "make_demo.py")
    assert spec and spec.loader
    make_demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_demo)
    return make_demo


def test_make_demo_refuses_while_ci_is_set_and_without_a_release_opa(monkeypatch, capsys):
    import subprocess

    make_demo = _make_demo()

    def started(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - the signature subprocess.run has
        raise AssertionError("make_demo started a child after a refusal")

    monkeypatch.setattr(subprocess, "run", started)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("KNIGHT_TEST_OPA", "/nonexistent/opa")
    assert make_demo.main() == 2
    assert "CI is set" in capsys.readouterr().err
    monkeypatch.delenv("CI")
    monkeypatch.delenv("KNIGHT_TEST_OPA")
    assert make_demo.main() == 2
    assert "KNIGHT_TEST_OPA" in capsys.readouterr().err


@pytest.mark.parametrize("summary, code", [
    ("1 passed in 41.20s", 0),
    ("1 skipped in 0.31s", 1),
    ("1 passed, 1 skipped in 0.31s", 1),
    ("no tests ran in 0.01s", 1),
    ("2 passed in 50.00s", 1),
])
def test_make_demo_refuses_unless_the_one_builder_test_passed(monkeypatch, capsys, summary, code):
    # The builder test skips when KNIGHT_TEST_OPA names a binary tests/conftest.py does not take, and pytest then exits
    # 0; make_demo must not read that as a rebuild that changed nothing.
    import subprocess

    make_demo = _make_demo()
    asked: list[list[str]] = []

    def started(argv, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202 - the signature subprocess.run has
        asked.append(list(argv))
        out = f"collected\n{summary}\n" if "pytest" in argv else ""
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    monkeypatch.setattr(subprocess, "run", started)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("KNIGHT_TEST_OPA", "/a/release/opa")
    assert make_demo.main() == code
    said = capsys.readouterr()
    assert summary in said.out
    if code == 0:
        assert [argv[0] for argv in asked] == [make_demo.sys.executable, "git"]
        assert "nothing changed under demo/" in said.out
    else:
        # Refused before git status is read, in words that send the reader to the OPA binary.
        assert len(asked) == 1 and "nothing changed" not in said.out
        assert "the builder test did not pass alone" in said.err and "KNIGHT_TEST_OPA" in said.err, said.err


@needs_opa
def test_a_fresh_build_has_the_committed_file_list_and_chain_length(home, tmp_path, docker, monkeypatch):  # noqa: F811 - fixtures
    built = tmp_path / "built"
    doc, rendered = demo_build.build(home, tmp_path / "work", built, docker, monkeypatch)
    # The builder rendered both tiers at the head its copied chain ends at, so the head the manifest names is the head
    # the builder's own report was pinned at, and the head knight demo renders at.
    chain = audit.verified_entries(audit.chain_path(demo_build.ENGAGEMENT).read_text(encoding="utf-8"))
    for tier, path in rendered.items():
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        (entry,) = [e for e in chain if e["kind"] == report.RENDERED and e["data"]["sha256"] == sha]
        assert entry["data"]["tier"] == tier and entry["data"]["at"] == doc["head"], (tier, entry["data"]["at"], doc["head"])
    if os.environ.get(demo_build.WRITE) == "1":
        demo_build.write(built)
        # The goldens of tests/fixtures/demo/ come from one knight demo run over the bundle just written.
        demo.run(tmp_path / "goldens-out", show=lambda line: None)
        write_goldens(tmp_path / "goldens-out")
    # The builder's own render, made in the build's home and not by knight demo, is the bytes of the goldens.
    for tier, path in rendered.items():
        assert path.read_bytes() == (GOLDENS / GOLDEN_TIERS[tier]).read_bytes(), f"the builder's {tier} tier differs from its golden"
    committed = manifest()
    assert sorted(doc["files"]) == sorted(committed["files"])
    assert doc["entries"] == committed["entries"] and doc["head"] == committed["head"]
    # Under the held clock the build is the same up to its head, and the chain holds nothing the build's thrown-away
    # operator key signed, so every line of a fresh chain is the committed line: a change to a parser, to the finding
    # code or to the verifier moves a record_sha256, an evidence_sha256 or a finding here and fails on its line.
    fresh = (built / "home" / demo_build.CHAIN).read_bytes().split(b"\n")
    recorded = (DEMO / "home" / demo_build.CHAIN).read_bytes().split(b"\n")
    for n, (line, want) in enumerate(zip(fresh, recorded, strict=True), start=1):
        assert line == want, f"line {n} of the committed chain differs from a fresh build; run scripts/make_demo.py and review the diff"
    # Every other file is the same bytes too, but the files of the sealed store, which SEALED names with its reason.
    for rel in doc["files"]:
        if not rel.startswith(demo_build.SEALED):
            assert doc["files"][rel] == committed["files"][rel], rel
    # The committed sealed files hold the plaintext the fresh chain names: with them in place of the build's own, the
    # builder's report lints as signed, and its rule 4 opens every record and evidence file a claim names against the
    # hash the chain holds for it, and every finished call's record opens against its entry.
    for rel in doc["files"]:
        if rel.startswith(demo_build.SEALED):
            shutil.copyfile(DEMO / rel, home / rel.removeprefix("home/"))
    work = tmp_path / "work"
    for path in rendered.values():
        problems = report.lint(path, demo_build.ENGAGEMENT, pub=work / "op.pub", scope=work / "scope.yaml", notes=DEMO / "notes.yaml", signed=True)
        assert problems == [], problems
    _head, calls = records.open(demo_build.ENGAGEMENT).vouched_records(doc["head"]["seq"], statuses=("done", "failed"))
    assert len(list(calls)) == sum(1 for e in demo_build.chain_entries(DEMO / "home" / demo_build.CHAIN)
                                   if e["kind"] == "call" and e["data"].get("status") in ("done", "failed"))
    # The build made the engagement's key from the seed phrase, so its chain anchors the card the committed chain
    # anchors, which an install makes again from the same phrase; the build's own card stays in its home.
    first = audit.verified_entries((built / "home" / demo_build.CHAIN).read_text(encoding="utf-8"))[0]
    recorded = audit.verified_entries((DEMO / "home" / demo_build.CHAIN).read_text(encoding="utf-8"))[0]
    assert first["kind"] == recorded["kind"] == keystore.KEY and first["data"] == recorded["data"]
    card = keystore.writer_card(demo_build.ENGAGEMENT)
    assert card.sha256() == first["data"]["card_sha256"]
    assert (records.keys_dir(demo_build.ENGAGEMENT) / keystore.CARD).read_bytes() == card.encode()


# --- knight demo: the command that replays the bundle ------------------------------------------------


def _knight_demo(out: Path, capsys) -> tuple[int, str, str]:  # noqa: ANN001 - a pytest fixture
    code = cli.main(["demo", "--out", str(out)])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _homes_made(monkeypatch) -> list[Path]:  # noqa: ANN001 - a pytest fixture
    """Record every folder tempfile.mkdtemp makes from here on, so a test can show the demo made none or removed it."""
    made: list[Path] = []
    real = tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - the signature tempfile.mkdtemp has
        path = real(*args, **kwargs)
        made.append(Path(path))
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    return made


def _tiers(out: Path) -> tuple[Path, Path]:
    (full,) = sorted(out.glob("*-full-*.md"))
    (clean,) = sorted(out.glob("*-sanitized-*.md"))
    return full, clean


def test_knight_demo_writes_both_signed_tiers_their_signatures_and_the_metrics_file(home, tmp_path, capsys):  # noqa: F811 - a fixture
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    full, clean = _tiers(out)
    names = sorted(p.name for p in out.iterdir())
    assert names == sorted([full.name, full.name + ".sig.json", clean.name, clean.name + ".sig.json", "metrics.json"])
    for name in names:
        assert stat.S_IMODE((out / name).stat().st_mode) == 0o600, name
    raw = (out / "metrics.json").read_bytes()
    doc = json.loads(raw)
    assert raw == metrics.render(doc)
    assert doc["schema"] == metrics.SCHEMA and doc["engagement"] == demo_build.ENGAGEMENT
    assert doc["chain_head"] == manifest()["head"]
    assert doc["findings"] == {"verified": 10, "dropped": 0, "candidate": 5}
    # Both tiers are pinned at the head the manifest records, the head the metrics are read at.
    assert full.name.startswith(f"at{manifest()['head']['seq']}-") and clean.name.startswith(f"at{manifest()['head']['seq']}-")
    assert "this is a recorded demo; no tool ran" in said


def test_the_demo_closes_by_saying_which_key_comes_from_the_seed_and_which_was_made_for_the_run(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # The evidence key comes from the public seed; the operator key is made fresh for the run and removed with the
    # temporary home, so the closing lines say each, and do not call both keys made from the seed.
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert code == 0, err
    lines = said.splitlines()
    assert lines[-2:] == ["the demo's evidence key is made at run time from a public seed and protects nothing; its operator key "
                          "was made for this run alone and removed with the temporary home", demo.NOTICE], lines[-2:]
    assert "the demo's keys are made at run time from a public seed" not in said


def test_both_tiers_lint_as_signed_and_the_full_tier_names_the_engagement_and_says_demo(home, tmp_path, capsys):  # noqa: F811 - a fixture
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    lints = [line for line in said.splitlines() if "lints as signed" in line]
    assert len(lints) == 2 and any("full" in line for line in lints) and any("sanitized" in line for line in lints), said
    full, clean = _tiers(out)
    text = full.read_text(encoding="utf-8")
    assert f"# Findings report for engagement `{demo_build.ENGAGEMENT}`" in text and "demo" in text
    for tier, path in (("full", full), ("sanitized", clean)):
        kept = json.loads(path.with_name(path.name + ".sig.json").read_bytes())
        statement = json.loads(kept["statement"])
        assert statement["engagement"] == demo_build.ENGAGEMENT and statement["at"] == manifest()["head"]
        assert statement["tiers"][tier] == hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_demo_refuses_a_non_empty_out_folder_and_creates_nothing(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    made = _homes_made(monkeypatch)
    out = tmp_path / "taken"
    out.mkdir()
    (out / "kept.txt").write_text("mine\n", encoding="utf-8")
    code, _said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and "not empty" in err, err
    assert [p.name for p in out.iterdir()] == ["kept.txt"] and (out / "kept.txt").read_text(encoding="utf-8") == "mine\n"
    # A file where the folder would go is refused too.
    taken = tmp_path / "a-file"
    taken.write_text("mine\n", encoding="utf-8")
    code, _said, err = _knight_demo(taken, capsys)
    assert code == 2 and "refuse:" in err, err
    assert taken.read_text(encoding="utf-8") == "mine\n"
    assert made == []
    assert not home.exists() or not list(home.rglob("*"))


@pytest.mark.parametrize("change, words", [
    ("byte", "does not match the SHA-256 its manifest lists"),
    ("unlisted", "a file its manifest does not list"),
    ("link", "symbolic link"),
])
def test_the_demo_refuses_when_the_bundle_changed(home, tmp_path, monkeypatch, capsys, change, words):  # noqa: F811 - a fixture
    root = tmp_path / "root"
    shutil.copytree(DEMO, root / "demo")
    chain = root / "demo" / "home" / demo_build.CHAIN
    if change == "byte":
        raw = bytearray(chain.read_bytes())
        raw[10] ^= 0x01
        chain.write_bytes(bytes(raw))
    elif change == "unlisted":
        (root / "demo" / "home" / "extra.txt").write_text("not in the manifest\n", encoding="utf-8")
    else:
        notes = root / "demo" / "notes.yaml"
        notes.unlink()
        notes.symlink_to(DEMO / "notes.yaml")
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and words in err, err
    assert made == [] and not out.exists()
    assert not home.exists() or not list(home.rglob("*"))


# Each refusal of a changed bundle, its words, and whether it comes after tempfile.mkdtemp made the temporary home.
REFUSALS = {
    "deleted": ("a file the demo bundle's manifest lists is missing", False),
    "not_json": ("the demo bundle's manifest is not JSON", False),
    "max_files": ("the demo bundle holds more than 5 files", False),
    "max_bytes": ("the demo bundle holds more than 1 MiB", False),
    # The manifest lists no hash of its own, so these two pass every file check and only the chain check refuses them.
    "entries": ("the demo's audit chain does not end where its manifest says", True),
    "head_hash": ("the demo's audit chain does not end where its manifest says", True),
    "seed": ("the demo's evidence key cannot be made from its public seed", True),
}


@pytest.mark.parametrize("change", sorted(REFUSALS))
def test_the_demo_refuses_each_other_change_and_removes_any_home_it_made(home, tmp_path, monkeypatch, capsys, change):  # noqa: F811 - a fixture
    root = tmp_path / "root"
    shutil.copytree(DEMO, root / "demo")
    bundle = root / "demo"
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    if change == "deleted":
        (sealed,) = [rel for rel in sorted(doc["files"]) if rel.startswith(demo_build.SEALED + "evidence/")][:1]
        (bundle / sealed).unlink()
    elif change == "not_json":
        (bundle / demo_build.MANIFEST).write_bytes(b"{not json\n")
    elif change == "max_files":
        monkeypatch.setattr(demo, "MAX_FILES", 5)
    elif change == "max_bytes":
        monkeypatch.setattr(demo, "MAX_BYTES", 1024 * 1024)
        (bundle / "home" / "large.bin").write_bytes(b"\0" * (2 * 1024 * 1024))
    elif change == "entries":
        (bundle / demo_build.MANIFEST).write_bytes(demo_build.manifest_bytes({**doc, "entries": doc["entries"] - 1}))
    elif change == "head_hash":
        wrong = {**doc["head"], "hash": "0" * 64}
        (bundle / demo_build.MANIFEST).write_bytes(demo_build.manifest_bytes({**doc, "head": wrong}))
    else:
        monkeypatch.setattr(demo, "SEED", b"knight demo lab-001: another phrase, which the recorded chain refuses")
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    words, after_mkdtemp = REFUSALS[change]
    code, _said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and words in err, err
    if after_mkdtemp:
        assert len(made) == 1 and not made[0].exists(), made
    else:
        assert made == []
    assert not out.exists()
    assert not home.exists() or not list(home.rglob("*"))


def test_the_demo_removes_its_temporary_home_and_puts_the_environment_back_even_when_a_step_fails(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    made = _homes_made(monkeypatch)
    before = os.environ["KNIGHT_HOME"]
    seen: dict[str, Path] = {}

    def sign(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - the signature report.sign has
        seen["home"] = records.home()
        raise report.ReportError("a signing step that fails on purpose")

    monkeypatch.setattr(report, "sign", sign)
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 2 and "a signing step that fails on purpose" in err, err
    assert os.environ["KNIGHT_HOME"] == before
    # The step ran in the demo's own temporary home, and that home, with the throwaway key in it, is gone.
    assert made and seen["home"].resolve() == made[0].resolve()
    assert all(not path.exists() for path in made), made
    assert not out.exists()
    assert not home.exists() or not list(home.rglob("*"))


@pytest.mark.parametrize("step", ["fails", "succeeds"])
def test_the_demo_leaves_the_knight_home_entry_unset_when_it_was_unset(home, tmp_path, monkeypatch, step):  # noqa: F811 - a fixture
    # With no KNIGHT_HOME before the run, the finally of demo.run removes the entry it set instead of writing one back.
    # The user's home folder is moved into the test's folder, so a read of the default home would land there. The
    # entry is unset in a context that ends before the test does, so conftest's seam check finds it named again.
    user = tmp_path / "user"
    user.mkdir()
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    with monkeypatch.context() as patch:
        patch.setenv("HOME", str(user))
        patch.delenv("KNIGHT_HOME")
        if step == "fails":
            def sign(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - the signature report.sign has
                assert os.environ["KNIGHT_HOME"] == str(made[0].absolute())
                raise report.ReportError("a signing step that fails on purpose")

            patch.setattr(report, "sign", sign)
            with pytest.raises(report.ReportError, match="fails on purpose"):
                demo.run(out, show=lambda line: None)
        else:
            demo.run(out, show=lambda line: None)
            assert (out / demo.METRICS).is_file()
        unset = "KNIGHT_HOME" not in os.environ
    assert unset
    assert len(made) == 1 and not made[0].exists(), made
    assert list(user.iterdir()) == []


def test_the_demo_makes_a_new_key_each_run_and_leaves_no_key_in_the_output(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    made = _homes_made(monkeypatch)
    publics: list[bytes] = []
    real = scope.generate_key

    def generate_key(private: Path, public: Path) -> None:
        real(private, public)
        publics.append(Path(public).read_bytes())

    monkeypatch.setattr(scope, "generate_key", generate_key)
    outs = [tmp_path / "one", tmp_path / "two"]
    for out in outs:
        code, _said, err = _knight_demo(out, capsys)
        assert code == 0, err
    assert len(publics) == 2 and publics[0] != publics[1]
    keys = [serialization.load_pem_public_key(pub) for pub in publics]
    for n, out in enumerate(outs):
        sigs = sorted(out.glob("*.sig.json"))
        assert len(sigs) == 2
        for sig in sigs:
            kept = json.loads(sig.read_bytes())
            signature, statement = bytes.fromhex(kept["signature"]), kept["statement"].encode()
            keys[n].verify(signature, statement)  # type: ignore[union-attr]
            with pytest.raises(InvalidSignature):
                keys[1 - n].verify(signature, statement)  # type: ignore[union-attr]
        for path in out.rglob("*"):
            assert not path.name.lower().endswith((".key", ".pem", ".pub")) and "private" not in path.name.lower(), path
            assert PEM not in path.read_bytes(), path
    assert len(made) >= 2 and all(not path.exists() for path in made), made


def test_knight_demo_parses():
    parser = cli.build_parser()
    args = parser.parse_args(["demo"])
    assert args.command == "demo" and args.out == "knight-demo" and args.func is cli._demo
    assert parser.parse_args(["demo", "--out", "elsewhere"]).out == "elsewhere"


# --- knight demo on an anchored machine ---------------------------------------------------------------------------------


@pytest.mark.parametrize("installed", ["an anchor", "an unreadable anchor"])
def test_the_demo_refuses_with_an_anchor_installed_and_makes_no_folder(home, tmp_path, monkeypatch, capsys, installed):  # noqa: F811 - a fixture
    from knight import anchor

    pinned = tmp_path / "pinned-state"
    found = anchor.Anchor(path=tmp_path / "anchor.toml", state=pinned, operator_keys=())

    def load() -> anchor.Anchor:
        if installed == "an unreadable anchor":
            raise anchor.AnchorError(f"the anchor at {tmp_path / 'anchor.toml'} cannot be read")
        return found

    monkeypatch.setattr(anchor, "load", load)
    made = _homes_made(monkeypatch)
    before_env = os.environ["KNIGHT_HOME"]
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and demo.ANCHORED in err, err
    # The refusal names no pinned folder and no anchor path, and tells nobody to point the home anywhere.
    for words in (str(pinned), str(tmp_path), "KNIGHT_HOME", "set "):
        assert words not in err + said, words
    assert made == [] and not out.exists() and not pinned.exists()
    assert os.environ["KNIGHT_HOME"] == before_env
    assert not home.exists() or not list(home.rglob("*"))


@pytest.mark.parametrize("installed", ["an anchor", "an unreadable anchor"])
def test_demo_run_itself_refuses_with_an_anchor_installed_before_it_makes_anything(home, tmp_path, monkeypatch, installed):  # noqa: F811 - a fixture
    from knight import anchor

    # cli.main calls demo.refuse_anchored before the edition check, so the command test above passes whether or not
    # demo.run refuses on its own. A caller of demo.run that is not cli.main must meet the same refusal.
    def load() -> anchor.Anchor:
        if installed == "an unreadable anchor":
            raise anchor.AnchorError(f"the anchor at {tmp_path / 'anchor.toml'} cannot be read")
        return anchor.Anchor(path=tmp_path / "anchor.toml", state=tmp_path / "pinned-state", operator_keys=())

    monkeypatch.setattr(anchor, "load", load)
    made = _homes_made(monkeypatch)
    shown: list[str] = []
    out = tmp_path / "demo-out"
    with pytest.raises(demo.DemoError) as refused:
        demo.run(out, show=shown.append)
    assert str(refused.value) == demo.ANCHORED
    assert made == [] and not out.exists() and shown == []


# --- the demo's goldens, and what a demo never reaches ------------------------------------------------

GOLDENS = ROOT / "tests" / "fixtures" / "demo"
GOLDEN_TIERS = {"full": "golden-demo-full.md", "sanitized": "golden-demo-sanitized.md"}
GOLDEN_METRICS = "golden-metrics.json"
# The modules a demo must never import: each runs a tool, reaches a container or a daemon, or opens a socket.
RUN_PATH = frozenset({"run", "container", "dispatch", "guard", "daemons", "verifier", "images", "subprocess", "socket"})


def golden(name: str, raw: bytes) -> None:
    """Compare `raw` with tests/fixtures/demo/`name`, or write it when KNIGHT_DEMO_WRITE=1 and CI is unset, the pattern
    of tests/test_report.py `golden`; scripts/make_demo.py runs the builder test, which writes every golden."""
    path = GOLDENS / name
    if os.environ.get(demo_build.WRITE) == "1":
        if "CI" in os.environ:
            raise AssertionError(f"{demo_build.WRITE}=1 is refused while CI is set: a demo golden is rewritten on a developer's machine and its diff reviewed")
        GOLDENS.mkdir(exist_ok=True)
        path.write_bytes(raw)
        return
    assert path.is_file(), f"tests/fixtures/demo/{name} is missing; run scripts/make_demo.py and review the diff"
    assert raw == path.read_bytes(), f"tests/fixtures/demo/{name} differs from what knight demo writes now; run scripts/make_demo.py and review the diff"


def write_goldens(out: Path) -> None:
    """Hold the output folder of one knight demo run to the goldens, or write them (`golden`)."""
    full, clean = _tiers(out)
    golden(GOLDEN_TIERS["full"], full.read_bytes())
    golden(GOLDEN_TIERS["sanitized"], clean.read_bytes())
    golden(GOLDEN_METRICS, (out / demo.METRICS).read_bytes())


def _run_keys(folder: Path, monkeypatch) -> list[Path]:  # noqa: ANN001 - a pytest fixture
    """Keep in `folder` a copy of the public half of every key scope.generate_key makes from here on, outside the
    demo's home, which the demo removes."""
    kept: list[Path] = []
    real = scope.generate_key
    folder.mkdir()

    def generate_key(private: Path, public: Path) -> None:
        real(private, public)
        copy = folder / f"run-{len(kept)}.pub"
        shutil.copyfile(public, copy)
        kept.append(copy)

    monkeypatch.setattr(scope, "generate_key", generate_key)
    return kept


def test_the_demo_reports_equal_their_goldens_byte_for_byte(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    kept = _run_keys(tmp_path / "run-keys", monkeypatch)
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 0, err
    full, clean = _tiers(out)
    golden(GOLDEN_TIERS["full"], full.read_bytes())
    golden(GOLDEN_TIERS["sanitized"], clean.read_bytes())
    # The run signed with a key of its own, made for it: the recorded chain holds no signature of any other key, the
    # signature beside each tier verifies under the run's key and under no other, so the bytes above depend on no key.
    (pub,) = kept
    recorded = audit.verified_entries((DEMO / "home" / demo_build.CHAIN).read_text(encoding="utf-8"))
    assert not [e for e in recorded if e["kind"] == report.SIGNED]
    other_private, other_pub = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(other_private, other_pub)
    run_key = serialization.load_pem_public_key(pub.read_bytes())
    other_key = serialization.load_pem_public_key(other_pub.read_bytes())
    for tier in (full, clean):
        sig = json.loads(tier.with_name(tier.name + ".sig.json").read_bytes())
        signature, statement = bytes.fromhex(sig["signature"]), sig["statement"].encode()
        run_key.verify(signature, statement)  # type: ignore[union-attr]
        with pytest.raises(InvalidSignature):
            other_key.verify(signature, statement)  # type: ignore[union-attr]


def test_the_report_commands_render_the_installed_bundle_to_the_goldens_byte_for_byte(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    # The goldens are written by one knight demo run, so a test that only runs knight demo again would follow a change
    # to demo.run into the goldens. Here knight report render, sign and lint, which know nothing of demo.run, read the
    # installed bundle with a scope signed by a key of this test's own, and their bytes must be the goldens too.
    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    full, clean = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml")
    for tier, made in (("full", full), ("sanitized", clean)):
        assert made.read_bytes() == (GOLDENS / GOLDEN_TIERS[tier]).read_bytes(), f"knight report render's {tier} tier differs from its golden"


# The 68-entry demo bundle and its two report goldens as main made them, copied byte for byte into
# tests/fixtures/demo-v1/, recorded before call entries carried source_address and attack_ids; it holds no Joust
# entry, so an older verdict's shape is read in test_an_older_verdict_from_before_the_unattributed_count_existed_is_still_read
# (tests/test_joust_match.py). scripts/make_demo.py never writes them. The SHA-256 of the bundle's manifest, which lists the SHA-256 of every other bundle file, and of each
# golden hold the copy frozen.
FROZEN = ROOT / "tests" / "fixtures" / "demo-v1"
FROZEN_SHA256 = {"bundle/manifest.json": "abb23ae4adac762043dc096f46cd9616f9a12fa6defb4aa31d640b4f49aef597",
                 GOLDEN_TIERS["full"]: "178dc06de27963f972fbf5f46abf73ca002967471c4aa19952197e452beeb88f",
                 GOLDEN_TIERS["sanitized"]: "64eb22d734fc5c9cc0a915a121ac47fe0b48068c24428dc740f2d3286e8fdbb1"}


def test_the_frozen_old_shape_demo_chain_verifies_and_renders_both_tiers_to_the_goldens_main_made(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    # A chain recorded before this shape is still read at head: it installs, verifies whole to the head its manifest
    # names, and knight report render, sign and lint give the bytes main's goldens hold, in both tiers.
    for rel, digest in FROZEN_SHA256.items():
        assert demo_build.sha256(FROZEN / rel) == digest, rel
    bundle = FROZEN / "bundle"
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    demo_build.install(bundle, home)
    chain = audit.chain_path(demo_build.ENGAGEMENT)
    assert audit.verify(chain) == doc["entries"] == 68
    last = audit.verified_entries(chain.read_text(encoding="utf-8"))[-1]
    assert {"seq": last["seq"], "hash": last["hash"]} == doc["head"]
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(bundle / demo.SCOPE, path)
    scope.sign(path, private)
    full, clean = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=bundle / demo.NOTES)
    for tier, made in (("full", full), ("sanitized", clean)):
        assert made.read_bytes() == (FROZEN / GOLDEN_TIERS[tier]).read_bytes(), f"the frozen chain's {tier} tier differs from main's golden"


def test_the_frozen_demo_folder_says_no_script_writes_it_and_its_bundle_readme_describes_the_original():
    # The bundle's README, copied byte for byte and held by the manifest's hash, says the
    # folder is rebuilt by scripts/make_demo.py and checked by rebuilding, which holds for demo/ alone. A README beside
    # the bundle, outside its hash, says what this copy is.
    text = " ".join((FROZEN / "README.md").read_text(encoding="utf-8").split())
    for part in ("byte copy of the demo bundle", "No script writes it", "describes the original bundle, not this copy", "Never re-record"):
        assert part in text, part


def test_the_demo_metrics_equal_their_golden(home, tmp_path, capsys):  # noqa: F811 - a fixture
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 0, err
    golden(GOLDEN_METRICS, (out / demo.METRICS).read_bytes())


def test_the_demo_calls_no_run_container_dispatch_verifier_or_guard_entry_point(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    import subprocess as child

    from knight import container, dispatch, guard, run, verifier

    reached: list[str] = []

    def refused(name: str):  # noqa: ANN202 - a stand-in that takes anything
        def call(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - any signature
            reached.append(name)
            raise AssertionError(f"knight demo reached {name}")
        return call

    for module, name in ((run, "execute"), (run, "_execute"), (dispatch, "execute_many"), (container, "backend"),
                         (verifier, "verify"), (guard, "start"), (child, "run"), (child, "Popen")):
        assert callable(getattr(module, name)), f"{module.__name__}.{name} is gone; name the entry point that replaced it"
        monkeypatch.setattr(module, name, refused(f"{module.__name__}.{name}"))
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert reached == [] and code == 0, (reached, err)
    assert demo.NOTICE in said and (out / demo.METRICS).is_file()


def _run_path_imports(source: str) -> list[str]:
    """The modules of RUN_PATH that `source` imports, by any import statement or call to an import function."""
    import ast

    found: list[str] = []

    def named(dotted: str) -> None:
        parts = dotted.split(".")
        if parts[0] in RUN_PATH or (parts[0] == "knight" and len(parts) > 1 and parts[1] in RUN_PATH):
            found.append(dotted)

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                named(alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level == 0:
                named(module)
            if module == "knight" or node.level > 0:
                for alias in node.names:
                    named(f"knight.{module + '.' if module and node.level > 0 else ''}{alias.name}")
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name in ("__import__", "import_module"):
                found.append(f"a call to {name}")
    return found


def test_demo_py_imports_no_run_path_module():
    source = (ROOT / "src" / "knight" / "demo.py").read_text(encoding="utf-8")
    assert _run_path_imports(source) == []
    # The reader sees each form an import of the run path can take.
    for planted in ("import subprocess", "import socket as s", "from knight import audit, run", "from knight.container import backend",
                    "import knight.guard", "from . import daemons", "from .verifier import verify", "from subprocess import run",
                    "importlib.import_module('knight.images')", "__import__('knight.dispatch')"):
        assert _run_path_imports(planted), planted
    assert _run_path_imports("from knight import audit, report\nimport json") == []


def _snapshot(folder: Path) -> dict[str, tuple[bytes, int, int]]:
    """Every file and folder under `folder`: its bytes (empty for a folder), mode and modification time."""
    seen: dict[str, tuple[bytes, int, int]] = {}
    for path in sorted(folder.rglob("*")):
        st = path.lstat()
        seen[path.relative_to(folder).as_posix()] = (path.read_bytes() if path.is_file() else b"", st.st_mode, st.st_mtime_ns)
    return seen


def test_the_demo_leaves_the_home_the_environment_named_unchanged(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # A home with an engagement of its own in it, the demo's engagement id among them, and a knight.toml.
    (home / "audit").mkdir(parents=True)
    (home / "knight.toml").write_bytes(b'[evidence]\ncustody = "file"\n')
    (home / "audit" / "other.jsonl").write_bytes(b"a chain of another engagement\n")
    (home / "audit" / f"{demo_build.ENGAGEMENT}.jsonl").write_bytes(b"an operator's own engagement of this name\n")
    (home / "reports").mkdir()
    before_env = os.environ["KNIGHT_HOME"]
    before = _snapshot(home)
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 0, err
    assert os.environ["KNIGHT_HOME"] == before_env
    assert _snapshot(home) == before
    assert records.home().resolve() == home.resolve()


def test_the_demo_report_signature_verifies_only_under_the_run_key(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # Inside the run, with its chain and its signed scope in reach, each tier is linted again as signed under another
    # key, over a copy of the scope that key signed: the scope verifies, so only the report's signature is at stake.
    other = tmp_path / "other"
    other.mkdir()
    other_key, other_pub = other / "other.key", other / "other.pub"
    scope.generate_key(other_key, other_pub)
    real = report.lint
    seen: dict[str, tuple[list[str], list[str], list[str]]] = {}

    def lint(path: Path, engagement: str, *, pub: Path, scope: Path, notes: Path, signed: bool = False) -> list[str]:  # noqa: A002 - report.lint's names
        problems = real(path, engagement, pub=pub, scope=scope, notes=notes, signed=signed)
        copy = other / f"scope-{len(seen)}.yaml"
        shutil.copyfile(scope, copy)
        sign_scope(copy, other_key)
        tier = "full" if "-full-" in Path(path).name else "sanitized"
        seen[tier] = (problems, real(path, engagement, pub=other_pub, scope=copy, notes=notes, signed=True),
                      real(path, engagement, pub=other_pub, scope=copy, notes=notes, signed=False))
        return problems

    sign_scope = scope.sign
    monkeypatch.setattr(report, "lint", lint)
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 0, err
    assert sorted(seen) == ["full", "sanitized"]
    for tier, (under_run, under_other, unsigned) in seen.items():
        assert under_run == [], (tier, under_run)
        assert unsigned == [], (tier, unsigned)
        assert under_other and all("does not verify with the operator's public key" in p for p in under_other), (tier, under_other)


def test_the_policy_job_runs_knight_demo_from_the_source_tree_before_the_anchor_step_and_bounds_it_at_900_seconds():
    # knight demo refuses a machine with the root-owned anchor installed, so CI runs it before the policy job's anchor
    # step. The clock starts before the job's pip install of requirements-dev.txt, and the demo step fails past the
    # exit text's fifteen minutes, counted from there. The test holds the step's exact commands, so a looser bound, a
    # dropped output check or a step that may fail without failing the job does not pass it.
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = ci["jobs"]["policy"]["steps"]
    runs = [str(step.get("run", "")) for step in steps]
    demo_steps = [i for i, run in enumerate(runs) if "knight.cli demo" in run or "knight demo" in run]
    anchor_steps = [i for i, run in enumerate(runs) if "knight.cli anchor init" in run]
    installs = [i for i, run in enumerate(runs) if "pip install" in run]
    dev_install = [i for i, run in enumerate(runs) if run.strip() == "pip install --require-hashes -r requirements-dev.txt"]
    clocks = [i for i, run in enumerate(runs) if "date +%s" in run]
    typing = [i for i, run in enumerate(runs) if run.strip() == "mypy"]
    semgrep = [i for i, run in enumerate(runs) if "requirements-semgrep.txt" in run]
    assert len(demo_steps) == 1 and len(anchor_steps) == 1, (demo_steps, anchor_steps)
    assert len(dev_install) == 1 and len(typing) == 1 and len(semgrep) == 1, (dev_install, typing, semgrep)
    (at,) = demo_steps
    # Placement: after the strict typing step, before the Semgrep install, and before the anchor step.
    assert typing[0] < at < semgrep[0] < anchor_steps[0], (typing, at, semgrep, anchor_steps)
    step = steps[at]
    assert set(step) == {"name", "env", "run"}, sorted(step)
    assert step["env"] == {"PYTHONPATH": "src"}
    assert "pip install" not in runs[at]
    # The clock step writes one file under RUNNER_TEMP, before every install of the job, and the demo step reads it.
    assert len(clocks) == 2 and clocks[-1] == at and clocks[0] < min(installs), (clocks, installs)
    clock_step = steps[clocks[0]]
    assert set(clock_step) == {"name", "run"}, sorted(clock_step)
    assert clocks[0] + 1 == dev_install[0], (clocks, dev_install)
    written = re.fullmatch(r'date \+%s > "(\$RUNNER_TEMP/[\w.-]+)"', str(clock_step["run"]).strip())
    assert written, clock_step["run"]
    clock = written.group(1)
    lines = [line.strip() for line in runs[at].splitlines() if line.strip()]
    assert lines[0] == "set -euo pipefail", lines
    out = 'out="$RUNNER_TEMP/demo-out"'
    # The clock is read once; the demo runs under timeout for the seconds left of the 900, so a demo that hangs is
    # stopped at the bound, and the step fails at once when none are left.
    start = f'start=$(cat "{clock}")'
    left = "left=$(( 900 - ($(date +%s) - start) ))"
    run = 'timeout "$left" python -m knight.cli demo --out "$out"'
    listed = ('ls -l "$out"/*-full-*.md "$out"/*-full-*.md.sig.json "$out"/*-sanitized-*.md "$out"/*-sanitized-*.md.sig.json'
              f' "$out/{demo.METRICS}"')
    elapsed = "elapsed=$(( $(date +%s) - start ))"
    none_left = [line for line in lines if line.startswith('test "$left" -gt 0 || ')]
    stopped = [line for line in lines if line.startswith(run + " || ")]
    bounds = [line for line in lines if line.startswith('test "$elapsed" -le 900 || ')]
    assert len(none_left) == 1 and none_left[0].endswith("exit 1; }"), none_left
    assert len(stopped) == 1 and stopped[0].endswith('exit "$code"; }'), stopped
    assert len(bounds) == 1 and bounds[0].endswith("exit 1; }"), bounds
    assert sum("knight.cli demo" in line for line in lines) == 1, lines
    for line in (out, start, left, listed, elapsed):
        assert lines.count(line) == 1, (line, lines)
    order = [out, start, left, none_left[0], stopped[0], listed, elapsed, bounds[0]]
    assert [lines.index(line) for line in order] == sorted(lines.index(line) for line in order), lines
    assert lines[-1] == bounds[0], lines
