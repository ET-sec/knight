"""The recorded demo bundle under demo/: a lab engagement, frozen, with its sealed evidence and no key file.

The bundle comes from the golden lab flow of tests/test_report.py under its held clock (tests/demo_build.py). These
tests hold what is committed: the manifest lists every file with its hash, the chain is whole and ends where the
manifest says, the bundle carries only the allowlisted files and no key of any kind, the keys made at install from
the public seed phrase are the ones the chain names, and a fresh build gives the same file list and chain length."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import tomllib
from datetime import datetime
from pathlib import Path

import demo_build
import pytest
import yaml
from opabin import needs_opa

from knight import audit, cli, demo, gate, joust, keystore, loot, metrics, output, parse, records, report, scope, signer
from test_report import fact_lines, index_rows, rows_with, section, seqs_of, text_of
from test_run import docker, home  # noqa: F401 - fixtures
from test_report import frozen_table  # noqa: F401 - a fixture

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


# A home prefix the secret scanner's local-home-path rule does not match on its own, since the rule needs a name and
# a trailing slash after it; each test joins it to a name, so no source line in this file holds a literal personal path.
_HOME = "/home/"
_AUDIT = _HOME + "audit/"
_MALLORY = _HOME + "mallory/"
_ADMIN = _HOME + "admin/"
_EVE = _HOME + "eve/"
# The one record file the demo bundle ships, built from the bundle's own chain name so a rename cannot leave the
# allowance pinned to a stale path; a commit message or a file may name it, and the allowance below clears it.
_DEMO_RECORD = "demo/home/" + demo_build.CHAIN
# The allowance pattern and the whole allowance line in .gitleaks.toml, built from the record so the tests and the
# config cannot drift, and so this source file holds no personal-path literal of its own. The pattern is anchored at
# both ends, so it clears the repo-relative record name alone and never an absolute path that embeds it.
_DEMO_PATTERN = r"(?:^|[^\w./-])(?:\./)?" + _DEMO_RECORD.replace(".", r"\.") + r"(?:$|[^\w.-])"
_DEMO_ALLOWANCE = "regexes = ['''" + _DEMO_PATTERN + "''']"


def _secret_matches_in_message(text: str, report: Path) -> list[str]:
    """The sorted Match values gitleaks reports for `text` read as a commit message, as the secrets job reads them.
    The job pipes `git log --format=%B`, which ends every message with a newline, and gitleaks stdin skips a final
    line that has none, so the newline is ensured here."""
    if not text.endswith("\n"):
        text += "\n"
    subprocess.run(
        ["gitleaks", "stdin", "--no-banner", "--config", str(ROOT / ".gitleaks.toml"),
         "--report-format", "json", "--report-path", str(report)],
        input=text, capture_output=True, text=True, check=False,
    )
    return sorted(finding["Match"] for finding in json.loads(report.read_text(encoding="utf-8")))


def _secret_matches_in_file(text: str, folder: Path, report: Path) -> list[str]:
    """The sorted Match values gitleaks reports for a file that holds `text`, as the history scan reads a file. The
    file is alone in its own folder, so the json report of a sibling call is never scanned in with it."""
    src = folder / "src"
    src.mkdir(exist_ok=True)
    (src / "notes.txt").write_text(text, encoding="utf-8")
    subprocess.run(
        ["gitleaks", "dir", str(src), "--no-banner", "--config", str(ROOT / ".gitleaks.toml"),
         "--report-format", "json", "--report-path", str(report)],
        cwd=src, capture_output=True, text=True, check=False,
    )
    return sorted(finding["Match"] for finding in json.loads(report.read_text(encoding="utf-8")))


def test_the_only_gitleaks_line_that_names_the_demo_is_the_one_record_file_allowance():
    """Exactly one allowance in .gitleaks.toml names the demo bundle, the one record file pattern,
    and nothing else in the file names it; the bundle is cleared there, never by a .gitleaksignore entry."""
    config = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    naming_demo = [line.strip() for line in config.splitlines() if "demo" in line]
    assert naming_demo == [_DEMO_ALLOWANCE], naming_demo
    # The demo bundle is cleared by the one .gitleaks.toml allowance above, never by a .gitleaksignore entry; the file
    # holds unrelated fingerprints today, so the check holds whether or not it exists.
    ignore = ROOT / ".gitleaksignore"
    assert not ignore.exists() or "demo" not in ignore.read_text(encoding="utf-8")


def test_the_home_path_rule_holds_exactly_its_two_allowances_so_a_third_cannot_ride_in():
    """The rule's allowances are pinned whole, the existing username one and the one
    demo record one, so no carve-out, extra pattern or silencing key (a broad paths or stopwords) can be added to the
    rule unseen."""
    config = tomllib.loads((ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))
    rule = next(r for r in config["rules"] if r["id"] == "local-home-path")
    assert rule["allowlists"] == [
        {"regexes": ["/(Users|home)/(runner|user|you|alice|bob|example)/"]},
        {"regexTarget": "line", "regexes": [_DEMO_PATTERN]},
    ]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_a_message_that_names_the_demo_record_file_passes_the_secret_scan(tmp_path):
    """Row test (a): the kind of line commit c2b1ea67 carries, which names the demo record file, is not flagged."""
    assert _secret_matches_in_message(f"the bundle holds {_DEMO_RECORD} and manifest.json", tmp_path / "r.json") == []


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_a_home_path_without_the_demo_record_is_still_flagged_in_a_message_and_a_file(tmp_path):
    """Row test (b): a home path with no demo record on the line still fires."""
    text = f"the log at {_AUDIT}notes.txt holds it"
    assert _secret_matches_in_message(text, tmp_path / "m.json") == [_AUDIT]
    assert _secret_matches_in_file(text, tmp_path, tmp_path / "f.json") == [_AUDIT]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_a_differently_named_home_path_is_still_flagged_in_a_message_and_a_file(tmp_path):
    """Row test (c): a real personal path of another name still fires, in a message and in a file."""
    text = f"a key sits at {_MALLORY}secret today"
    assert _secret_matches_in_message(text, tmp_path / "m.json") == [_MALLORY]
    assert _secret_matches_in_file(text, tmp_path, tmp_path / "f.json") == [_MALLORY]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_a_line_that_names_the_demo_record_and_a_second_home_path_does_not_flag_the_second(tmp_path):
    """The known, accepted limit (docs/engineering/known-gaps.md). The allowance matches the whole
    line, not the one path's own value, so a second personal path sharing the line is not flagged. gitleaks 8.30.1
    cannot bind the allowance to a single finding's value, so this limit is pinned, not silent."""
    line = f"the bundle {_DEMO_RECORD} sits beside {_MALLORY}secret on one line"
    assert _secret_matches_in_message(line, tmp_path / "m.json") == []
    assert _secret_matches_in_file(line, tmp_path, tmp_path / "f.json") == []
    # The clear is the record's own doing: the same line with the record name replaced does flag the second path, so
    # the empty result above is not a scan that silently found nothing.
    without = line.replace(_DEMO_RECORD, "manifest.json")
    assert _secret_matches_in_message(without, tmp_path / "p.json") == [_MALLORY]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_an_absolute_path_that_embeds_the_demo_record_is_still_flagged_in_a_message_and_a_file(tmp_path):
    """The allowance is anchored, so it clears only the repo-relative record name, never an absolute checkout path
    that embeds it; such a path still fires its personal-home segments."""
    text = f"a trace names {_EVE}knight/{_DEMO_RECORD} today"
    assert _secret_matches_in_message(text, tmp_path / "m.json") == [_AUDIT, _EVE]
    assert _secret_matches_in_file(text, tmp_path, tmp_path / "f.json") == [_AUDIT, _EVE]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_a_record_on_one_line_does_not_clear_a_home_path_on_another_line(tmp_path):
    """The allowance is line scoped, so when the secrets job pipes every branch message as one stdin, a first line
    that names the record does not clear a personal path on a later line."""
    text = f"the bundle holds {_DEMO_RECORD}\nand a key at {_MALLORY}secret elsewhere"
    assert _secret_matches_in_message(text, tmp_path / "m.json") == [_MALLORY]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
@pytest.mark.parametrize(
    "text, matches",
    [
        (f"the log at {_AUDIT}other.log here", [_AUDIT]),
        (f"a key at {_MALLORY}secret today", [_MALLORY]),
        (f"data under {_ADMIN}store now", [_ADMIN]),
    ],
)
def test_the_home_allowance_still_behaves_for_every_line_that_does_not_name_the_demo_record(text, matches, tmp_path):
    """Converting the single [rules.allowlist] to [[rules.allowlists]] to add the demo record
    allowance changed no line that does not name that record; each still fires exactly as before the change."""
    assert _secret_matches_in_message(text, tmp_path / "r.json") == matches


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
    # Only the demo's copy of the scope names an alert threshold; the example scope and its signature never move. With
    # its `joust` key removed the demo scope is the example scope exactly, and the block is the literal below, so the
    # demo scope cannot drift from the example in any other field.
    held = scope.load(DEMO / "scope.yaml")
    block = held.pop("joust")
    assert held == scope.load(demo_build.EXAMPLE)
    assert "joust" not in scope.load(demo_build.EXAMPLE)
    assert block == {"alert_priority": "Warning"}
    # The build signs the example with the same block appended under its `scope` key, so the recorded engagement ran
    # under the data the demo signs.
    assert demo_build.JOUST == block and yaml.safe_load("scope:\n" + demo_build.JOUST_BLOCK) == {"scope": {"joust": block}}
    assert not scope.signature_path(DEMO / "scope.yaml").exists()
    report.load_notes(DEMO / "notes.yaml")


def test_the_notes_say_why_each_verified_result_matters_and_how_to_mend_it():
    # The demo is the first report a stranger reads, and nine of its ten results said that the tester had written nothing.
    said = yaml.safe_load((DEMO / "notes.yaml").read_text(encoding="utf-8"))
    for tier, raw in _golden_tiers().items():
        text = section(raw, 4)
        assert len(re.findall(r"(?m)^### Finding ", text)) == len(said["findings"]) == 10, tier
        assert text.count("Why it matters: ") == text.count("How to fix it: ") == 10 and "notes hold nothing" not in text.replace("\\", ""), tier
    # The tester is made up, and the page says so.
    assert "fictional" in said["tester"]["name"] and "fictional" in said["tester"]["qualifications"]


def test_the_notes_summary_names_both_verified_kinds_and_says_the_evidence_key_comes_from_a_public_seed():
    # The demo verifies both the content security policy findings and the cross-domain misconfiguration findings, and
    # its evidence key is made from demo.SEED, which anyone can read, so anyone can open its sealed evidence.
    summary = " ".join(str(yaml.safe_load((DEMO / "notes.yaml").read_text(encoding="utf-8"))["summary"]).split())
    for words in ("content security policy", "cross-domain misconfiguration", "verified", "made from a public seed",
                  "anyone can open the sealed demo evidence"):
        assert words in summary, words


def test_the_bundle_ships_from_the_resource_root():
    # An installed knight reads the bundle from knight/_resources, which setup.py fills.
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
    assert names == sorted([full.name, full.name + ".sig.json", clean.name, clean.name + ".sig.json", "metrics.json", demo.BUNDLE_OUT])
    for name in names:
        assert stat.S_IMODE((out / name).stat().st_mode) == (0o700 if name == demo.BUNDLE_OUT else 0o600), name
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
    # The report's signature files hold the pair's report document, checked with each run's public pair.
    pairs = []
    for n, pub in enumerate(publics):
        (tmp_path / f"run-{n}.pub").write_bytes(pub)
        pairs.append(scope.read_public_pair(tmp_path / f"run-{n}.pub"))
    for n, out in enumerate(outs):
        sigs = sorted(out.glob("*.sig.json"))
        assert len(sigs) == 2
        for sig in sigs:
            kept = json.loads(sig.read_bytes())
            document, statement = kept["signature"], kept["statement"].encode()
            signer.verify("report", statement, document, pairs[n])
            with pytest.raises(signer.SignerError):
                signer.verify("report", statement, document, pairs[1 - n])
        for path in out.rglob("*"):
            if path.is_dir():
                continue
            raw = path.read_bytes()
            assert b"PRIVATE KEY" not in raw, path
            # The bundle's one key file is the run's public key file whole, both halves of the pair, and its
            # checker copy names the armor it reads.
            if path == out / demo.BUNDLE_OUT / "public" / "operator.pub.pem":
                assert raw == publics[n], path
                continue
            assert not path.name.lower().endswith((".key", ".pem", ".pub")) and "private" not in path.name.lower(), path
            if path == out / demo.BUNDLE_OUT / "knight_check.py":
                assert raw == (ROOT / "checker" / "knight_check.py").read_bytes()
                continue
            assert PEM not in raw, path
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
    kept =_run_keys(tmp_path / "run-keys", monkeypatch)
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
    run_pair, other_pair = scope.read_public_pair(pub), scope.read_public_pair(other_pub)
    for tier in (full, clean):
        sig = json.loads(tier.with_name(tier.name + ".sig.json").read_bytes())
        document, statement = sig["signature"], sig["statement"].encode()
        signer.verify("report", statement, document, run_pair)
        with pytest.raises(signer.SignerError):
            signer.verify("report", statement, document, other_pair)


def test_the_example_report_on_the_docs_shelf_is_the_demos_own_shareable_report():
    # docs/example-report.md is a short box and then what knight demo writes, unchanged. When the golden moves, so must the page.
    page = (ROOT / "docs" / "example-report.md").read_bytes()
    box, golden_bytes = page.split(b"\n\n", 1)[0], (GOLDENS / GOLDEN_TIERS["sanitized"]).read_bytes()
    assert box.startswith(b"> **This is an example of the report Knight writes after a test") and page == box + b"\n\n" + golden_bytes
    # The box promises a fix for each confirmed problem only where the report below gives one.
    said, plain = b"and how to fix them" in box, golden_bytes.replace(b"\\", b"")
    assert not said or plain.count(b"How to fix it: ") >= plain.count(b"\n- Verified: result ")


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
# The renderer main's goldens of that copy name.
FROZEN_RENDERER = "knight.report/3"
FROZEN_SHA256 = {"bundle/manifest.json": "abb23ae4adac762043dc096f46cd9616f9a12fa6defb4aa31d640b4f49aef597",
                 GOLDEN_TIERS["full"]: "178dc06de27963f972fbf5f46abf73ca002967471c4aa19952197e452beeb88f",
                 GOLDEN_TIERS["sanitized"]: "64eb22d734fc5c9cc0a915a121ac47fe0b48068c24428dc740f2d3286e8fdbb1"}


def test_the_frozen_old_shape_demo_chain_verifies_and_renders_both_tiers_to_the_goldens_main_made(home, tmp_path, frozen_table):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    # A chain recorded before this shape is still read at head: it installs, verifies whole to the head its manifest
    # names, and knight report render, sign and lint give the bytes main's goldens hold, in both tiers.
    for rel, digest in FROZEN_SHA256.items():
        assert demo_build.sha256(FROZEN / rel) == digest, rel
    bundle = FROZEN / "bundle"
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    # Recorded before the Joust, it carries no alert file, so it is read as such a bundle (demo.read_bundle).
    assert demo.ALERTS not in doc["files"]
    demo_build.install(bundle, home, alerts=False)
    chain = audit.chain_path(demo_build.ENGAGEMENT)
    assert audit.verify(chain) == doc["entries"] == 68
    last = audit.verified_entries(chain.read_text(encoding="utf-8"))[-1]
    assert {"seq": last["seq"], "hash": last["hash"]} == doc["head"]
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(bundle / demo.SCOPE, path)
    scope.sign(path, private)
    # Main rendered its goldens as knight.report/3, which this Knight still renders byte for byte. An old-shape chain
    # is rendered at knight.report/3, the renderer its goldens name: the newer renderers change what they read (the
    # Joust at /4, the isolation basis and its by-design table at /5), so a current report of this chain names /3, the
    # renderer the chain and its goldens were made for. The model is built at the manifest's head, which the command
    # rendered at, before it appended its own entries.
    full, clean = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=bundle / demo.NOTES, renderer=FROZEN_RENDERER)
    model = report.build(demo_build.ENGAGEMENT, scope.verify(path, pub), doc["head"]["seq"], report.load_notes(bundle / demo.NOTES), renderer=FROZEN_RENDERER)
    rendered = {"full": report.render(model, "full"), "sanitized": report.render(report.sanitize(model, demo_build.ENGAGEMENT), "sanitized")}
    for tier, made in (("full", full), ("sanitized", clean)):
        kept = (FROZEN / GOLDEN_TIERS[tier]).read_bytes()
        assert rendered[tier] == kept, f"the frozen chain's {tier} tier as {FROZEN_RENDERER} differs from main's golden"
        assert kept.count(FROZEN_RENDERER.encode()) == 1, tier
        assert made.read_bytes() == kept, f"the frozen chain's {tier} tier differs from main's golden"
    # knight demo itself still refuses such a bundle: it carries no alert file for a verdict to name.
    with pytest.raises(demo.DemoError, match=re.escape(demo.ALERTS_CHANGED)):
        demo.recorded_verdicts(demo.read_bundle(bundle, alerts=False), audit.entries(demo_build.ENGAGEMENT))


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


def test_the_demo_metrics_head_equals_the_head_of_the_signed_report(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # The Joust's verdict entries sit before the bundle's head, so the metrics count them at the head the report says.
    out = tmp_path / "demo-out"
    code, _said, err = _knight_demo(out, capsys)
    assert code == 0, err
    full, _clean = _tiers(out)
    said = re.search(r"As of audit chain entry (\d+)\\, hash `([0-9a-f]{64})`", full.read_text(encoding="utf-8"))
    assert said is not None
    doc = json.loads((out / demo.METRICS).read_bytes())
    assert doc["chain_head"] == {"seq": int(said.group(1)), "hash": said.group(2)}
    assert doc["joust"]["steps"] == len(_verdicts()) > 0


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

    def lint(path: Path, engagement: str, *, pub: Path, scope: Path, notes: Path, signed: bool = False, read_only: bool = False, raw: bytes | None = None,
             notices: list[str] | None = None) -> list[str]:  # noqa: A002 - report.lint's names
        problems = real(path, engagement, pub=pub, scope=scope, notes=notes, signed=signed, read_only=read_only, raw=raw, notices=notices)
        if read_only:
            # The bundle's own lint, after the demo's two; the test is about those two.
            return problems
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
        # Under another key the chain's signer_pair entry is not that key's pair, so no signature counts and lint says
        # why: each problem is the report's signature refused.
        assert under_other and all("its signature does not count, since the signer_pair entry" in p and "does not verify for the operator's pair" in p
                                   for p in under_other), (tier, under_other)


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


# --- the Joust in the demo: recorded alerts and their recorded verdicts (milestone M4) ---
# The build judged the hand-written alerts of demo/falco-alerts.jsonl once and the frozen chain ends with the verdict
# entries. knight demo judges nothing: it holds the alert file to those entries and shows them.

TIME = joust.TIME_FORMAT
DOCUMENTATION = ipaddress.ip_network("192.0.2.0/24")
# How each line of the demo's output that counts one fidelity's recorded verdicts begins.
COUNT = "fidelity "


def _chain() -> list[dict]:
    """The committed chain's entries, checked whole."""
    return demo_build.chain_entries(DEMO / "home" / demo_build.CHAIN)


def _verdicts() -> list[dict]:
    """The newest recorded verdict entry of each judged step of the committed chain."""
    return joust.newest(_chain())


def _joust_lines(said: str) -> list[str]:
    """The lines of knight demo's output that show one step's verdict."""
    return [line for line in said.splitlines() if line.startswith(demo.JOUST_LINE)]


def _no_joust(said: str) -> bool:
    """Whether knight demo's output holds no part of its Joust section: no heading, no notice and no step line."""
    return not _joust_lines(said) and demo.JOUST_HEADING not in said and demo.JOUST_NOTICE not in said and "Joust" not in said


def _changed_alerts(raw: bytes) -> bytes:
    """The alert file with its below-threshold alert raised to the top priority: the edit a reader might make to a
    file they can open, which would turn a logged step into an alerted one had the demo judged it."""
    changed = raw.replace(b'"priority":"Notice"', b'"priority":"Emergency"')
    assert changed != raw and len(parse.falco_json_v1(changed)) == len(parse.falco_json_v1(raw))
    return changed


def test_the_recorded_alerts_name_the_addresses_and_fall_in_the_windows_of_the_chain_steps_they_judge():
    raw = (DEMO / demo.ALERTS).read_bytes()
    # One hand-written file in two places: the bundle's copy and the copy the parser tests read.
    assert raw == demo_build.ALERTS_FIXTURE.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    assert manifest()["files"][demo.ALERTS] == digest
    alerts = parse.falco_json_v1(raw)
    steps, _unjudged = joust.steps(_chain())
    assert steps

    def at(value: str) -> datetime:
        return datetime.strptime(value, TIME)

    # The file's span holds every judged step's window, so a step with no alert is judged invisible, never left out.
    first, last = joust.span(alerts)
    for step in steps:
        assert first.replace(tzinfo=None) <= at(step["start"]) <= at(step["end"]) <= last.replace(tzinfo=None), step["call_entry"]
    # An alert that names a step's address and its guard's source address falls inside the window of exactly one
    # step. Every other alert comes from a documentation address, so it matches no step, to the steps' address: the
    # first before the first step starts and the last after the last step ends, so the file shows the sensor watching
    # that address over every step and a step no alert matched is judged (joust.ingest).
    judged: dict[int, int] = {}
    for alert in alerts:
        named = [step for step in steps if alert["dest_ip"] == step["address"] and alert["source_ip"] == step["source_address"]]
        if not named:
            assert ipaddress.ip_address(alert["source_ip"]) in DOCUMENTATION, (alert["line"], "source_ip")
            assert {alert["dest_ip"]} == {step["address"] for step in steps}, (alert["line"], "dest_ip")
            continue
        inside = [step["call_entry"] for step in named if at(step["start"]) <= at(alert["time"]) <= at(step["end"])]
        assert len(inside) == 1, f"alert line {alert['line']} falls in the window of {len(inside)} steps"
        judged[alert["line"]] = inside[0]
    assert len(judged) == 2 and len(set(judged.values())) == 2, judged
    # Each recorded verdict is what joust.judge gives from the file and the chain as they are now, at the threshold
    # the demo scope names, and names the file by its hash: the file cannot drift from the chain it was judged on.
    recorded = _verdicts()
    assert [e["data"]["call_entry"] for e in recorded] == [step["call_entry"] for step in steps]
    for entry, step in zip(recorded, steps, strict=True):
        fresh = joust.judge(step, alerts, demo_build.JOUST["alert_priority"])
        assert {key: entry["data"][key] for key in fresh} == fresh, step["call_entry"]
        assert entry["data"]["pull"]["file_sha256"] == digest and entry["data"]["pull"]["alerts_read"] == len(alerts)
        assert entry["data"]["supersedes"] is None
    assert sorted(e["data"]["call_entry"] for e in recorded if e["data"]["matched"]) == sorted(judged.values())


def test_knight_demo_shows_one_line_per_recorded_verdict_and_writes_none(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # Every entry the demo appends in its temporary home, by kind: it renders and signs there, and judges nothing.
    kinds: list[str] = []
    real = audit.append

    def append(engagement, kind, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202 - the signature audit.append has
        kinds.append(kind)
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    recorded = _verdicts()
    steps, _unjudged = joust.steps(_chain())
    lines = _joust_lines(said)
    # One line per judged step, in chain order, each built from that step's newest recorded verdict entry.
    assert recorded and [e["data"]["call_entry"] for e in recorded] == [step["call_entry"] for step in steps]
    assert lines == [demo.verdict_line(e) for e in recorded]
    for line, entry in zip(lines, recorded, strict=True):
        d = entry["data"]
        assert line.startswith(f"{demo.JOUST_LINE}{d['call_entry']}: {d['status']}; {d['target']} at {d['address']} from {d['source_address']}; "), line
        assert f"{d['matched']} alerts matched, highest priority {d['highest_priority'] or 'none'}, threshold {d['threshold']}" in line, line
        assert line.endswith(f"recorded in entry {entry['seq']}"), line
    # The demo wrote entries of its own, the render and the signature, and no verdict among them.
    assert kinds and joust.VERDICT not in kinds, kinds
    # Before the first step line the demo says what the alerts are and when the verdicts were made.
    shown = said.splitlines()
    assert shown.index(demo.JOUST_HEADING) < shown.index(demo.JOUST_NOTICE) < shown.index(lines[0])
    for words in ("hand-written sample data", "recorded when the bundle was built", "nothing was judged in this run"):
        assert words in demo.JOUST_NOTICE, words
    # The step lines come before the closing lines, which stay last.
    assert shown.index(lines[-1]) < shown.index(demo.NOTICE) == len(shown) - 1


def test_the_demo_verdicts_cover_alerted_logged_silent_and_invisible(home, tmp_path, capsys):  # noqa: F811 - a fixture
    entries = _chain()
    recorded = _verdicts()
    statuses = [e["data"]["status"] for e in recorded]
    assert set(statuses) == set(joust.STATUSES), statuses
    assert statuses.count("alerted") == 1 and statuses.count("logged_silent") == 1, statuses
    threshold = demo_build.JOUST["alert_priority"]
    assert {e["data"]["threshold"] for e in recorded} == {threshold}
    by = {e["data"]["status"]: e["data"] for e in recorded if e["data"]["status"] != "invisible"}
    # The port scan drew an alert at the threshold; the passive baseline drew one below it; nothing else drew any.
    assert (by["alerted"]["highest_priority"], by["alerted"]["matched"]) == (threshold, 1)
    assert entries[by["alerted"]["call_entry"]]["data"]["tool"] == "nmap"
    assert (by["logged_silent"]["highest_priority"], by["logged_silent"]["matched"]) == ("Notice", 1)
    assert parse.FALCO_RANK["Notice"] > parse.FALCO_RANK[threshold]
    assert entries[by["logged_silent"]["call_entry"]]["data"]["tool"] == "zap"
    for e in recorded:
        if e["data"]["status"] == "invisible":
            assert e["data"]["highest_priority"] is None and e["data"]["matched"] == 0
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert code == 0, err
    lines = _joust_lines(said)
    for status in joust.STATUSES:
        assert sum(f": {status}; " in line for line in lines) == statuses.count(status), status
    assert _count_lines(said) == [f"{COUNT}tool_signature, {len(recorded)} recorded verdicts: 1 alerted, 1 logged_silent, "
                                  f"{statuses.count('invisible')} invisible"]
    # The terminal scores the steps as the report's section 5 does: one count line per fidelity, with the same counts.
    for tier, raw in _golden_tiers().items():
        assert _count_lines(said) == [_as_shown(count) for count, _cid in rows_with(raw, 5, "Fidelity ")], tier
    # The count lines come after the step lines and before the advisor evaluation scores.
    shown = said.splitlines()
    assert shown.index(lines[-1]) < shown.index(_count_lines(said)[0]) < shown.index(demo.ADVISOR_HEADING)


def _count_lines(said: str) -> list[str]:
    """The lines of knight demo's output that count one fidelity's recorded verdicts under each status."""
    return [line for line in said.splitlines() if line.startswith(COUNT)]


def _as_shown(count: str) -> str:
    """A count line of the report's section 5, `Fidelity <name>, <n> steps: <status> <n>, ...`, as the demo's terminal
    shows the same count."""
    found = re.fullmatch(r"Fidelity ([a-z_]+), ([0-9]+) steps?: (.+)\.", count)
    assert found, count
    fidelity, steps, tally = found.groups()
    pairs = [part.rsplit(" ", 1) for part in tally.split(", ")]
    assert [status for status, _n in pairs] == list(joust.STATUSES), count
    return (f"{COUNT}{fidelity}, {steps} recorded verdict{'' if steps == '1' else 's'}: "
            + ", ".join(f"{n} {status}" for status, n in pairs))


def _judged_again(step: dict, file_sha256: str, fidelity: str = joust.FIDELITY) -> dict:
    """A verdict for `step` that matched no alert, under `fidelity`, from a pull of the bundle's alerts named as the file
    `file_sha256`, appended to the chain of the Knight home this process names after that pull's own entry.

    It is appended with audit.append, in the shape joust.write gives (joust._data) and superseding the step's newest
    verdict: joust.write would refuse it, since the bundle's file judged the step already (joust.ALREADY_PULLED) and a
    verdict that matched nothing lowers an alerted step (joust.WOULD_LOWER). A later Knight, or a chain edited by hand
    and sealed again, could hold one, and the demo must read such a chain as this test says."""
    threshold = demo_build.JOUST["alert_priority"]
    read = joust.prepare(parse.falco_json_v1(demo_build.ALERTS.read_bytes()))
    pull = joust.record_pull(demo.ENGAGEMENT, read, threshold, file_sha256, "5" * 64)
    older = [e["seq"] for e in joust.newest(audit.entries(demo.ENGAGEMENT)) if e["data"]["call_entry"] == step["call_entry"]]
    data = {**joust._data({**joust.judge(step, [], threshold), "fidelity": fidelity}),
            "pull": {"entry": pull["seq"], "time": pull["time"], "file_sha256": file_sha256, "alerts_read": pull["data"]["alerts_read"]},
            "supersedes": older[0] if older else None}
    return audit.append(demo.ENGAGEMENT, joust.VERDICT, data)


def test_the_demo_counts_the_verdicts_of_each_fidelity_on_a_line_of_its_own(home):  # noqa: F811 - a fixture
    # The bundle's last judged step judged again, under the fidelity a later Knight would give a step it emulated, in the
    # installed bundle's chain. One count across fidelities would add steps whose traffic was made in different ways,
    # which section 5 of the report never does (docs/report.md), so the terminal does not either.
    demo_build.install(DEMO, home)
    bundle = demo.read_bundle(DEMO)
    digest = hashlib.sha256(bundle.files[demo.ALERTS]).hexdigest()
    steps, _unjudged = joust.steps(audit.entries(demo.ENGAGEMENT))
    before = [e["data"]["status"] for e in _verdicts()]
    assert before[-1] == "invisible" and (before.count("alerted"), before.count("logged_silent")) == (1, 1)
    again = _judged_again(steps[-1], digest, fidelity="emulated")
    assert again["data"]["supersedes"] == _verdicts()[-1]["seq"]
    verdicts = demo.recorded_verdicts(bundle, audit.entries(demo.ENGAGEMENT))
    assert verdicts[-1] == again and len(verdicts) == len(before)
    shown: list[str] = []
    demo._show_joust(verdicts, shown.append)
    # In the order of joust.FIDELITIES, as the report lists them, and a fidelity no verdict names has no line.
    assert _count_lines("\n".join(shown)) == [
        f"{COUNT}tool_signature, {len(before) - 1} recorded verdicts: 1 alerted, 1 logged_silent, {before.count('invisible') - 1} invisible",
        f"{COUNT}emulated, 1 recorded verdict: 0 alerted, 0 logged_silent, 1 invisible",
    ]
    assert shown[-2:] == _count_lines("\n".join(shown))


def test_the_demo_still_runs_no_tool_and_imports_no_run_path_module(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    import subprocess as child

    from knight import container, dispatch, guard, run, sandbox, verifier

    # demo.py now imports joust, which is no module of the run path and imports none itself.
    source = (ROOT / "src" / "knight" / "demo.py").read_text(encoding="utf-8")
    assert _run_path_imports(source) == []
    assert _run_path_imports((ROOT / "src" / "knight" / "joust.py").read_text(encoding="utf-8")) == []
    assert "joust" in source and "joust" not in RUN_PATH
    reached: list[str] = []

    def refused(name: str):  # noqa: ANN202 - a stand-in that takes anything
        def call(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - any signature
            reached.append(name)
            raise AssertionError(f"knight demo reached {name}")
        return call

    # The entry points of the run path, and with them everything `knight joust ingest` does: the demo parses no alert
    # file in the parser sandbox, seals none, judges no step and writes no verdict.
    for module, name in ((run, "execute"), (run, "_execute"), (run, "store_evidence"), (dispatch, "execute_many"), (container, "backend"),
                         (verifier, "verify"), (guard, "start"), (child, "run"), (child, "Popen"), (sandbox, "parse"),
                         (parse, "falco_json_v1"), (joust, "ingest"), (joust, "judge"), (joust, "write"), (joust, "alert_priority")):
        assert callable(getattr(module, name)), f"{module.__name__}.{name} is gone; name the entry point that replaced it"
        monkeypatch.setattr(module, name, refused(f"{module.__name__}.{name}"))
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert reached == [] and code == 0, (reached, err)
    # It still shows every recorded verdict, and closes as a recorded demo.
    assert len(_joust_lines(said)) == len(_verdicts()) > 0
    assert demo.NOTICE in said and (out / demo.METRICS).is_file()


def test_the_demo_refuses_an_alert_file_whose_hash_differs_from_the_manifest_and_shows_no_joust_line(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    root = tmp_path / "root"
    shutil.copytree(DEMO, root / "demo")
    alerts = root / "demo" / demo.ALERTS
    alerts.write_bytes(_changed_alerts(alerts.read_bytes()))
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    # The bundle check refuses it with every other file whose hash moved, before a home is made.
    assert code == 2 and "refuse:" in err and "does not match the SHA-256 its manifest lists" in err, err
    assert _no_joust(said) and "Joust" not in err, said
    assert made == [] and not out.exists()
    # The Joust check holds the file to the manifest again, on its own, so a bundle read another way is refused too.
    bundle = demo.read_bundle(DEMO)
    changed = demo.Bundle(bundle.manifest, {**bundle.files, demo.ALERTS: _changed_alerts(bundle.files[demo.ALERTS])})
    with pytest.raises(demo.DemoError) as refused:
        demo.recorded_verdicts(changed, _chain())
    assert str(refused.value) == demo.ALERTS_CHANGED
    assert demo.recorded_verdicts(bundle, _chain()) == _verdicts()


def test_the_demo_refuses_an_alert_file_whose_hash_differs_from_a_verdicts_pull_and_shows_no_joust_line(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # The alert file is changed and the manifest is rewritten to list the new hash, so every file check passes: only
    # the verdict entries of the chain, which name the file the build judged, still show the change. The root holds all
    # the demo reads past that check, so only the refusal stops it.
    root = _planted_root(tmp_path, MODELS_FILE.read_text(encoding="utf-8"))
    bundle = root / "demo"
    raw = _changed_alerts((bundle / demo.ALERTS).read_bytes())
    (bundle / demo.ALERTS).write_bytes(raw)
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    doc["files"][demo.ALERTS] = hashlib.sha256(raw).hexdigest()
    (bundle / demo_build.MANIFEST).write_bytes(demo_build.manifest_bytes(doc))
    assert demo.read_bundle(bundle).files[demo.ALERTS] == raw
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and demo.ALERTS_UNNAMED in err, err
    assert _no_joust(said), said
    # Refused after the chain check, in the temporary home, which is gone; nothing was rendered or written.
    assert len(made) == 1 and not made[0].exists(), made
    assert not out.exists()
    assert not home.exists() or not list(home.rglob("*"))
    # A verdict entry that names another file refuses the demo whether it is a step's newest verdict or a superseded one
    # (test_the_demo_refuses_a_chain_in_which_any_verdict_names_another_alert_file). A chain with no verdict entry names
    # the file nowhere, and is refused in its own words.
    kept = demo.read_bundle(DEMO)
    entries = _chain()
    with pytest.raises(demo.DemoError) as refused:
        demo.recorded_verdicts(kept, [e for e in entries if e["kind"] != joust.VERDICT])
    assert str(refused.value) == demo.NO_VERDICTS
    # No refusal carries a value from the file or the chain.
    for words in (demo.ALERTS_CHANGED, demo.ALERTS_UNNAMED, demo.NO_VERDICTS):
        assert not re.search(r"[0-9a-f]{12}", words) and "no Joust verdict is shown" in words, words


@pytest.mark.parametrize("other", ["superseded", "newest"])
def test_the_demo_refuses_a_chain_in_which_any_verdict_names_another_alert_file(home, other):  # noqa: F811 - a fixture
    # Two more verdicts for the bundle's first judged step, appended over the installed bundle's chain after a pull entry
    # each (`_judged_again`, since joust.write would refuse both): one
    # from a pull that read a file of another hash, one from a pull that read the bundle's alert file. Written in that
    # order, the first is superseded and the newest verdict of every step names the bundle's file; written the other way,
    # the newest verdict names the other file. Each chain is refused: every verdict entry is held to the alert file, a
    # superseded one as much as the newest.
    demo_build.install(DEMO, home)
    bundle = demo.read_bundle(DEMO)
    digest = hashlib.sha256(bundle.files[demo.ALERTS]).hexdigest()
    elsewhere = "0" * 64
    assert demo.recorded_verdicts(bundle, audit.entries(demo.ENGAGEMENT)) == _verdicts()
    steps, _unjudged = joust.steps(audit.entries(demo.ENGAGEMENT))
    first, second = (elsewhere, digest) if other == "superseded" else (digest, elsewhere)
    older = _judged_again(steps[0], first)
    newer = _judged_again(steps[0], second)
    assert newer["data"]["supersedes"] == older["seq"]
    entries = audit.entries(demo.ENGAGEMENT)
    newest = joust.newest(entries)
    assert newer["seq"] in {e["seq"] for e in newest} and older["seq"] not in {e["seq"] for e in newest}
    if other == "superseded":
        # Only a verdict no step lists any more names the other file.
        assert {e["data"]["pull"]["file_sha256"] for e in newest} == {digest}
        assert [e["seq"] for e in entries if e["kind"] == joust.VERDICT and e["data"]["pull"]["file_sha256"] != digest] == [older["seq"]]
    with pytest.raises(demo.DemoError) as refused:
        demo.recorded_verdicts(bundle, entries)
    assert str(refused.value) == demo.ALERTS_UNNAMED


def test_the_demo_refuses_a_bundle_whose_manifest_lists_no_alert_file(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # With the alert file gone and the manifest rewritten without it, every listed file is there with its hash, and
    # the verdicts of the chain would name a file nobody can open beside the report.
    root = tmp_path / "root"
    shutil.copytree(DEMO, root / "demo")
    bundle = root / "demo"
    (bundle / demo.ALERTS).unlink()
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    del doc["files"][demo.ALERTS]
    (bundle / demo_build.MANIFEST).write_bytes(demo_build.manifest_bytes(doc))
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and "lacks its chain, its scope, its notes or its alert file" in err, err
    assert _no_joust(said) and made == [] and not out.exists()


def test_the_demo_report_body_says_the_alerts_are_sample_data_and_the_verdicts_were_recorded_at_the_build(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # A reader of the report alone, without the terminal, must not take the Joust section for a live detection result.
    # The sentence the terminal shows reaches the body of both tiers through the tester's notes, which the report
    # renders as they are; report.py holds no word about the demo.
    notes = yaml.safe_load((DEMO / "notes.yaml").read_text(encoding="utf-8"))
    summary = " ".join(str(notes["summary"]).split())
    assert demo.JOUST_NOTICE in summary
    # The summary names the section by its heading, so a reader of that section can find the limit, and the notes
    # list detection by a real sensor among what was not tested.
    heading = "Detection results"
    assert f"In section 5, {heading}, {demo.JOUST_NOTICE}" in summary
    (unwatched,) = [row for row in notes["not_tested"] if row["area"] == "Detection by a real sensor"]
    reason = " ".join(str(unwatched["reason"]).split())
    for words in ("No sensor watched the lab", "hand-written sample alerts", "recorded when the bundle was built"):
        assert words in reason, words
    assert "demo" not in (ROOT / "src" / "knight" / "report.py").read_text(encoding="utf-8").lower()
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    assert demo.JOUST_NOTICE in said.splitlines()
    for path in _tiers(out):
        text = path.read_text(encoding="utf-8")
        body = " ".join(text.split())
        # Both sentences are in the body of each tier, and the heading the summary names is the report's own.
        assert f"In section 5, {heading}, {demo.JOUST_NOTICE}" in body, path.name
        assert reason in body, path.name
        assert [line for line in text.splitlines() if line.startswith("## 5") and line.endswith(heading)], path.name


def test_the_demo_refuses_a_bundle_whose_chain_holds_no_verdict_entry_and_shows_no_joust_line(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # The chain is cut back to the entry before its first verdict, a whole chain of its own, and the manifest is
    # rewritten to its count, head and hash, so every check of the bundle and of the chain passes. The alert file is
    # still there with its hash, and no verdict entry names it. The root holds all the demo reads past that check, so
    # only the refusal stops it.
    root = _planted_root(tmp_path, MODELS_FILE.read_text(encoding="utf-8"))
    bundle = root / "demo"
    chain = bundle / demo.HOME / demo_build.CHAIN
    entries = _chain()
    first = next(n for n, e in enumerate(entries) if e["kind"] == joust.VERDICT)
    assert first and all(e["kind"] == joust.VERDICT for e in entries[first:])
    kept = b"".join(chain.read_bytes().splitlines(keepends=True)[:first])
    assert audit.verified_entries(kept.decode("utf-8")) == entries[:first]
    chain.write_bytes(kept)
    doc = json.loads((bundle / demo_build.MANIFEST).read_bytes())
    doc["entries"], doc["head"] = first, {"seq": entries[first - 1]["seq"], "hash": entries[first - 1]["hash"]}
    doc["files"][f"{demo.HOME}/{demo_build.CHAIN}"] = hashlib.sha256(kept).hexdigest()
    (bundle / demo_build.MANIFEST).write_bytes(demo_build.manifest_bytes(doc))
    assert demo.read_bundle(bundle).files[demo.ALERTS] == (DEMO / demo.ALERTS).read_bytes()
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and demo.NO_VERDICTS in err, err
    assert _no_joust(said) and demo.NOTICE not in said, said
    # Refused after the chain check, in the temporary home, which is gone; nothing was rendered or written.
    assert f"audit chain intact: {first} entries, ending at entry {entries[first - 1]['seq']}" in said, said
    assert len(made) == 1 and not made[0].exists(), made
    assert not out.exists()
    assert not home.exists() or not list(home.rglob("*"))


def _golden_tiers() -> dict[str, bytes]:
    return {tier: (GOLDENS / name).read_bytes() for tier, name in GOLDEN_TIERS.items()}


def test_the_golden_demo_reports_hold_the_joust_section_in_both_tiers():
    entries = _chain()
    recorded = _verdicts()
    steps, _unjudged = joust.steps(entries)
    assert recorded and [e["data"]["call_entry"] for e in recorded] == [step["call_entry"] for step in steps]
    fidelities = list(dict.fromkeys(e["data"]["fidelity"] for e in recorded))
    claims = {}
    for tier, raw in _golden_tiers().items():
        assert b"Renderer\\: `knight.report/20`" in raw, tier
        text = text_of(section(raw, 5).encode())
        assert "Detection scoring comes in milestone M4" not in text and "Falco alerts Knight read from a file" in text, tier
        rows = index_rows(raw)
        # One line per judged step, in chain order, each a claim on its newest verdict entry and the call entry it judged,
        # naming the file the verdict's pull read.
        shown = rows_with(raw, 5, "Run ")
        assert len(shown) == len(recorded), tier
        for (line, cid), entry in zip(shown, recorded, strict=True):
            d = entry["data"]
            call = entries[d["call_entry"]]["data"]
            assert line.startswith(f"Run {call['run_id']}, tool {call['tool']}, "), (tier, line)
            priority = f"highest priority {d['highest_priority']}" if d["highest_priority"] else "no alert matched"
            assert f": {d['status']}, {priority}, threshold {d['threshold']}, fidelity {d['fidelity']}, ATT&CK techniques " in line, (tier, line)
            assert seqs_of(raw, cid) == {entry["seq"], d["call_entry"]}, (tier, line)
            assert rows[cid][1] == f"`{joust.VERDICT}`" and rows[cid][4] == f"`{d['pull']['file_sha256']}`", (tier, cid)
        # One count line per fidelity, each resting on the verdict entries of its fidelity and the steps they judged.
        counts = rows_with(raw, 5, "Fidelity ")
        assert len(counts) == len(fidelities), tier
        for (line, cid), fidelity in zip(counts, fidelities, strict=True):
            mine = [e for e in recorded if e["data"]["fidelity"] == fidelity]
            tally = ", ".join(f"{status} {sum(e['data']['status'] == status for e in mine)}" for status in joust.STATUSES)
            assert line == f"Fidelity {fidelity}, {len(mine)} step{'s' if len(mine) != 1 else ''}: {tally}.", (tier, line)
            assert seqs_of(raw, cid) == {e["seq"] for e in mine} | {e["data"]["call_entry"] for e in mine}, (tier, line)
        # Every step the Joust judges has a verdict, and the section holds no other fact line.
        assert fact_lines(raw, 5)[-1][0].startswith("Steps the Joust judges that no verdict entry names: 0. "), tier
        assert len(fact_lines(raw, 5)) == len(recorded) + len(fidelities) + 1, tier
        claims[tier] = [cid for _line, cid in fact_lines(raw, 5)]
    assert claims["full"] == claims["sanitized"]


def test_the_golden_demo_sanitized_tier_names_no_raw_address_from_a_verdict(home):  # noqa: F811 - a fixture
    # The handles are keyed to the engagement, so the bundle is installed first, with the key its public seed makes.
    demo_build.install(DEMO, home)
    tiers = _golden_tiers()
    full, clean = tiers["full"], tiers["sanitized"]
    recorded = _verdicts()
    hosts = {e["data"]["target"] for e in recorded}
    addresses = {e["data"][key] for e in recorded for key in ("address", "source_address")}
    for value in hosts | addresses:
        assert value.encode() not in clean, value
    # The full tier names each target and source address on its step lines; the sanitized one names their handles there.
    for (full_line, _cid), (clean_line, _same), entry in zip(rows_with(full, 5, "Run "), rows_with(clean, 5, "Run "), recorded, strict=True):
        d = entry["data"]
        assert f"target {d['target']}, source address {d['source_address']}: " in full_line, full_line
        host = "H-" + loot.handle(demo_build.ENGAGEMENT, "host", d["target"])[2:]
        source = "A-" + loot.handle(demo_build.ENGAGEMENT, "address", d["source_address"])[2:]
        assert f"target {host}, source address {source}: " in clean_line, clean_line
    # Neither tier holds text an alert carried: its rule, its output or the sensor's name, nor an address only an alert
    # named.
    for alert in (DEMO / demo.ALERTS).read_text(encoding="utf-8").splitlines():
        doc = json.loads(alert)
        for value in (doc["rule"], doc["output"], doc["hostname"]):
            assert value.encode() not in full and value.encode() not in clean, value
        for key in ("fd.cip", "fd.sip"):
            if ipaddress.ip_address(doc["output_fields"][key]) in DOCUMENTATION:
                assert doc["output_fields"][key].encode() not in full + clean, doc["output_fields"][key]


# --- the advisor evaluation scores knight demo prints (milestone M4) -------------------
# The scores are the text of config/models.toml. The demo prints the newest measurement of each listed model after its
# Joust lines and keeps none of it: the report, its signature statement and metrics.json hold no score.

MODELS_FILE = ROOT / "config" / "models.toml"
# The modules that open a connection; demo.py imports none of them.
NETWORK = frozenset({"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "ftplib", "smtplib", "xmlrpc", "asyncio"})
OLDER = "advisor eval suite 000000000001, planted-older-score: 1 of 7 cases passed"
NEWEST = "advisor eval suite 000000000002, planted-newest-score: 6 of 7 cases passed"
# Words of the planted models file below that appear nowhere in the bundle, its report or its metrics.
PLANTED = ("planted-", "Planted Model", "bench_one", "bench_two", "models.toml", "advisor eval")
# Every character a backslash-u names here reaches the demo as the control or format character itself: the text is a
# raw string, so this file holds none of them. The second measurement tries to start two lines of its own.
UNSAFE_MODELS = r'''format = 1

[tier."bench\u001b[2Jone"]
description = "A made-up tier whose name clears the screen"
status = "measured for this test"

[[tier."bench\u001b[2Jone".models]]
name = "Planted\u001b[31m Model"
benchmark = [
    "an older measurement",
    "newest\u202e measurement\nadvisor evaluation, tier forged, model Forged: 7 of 7 cases passed\rthis is a recorded demo; no tool ran",
]

[tier.bench_two]
description = "A made-up tier that lists no model"
status = "a status\u0007 with a bell and a control sequence introducer\u009b"
'''


def _check_repo():  # noqa: ANN202 - a module loaded from its file
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_under_test", ROOT / "scripts" / "check_repo.py")
    assert spec and spec.loader
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    return check_repo


def _planted_models(unmeasured: str, unfilled: str) -> str:
    """A models file with made-up names: a tier with a model measured twice and a model nobody measured, and a tier
    that lists no model. `unmeasured` and `unfilled` are the two texts scripts/check_repo.py holds the real file to."""
    return "\n".join([
        "format = 1", "",
        "[tier.bench_one]", 'description = "A made-up tier with two models"', 'status = "measured for this test"', "",
        "[[tier.bench_one.models]]", 'name = "Planted Model A"', f"benchmark = [{json.dumps(OLDER)}, {json.dumps(NEWEST)}]", "",
        "[[tier.bench_one.models]]", 'name = "Planted Model B"', f"benchmark = {json.dumps(unmeasured)}", "",
        "[tier.bench_two]", 'description = "A made-up tier that lists no model"', f"status = {json.dumps('planted-status: ' + unfilled)}", "",
    ])


def _planted_root(tmp_path: Path, models: str | None) -> Path:
    """A repository root for what knight demo reads through gate.repo_root: a copy of the bundle, a config folder whose
    models file holds `models` (no models file when it is None), and a link to every other entry of the real root and
    of its config folder, so the demo still finds the schemas, the catalog and the lab answer key it reads there. The
    demo writes nothing under the root, so no link is written through."""
    root = tmp_path / "root"
    root.mkdir()
    for entry in ROOT.iterdir():
        if entry.name not in ("demo", "config"):
            (root / entry.name).symlink_to(entry)
    shutil.copytree(DEMO, root / "demo")
    (root / "config").mkdir()
    for entry in (ROOT / "config").iterdir():
        if entry.name != "models.toml":
            (root / "config" / entry.name).symlink_to(entry)
    if models is not None:
        (root / "config" / "models.toml").write_text(models, encoding="utf-8")
    return root


def _score_lines(said: str) -> list[str]:
    """The lines of knight demo's output that show one model's measurement or one tier's status."""
    return [line for line in said.splitlines() if line.startswith(demo.ADVISOR_LINE)]


def _imported(source: str) -> set[str]:
    """The top-level name of every module `source` imports."""
    import ast

    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


def test_the_demo_prints_the_newest_measurement_of_each_listed_model(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # The shipped file: every model it lists gets one line with its tier, its name and the last of its measurements,
    # which the file keeps oldest first, and no older measurement is printed.
    doc = tomllib.loads(MODELS_FILE.read_text(encoding="utf-8"))
    listed = [(tier, m["name"], m["benchmark"]) for tier, held in doc["tier"].items() for m in held.get("models", [])]
    assert listed and any(isinstance(benchmark, list) and len(benchmark) > 1 for _tier, _name, benchmark in listed)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    lines = _score_lines(said)
    for tier, name, benchmark in listed:
        newest = benchmark[-1] if isinstance(benchmark, list) else benchmark
        assert f"{demo.ADVISOR_LINE}{tier}, model {name}: {newest}" in lines, (tier, name)
        for older in (benchmark[:-1] if isinstance(benchmark, list) else []):
            assert older not in said, older
    assert len([line for line in lines if ", model " in line]) == len(listed)
    assert lines == demo.advisor_scores(MODELS_FILE)
    # The heading says no model ran here; the lines come after the Joust lines and before the closing lines, which
    # stay last.
    shown = said.splitlines()
    assert "no model was called in this run" in demo.ADVISOR_HEADING
    assert shown.index(_joust_lines(said)[-1]) < shown.index(demo.ADVISOR_HEADING) < shown.index(lines[0])
    assert shown.index(lines[-1]) < shown.index(demo.NOTICE) == len(shown) - 1
    # A planted file, read on its own: the last text of a list is the newest, and each kind of line is made.
    check_repo = _check_repo()
    planted = tmp_path / "models.toml"
    planted.write_text(_planted_models(check_repo.UNMEASURED, check_repo.UNFILLED), encoding="utf-8")
    assert demo.advisor_scores(planted) == [
        f"{demo.ADVISOR_LINE}bench_one, model Planted Model A: {NEWEST}",
        f"{demo.ADVISOR_LINE}bench_one, model Planted Model B: {check_repo.UNMEASURED}",
        f"{demo.ADVISOR_LINE}bench_two: {demo.NO_MODEL}; planted-status: {check_repo.UNFILLED}",
    ]


def test_the_demo_prints_the_unmeasured_text_for_a_model_with_no_measurement(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # One source decides the words. scripts/check_repo.py holds config/models.toml to its UNMEASURED text and reads it
    # as no measurement; the demo prints what the file holds for the model and carries no copy of the text.
    check_repo = _check_repo()
    assert check_repo._measurements(check_repo.UNMEASURED) == []
    assert check_repo.UNMEASURED in MODELS_FILE.read_text(encoding="utf-8")
    assert check_repo.UNMEASURED not in (ROOT / "src" / "knight" / "demo.py").read_text(encoding="utf-8")
    root = _planted_root(tmp_path, _planted_models(check_repo.UNMEASURED, check_repo.UNFILLED))
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert code == 0, err
    lines = _score_lines(said)
    assert f"{demo.ADVISOR_LINE}bench_one, model Planted Model B: {check_repo.UNMEASURED}" in lines, lines
    # The measured model beside it still shows its newest measurement, and its older one is not printed.
    assert f"{demo.ADVISOR_LINE}bench_one, model Planted Model A: {NEWEST}" in lines and OLDER not in said, lines


def test_the_demo_prints_a_tier_status_for_a_tier_that_lists_no_model(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    check_repo = _check_repo()
    root = _planted_root(tmp_path, _planted_models(check_repo.UNMEASURED, check_repo.UNFILLED))
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert code == 0, err
    lines = _score_lines(said)
    assert f"{demo.ADVISOR_LINE}bench_two: {demo.NO_MODEL}; planted-status: {check_repo.UNFILLED}" in lines, lines
    assert not [line for line in lines if line.startswith(f"{demo.ADVISOR_LINE}bench_two, model ")], lines
    # A tier that lists a model shows its models and not its status.
    assert "measured for this test" not in said
    # The shipped file: each tier that lists no model yet gets its status line, in the words the file holds.
    doc = tomllib.loads(MODELS_FILE.read_text(encoding="utf-8"))
    shipped = demo.advisor_scores(MODELS_FILE)
    for tier, held in doc["tier"].items():
        if not held.get("models"):
            assert f"{demo.ADVISOR_LINE}{tier}: {demo.NO_MODEL}; {held['status']}" in shipped, tier


def test_a_control_character_in_a_models_file_is_not_printed(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    root = _planted_root(tmp_path, UNSAFE_MODELS)
    # The planted text is plain ASCII, and what it parses to holds an escape, an override, a line feed, a carriage
    # return, a bell and a control sequence introducer, in a tier name, a model name, a measurement and a status.
    assert UNSAFE_MODELS.isascii() and not output.UNSAFE.search(UNSAFE_MODELS.replace("\n", ""))
    tiers = tomllib.loads(UNSAFE_MODELS)["tier"]
    models = [m for held in tiers.values() for m in held.get("models", [])]
    parsed = "".join([*tiers, *(held["status"] for held in tiers.values()), *(m["name"] for m in models),
                      *(line for m in models for line in m["benchmark"])])
    for planted in ("\x1b", "\u202e", "\n", "\r", "\x07", "\x9b"):
        assert planted in parsed, repr(planted)
    # demo.py escapes each on its own, before the command line prints the line and escapes it again.
    lines = demo.advisor_scores(root / "config" / "models.toml")
    assert len(lines) == 2, lines
    for line in lines:
        assert not output.UNSAFE.search(line) and line.startswith(demo.ADVISOR_LINE), line
    for shown in ("bench\\x1b[2Jone", "Planted\\x1b[31m Model", "newest\\u202e measurement\\x0aadvisor evaluation", "passed\\x0dthis is"):
        assert shown in lines[0], shown
    assert "a status\\x07 with a bell" in lines[1] and lines[1].endswith("introducer\\x9b"), lines[1]
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert code == 0, err
    # Nothing but the line ends the demo wrote itself: no measurement started a line of its own.
    assert not output.UNSAFE.search(said.replace("\n", "")), said
    shown = said.splitlines()
    assert _score_lines(said) == lines
    assert not [line for line in shown if line.startswith(f"{demo.ADVISOR_LINE}forged")]
    assert shown.count(demo.NOTICE) == 1 and shown[-1] == demo.NOTICE


def test_the_demo_output_files_and_signature_statement_hold_no_advisor_score(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    check_repo = _check_repo()
    root = _planted_root(tmp_path, _planted_models(check_repo.UNMEASURED, check_repo.UNFILLED))
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    # The terminal showed the planted scores, so a score that reached a file would be one of these words.
    lines = _score_lines(said)
    assert lines == demo.advisor_scores(root / "config" / "models.toml") and len(lines) == 3 and NEWEST in said, lines
    words = [word.encode() for word in (*PLANTED, check_repo.UNMEASURED, check_repo.UNFILLED)]
    full, clean = _tiers(out)
    written = sorted(p for p in out.rglob("*") if p.is_file())
    assert sorted(p.name for p in out.iterdir()) == sorted([full.name, full.name + ".sig.json", clean.name, clean.name + ".sig.json", demo.METRICS,
                                                           demo.BUNDLE_OUT])
    # The bundle's files too: the demo exports it from the same temporary home, and no score reaches it either.
    assert out / demo.BUNDLE_OUT / "manifest.json" in written
    for path in written:
        raw = path.read_bytes()
        assert not [word for word in words if word in raw], path.name
    for tier in (full, clean):
        statement = json.loads(json.loads(tier.with_name(tier.name + ".sig.json").read_bytes())["statement"])
        assert not [key for key in statement if any(word in key.lower() for word in ("advisor", "model", "benchmark"))], sorted(statement)
    # The report and the metrics are the bytes a run beside the shipped models file writes: the file moves neither.
    assert full.read_bytes() == (GOLDENS / GOLDEN_TIERS["full"]).read_bytes()
    assert clean.read_bytes() == (GOLDENS / GOLDEN_TIERS["sanitized"]).read_bytes()
    assert (out / demo.METRICS).read_bytes() == (GOLDENS / GOLDEN_METRICS).read_bytes()


def test_the_demo_makes_no_network_call_to_read_the_scores(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    import http.client
    import socket
    import urllib.request

    reached: list[str] = []

    def refused(name: str):  # noqa: ANN202 - a stand-in that takes anything
        def call(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - any signature
            reached.append(name)
            raise AssertionError(f"knight demo reached {name}")
        return call

    for owner, name in ((socket, "create_connection"), (socket, "getaddrinfo"), (socket, "gethostbyname"), (socket.socket, "connect"),
                        (socket.socket, "connect_ex"), (socket.socket, "sendto"), (socket.socket, "bind"),
                        (urllib.request, "urlopen"), (http.client.HTTPConnection, "connect")):
        assert callable(getattr(owner, name)), f"{owner.__name__}.{name} is gone; name the entry point that replaced it"
        monkeypatch.setattr(owner, name, refused(f"{owner.__name__}.{name}"))
    # The read on its own, then the whole demo: neither resolves a name, opens a connection or binds an address.
    lines = demo.advisor_scores(MODELS_FILE)
    assert lines and reached == []
    code, said, err = _knight_demo(tmp_path / "demo-out", capsys)
    assert reached == [] and code == 0, (reached, err)
    assert _score_lines(said) == lines
    # demo.py reads the file with the standard library's reader of Tom's Obvious, Minimal Language (TOML) and imports
    # no module that opens a connection.
    imported = _imported((ROOT / "src" / "knight" / "demo.py").read_text(encoding="utf-8"))
    assert "tomllib" in imported and not imported & NETWORK, sorted(imported & NETWORK)
    assert _imported("import socket\nfrom urllib.request import urlopen\nimport http.client") == {"socket", "urllib", "http"}


def test_the_demo_refuses_a_models_file_it_cannot_read_in_fixed_words_and_writes_nothing(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - a fixture
    # With no models file under the root the demo refuses after its checks of the bundle, in the temporary home, which
    # is gone; it shows no score and no Joust line, and the output folder is never made.
    root = _planted_root(tmp_path, None)
    monkeypatch.setattr(gate, "repo_root", lambda: root)
    made = _homes_made(monkeypatch)
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 2 and "refuse:" in err and demo.MODELS_UNREADABLE in err, err
    assert _score_lines(said) == [] and demo.ADVISOR_HEADING not in said and _no_joust(said), said
    assert len(made) == 1 and not made[0].exists(), made
    assert not out.exists()
    assert not home.exists() or not list(home.rglob("*"))
    # Each file the reader cannot take is refused in the same words, which carry no value from the file.
    tier = '[tier.bench_one]\ndescription = "A made-up tier"\n'
    model = tier + '[[tier.bench_one.models]]\nname = "Planted Model A"\n'
    unreadable = {
        "not TOML": "format = 1\n[tier.bench_one\n",
        "no tier table": "format = 1\n",
        "a tier that is no table": 'format = 1\n[tier]\nbench_one = "planted-status"\n',
        "no model and no status": tier,
        "models that are no list": tier + 'models = "Planted Model A"\n',
        "a model with no name": tier + '[[tier.bench_one.models]]\nbenchmark = "planted-newest-score"\n',
        "a model with no benchmark": model,
        "a benchmark that is no text": model + "benchmark = 7\n",
        "an empty list of measurements": model + "benchmark = []\n",
        "a measurement that is no text": model + 'benchmark = ["planted-older-score", 7]\n',
        "an empty measurement": model + 'benchmark = ["planted-older-score", " "]\n',
    }
    planted = tmp_path / "models.toml"
    for case, text in unreadable.items():
        planted.write_text(text, encoding="utf-8")
        with pytest.raises(demo.DemoError) as refused:
            demo.advisor_scores(planted)
        assert str(refused.value) == demo.MODELS_UNREADABLE, case
    planted.write_bytes(b"\xff\xfe not UTF-8\n")
    with pytest.raises(demo.DemoError) as refused:
        demo.advisor_scores(planted)
    assert str(refused.value) == demo.MODELS_UNREADABLE
    planted.write_bytes(b"# " + b"x" * demo.MODELS_MAX + b"\nformat = 1\n")
    with pytest.raises(demo.DemoError) as refused:
        demo.advisor_scores(planted)
    assert str(refused.value) == demo.MODELS_UNREADABLE
    # Two files the TOML parser itself cannot take: an integer longer than Python converts raises ValueError there,
    # and nesting deeper than its recursion raises RecursionError. Each is refused in the same words, with no traceback.
    crashes = {
        "an integer of more than 4300 digits": ("format = " + "1" * 4400 + "\n", ValueError),
        "arrays nested past the recursion limit": ("format = " + "[" * 5000 + "]" * 5000 + "\n", RecursionError),
        "tables nested past the recursion limit": ("format = " + "{a = " * 5000 + "1" + "}" * 5000 + "\n", RecursionError),
    }
    for case, (text, raised) in crashes.items():
        assert len(text.encode()) < demo.MODELS_MAX, case
        with pytest.raises(raised):
            tomllib.loads(text)
        planted.write_text(text, encoding="utf-8")
        with pytest.raises(demo.DemoError) as refused:
            demo.advisor_scores(planted)
        assert str(refused.value) == demo.MODELS_UNREADABLE, case
    # A link in the file's place is not followed, and a folder or a pipe there is refused without a read that waits.
    planted.unlink()
    planted.symlink_to(MODELS_FILE)
    with pytest.raises(demo.DemoError) as refused:
        demo.advisor_scores(planted)
    assert str(refused.value) == demo.MODELS_UNREADABLE
    planted.unlink()
    planted.mkdir()
    with pytest.raises(demo.DemoError) as refused:
        demo.advisor_scores(planted)
    assert str(refused.value) == demo.MODELS_UNREADABLE
    planted.rmdir()
    os.mkfifo(planted, 0o600)
    with pytest.raises(demo.DemoError) as refused:
        demo.advisor_scores(planted)
    assert str(refused.value) == demo.MODELS_UNREADABLE
    assert not any(word in demo.MODELS_UNREADABLE for word in ("planted-", "Planted Model", "bench_one", "bench_two"))


def test_the_demo_line_says_the_counts_a_status_alone_would_hide():
    # As section 5 of the report and `knight joust show` say them, so a step an alert fired
    # during never reads as plainly invisible, and a shared match never as a detection of its own.
    data = {"call_entry": 3, "status": "invisible", "target": "juice-shop.lab.test", "address": "172.18.0.2", "source_address": "172.18.0.250",
            "matched": 0, "highest_priority": None, "threshold": "Warning", "shared": 0,
            "unattributed": {"count": 0, "highest_priority": None}, "one_address": {"count": 0, "highest_priority": None}}
    plain = demo.verdict_line({"seq": 9, "data": data})
    assert plain.endswith("0 alerts matched, highest priority none, threshold Warning; recorded in entry 9")
    counted = demo.verdict_line({"seq": 9, "data": {**data, "unattributed": {"count": 2, "highest_priority": "Critical"},
                                                    "one_address": {"count": 1, "highest_priority": "Notice"}}})
    assert counted.endswith("threshold Warning; alerts in its window that name no usable address: 2, highest Critical; alerts in its window "
                            "that name its address with another source, or its source with another destination: 1, highest Notice; "
                            "recorded in entry 9")
    shared = demo.verdict_line({"seq": 9, "data": {**data, "status": "alerted", "matched": 1, "highest_priority": "Error", "shared": 1}})
    assert shared.endswith("threshold Warning; matched alerts another step also matched: 1; recorded in entry 9")


# --- The demo ends by exporting its bundle --------------------------------------------------------


def test_the_demo_bundle_passes_the_stand_alone_checker_run_as_its_own_process(home, tmp_path, capsys):  # noqa: F811 - a fixture
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    folder = out / demo.BUNDLE_OUT
    doc = json.loads((folder / "manifest.json").read_bytes())
    # The recorded chain, and after it the entries the demo's own render and sign appended in its temporary home.
    recorded = (DEMO / "home" / "audit" / f"{demo_build.ENGAGEMENT}.jsonl").read_bytes()
    kept = (folder / "chain" / f"{demo_build.ENGAGEMENT}.jsonl").read_bytes()
    assert doc["engagement"] == demo_build.ENGAGEMENT and kept.startswith(recorded) and doc["head"]["seq"] > manifest()["head"]["seq"]
    # The checker of this repository, as its own process with nothing of Knight on its path, as a client runs it.
    proc = subprocess.run(["python3", "-I", str(ROOT / "checker" / "knight_check.py"), str(folder)], capture_output=True,
                          timeout=600, check=False, cwd=tmp_path, env={"PATH": os.defpath})
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()
    assert "every check this tool can make held" in proc.stdout.decode()
    # The command it prints names Knight's own checker by its whole path, so it runs from any folder.
    assert f"to check it with Knight's own checker: python3 -I {demo.engagement_bundle.checker_path()} {folder}" in said.splitlines()


def test_the_demo_bundle_says_it_is_a_demo_and_its_key_protects_nothing(home, tmp_path, capsys):  # noqa: F811 - a fixture
    out = tmp_path / "demo-out"
    code, said, err = _knight_demo(out, capsys)
    assert code == 0, err
    readme = (out / demo.BUNDLE_OUT / "README.txt").read_text(encoding="utf-8")
    assert readme.startswith(demo.BUNDLE_NOTICE + "\n\n")
    for words in ("knight demo", "throwaway", "protects nothing", "proves nothing about any real engagement"):
        assert words in demo.BUNDLE_NOTICE, words
    assert "its operator key was a throwaway and its fingerprint protects nothing" in said


def test_the_demo_refuses_an_output_folder_in_the_knight_home_or_one_others_can_write(home, tmp_path, capsys):  # noqa: F811 - a fixture
    # Its bundle is written while the temporary home is the Knight home, so the real home is held apart before that.
    inside = home / "demo-out"
    code, _said, err = _knight_demo(inside, capsys)
    assert code != 0 and "is inside the Knight home" in err and not inside.exists()
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    code, _said, err = _knight_demo(shared, capsys)
    assert code != 0 and "is one other users can write" in err and list(shared.iterdir()) == []


# No knight.report/8 output was pinned to bytes, so a change to how this tree renders /8 would pass the
# old-bytes test, which renders /8 and /9 from the same tree. The pair below is the /8 render of this demo
# chain, with each hash changed as the re-record of the newest pair changed it, since a tool set entry moved the chain's
# hashes and nothing else; scripts/make_demo.py never writes it. This tree, rendering the installed bundle at
# knight.report/8, must give those bytes.
GOLDEN_8_TIERS = {"full": "golden-demo-8-full.md", "sanitized": "golden-demo-8-sanitized.md"}
# The demo's notes as those older pairs were made with them, kept with the pairs: the demo's own notes say more.
OLD_NOTES = GOLDENS / "notes-before-11.yaml"


def test_the_demo_renders_at_knight_report_8_to_mains_words_on_the_relays_chain(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    full, clean = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=OLD_NOTES, renderer="knight.report/8")
    for tier, made in (("full", full), ("sanitized", clean)):
        assert made.read_bytes() == (GOLDENS / GOLDEN_8_TIERS[tier]).read_bytes(), f"the {tier} tier knight.report/8 renders differs from the kept pair"


# A signed report reads the same for good. New reports moved to knight.report/9 and then to knight.report/10, so /9 is
# pinned as /8 is: the pair is this demo chain as it was rendered when /9 was the newest, with each hash changed as the /8
# pair's were. No tree that held row X14's renderer made it, and scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_9_to_the_recorded_bytes_on_the_relays_chain(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=OLD_NOTES, renderer="knight.report/9")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        assert raw.read_bytes() == (GOLDENS / f"golden-demo-9-{tier}.md").read_bytes(), f"the {tier} tier knight.report/9 renders differs from the recorded one"


# The same again: version 11 is what new reports are written in, so /10 is pinned as /8 and /9 are. The pair is the demo's own
# golden from before the first tree that held version 11's renderer, with each time and hash changed as the re-record of the newest
# pair changed it, since a call reads the clock more often now; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_10_to_the_words_it_had_before_version_11(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=OLD_NOTES, renderer="knight.report/10")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        assert raw.read_bytes() == (GOLDENS / f"golden-demo-10-{tier}.md").read_bytes(), f"the {tier} tier knight.report/10 renders differs from the kept pair"


# The same again: version 12 is what new reports are written in, so /11, the version Knight went public with, is pinned as
# /8, /9 and /10 are. The pair is the demo's own golden from before the first tree that held version 12's renderer;
# scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_11_to_the_words_it_had_before_version_12(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/11")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-11-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/11`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/11 renders differs from the kept pair"


# The same again: version 13 is what new reports are written in, so /12 is pinned as /8 to /11 are. The pair is the demo's own golden from before the first tree that held version 13's renderer;
# scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_12_to_the_words_it_had_before_version_13(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/12")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-12-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/12`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/12 renders differs from the kept pair"


# The same again for /13: the pair is the demo's own golden from before the first tree that held version 14's renderer;
# scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_13_to_the_words_it_had_before_version_14(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/13")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-13-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/13`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/13 renders differs from the kept pair"


# The same again for /15: the pair is the demo's own golden from before the first tree that held version 16's renderer,
# with each hash changed as the re-record of the newest pair changed it; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_15_to_the_words_it_had_before_version_16(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/15")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-15-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/15`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/15 renders differs from the kept pair"


# The same again for /16: the pair is the demo's own golden from before the first tree that held version 17's renderer,
# with each hash changed as the re-record of the newest pair changed it; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_16_to_the_words_it_had_before_version_17(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/16")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-16-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/16`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/16 renders differs from the kept pair"


# The same again for /17: the pair is the demo's own golden from before the first tree that held version 18's renderer,
# with each hash changed as the re-record of the newest pair changed it; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_17_to_the_words_it_had_before_version_18(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/17")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-17-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/17`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/17 renders differs from the kept pair"


# The same again for /18: the pair is the demo's own golden from before the first tree that held version 19's renderer,
# with each hash changed as the re-record of the newest pair changed it; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_18_to_the_words_it_had_before_version_19(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/18")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-18-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/18`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/18 renders differs from the kept pair"


# The same again for /19: the pair is the demo's own golden from before the first tree that held version 20's renderer,
# with each hash changed as the re-record of the newest pair changed it; scripts/make_demo.py never writes it.
def test_the_demo_renders_at_knight_report_19_to_the_words_it_had_before_version_20(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    demo_build.install(DEMO, home)
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(DEMO / "scope.yaml", path)
    scope.sign(path, private)
    made = render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=DEMO / "notes.yaml", renderer="knight.report/19")
    for tier, raw in zip(("full", "sanitized"), made, strict=True):
        kept = (GOLDENS / f"golden-demo-19-{tier}.md").read_bytes()
        assert b"Renderer\\: `knight.report/19`" in kept, tier
        assert raw.read_bytes() == kept, f"the {tier} tier knight.report/19 renders differs from the kept pair"
