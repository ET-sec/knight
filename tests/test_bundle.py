"""The engagement bundle's exporter (decision 0047): `knight.bundle` builds the folder a client checks with
checker/knight_check.py, with no Knight, no network and no trust in the operator's machine.

Each test sets up an engagement the way Knight's own run path writes one: a scan, three replays of one finding and the
verdict that verifies it, both tiers rendered at the head, and the pair signed with a throwaway operator key. The
checker's own tests build bundles by hand (tests/bundlefix.py); these hold the exporter to the same format.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import anchorfix
import bundlefix
from knight import allowances, anchor, audit, authorize, bundle, cli, passkey, paths, scope, signer
from softauth import SoftAuthenticator
from test_findings import ENGAGEMENT, csp_at_root, scan, three, three_verdict
from test_report import EXAMPLE, keys  # noqa: F401 - a fixture
from test_report import NOTES as COMMENTED
from test_run import home  # noqa: F401 - a fixture


# The notes of tests/test_report.py without their comments, which knight bundle export refuses.
NOTES = COMMENTED.with_name("notes-lab-bare.yaml")


@pytest.fixture
def signed(tmp_path, keys):  # noqa: F811 - the fixture above
    """The example lab scope without its comments, signed with a throwaway key: its path and the public key."""
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(yaml.safe_load(EXAMPLE.read_text(encoding="utf-8")), sort_keys=False), encoding="utf-8")
    scope.sign(path, keys[0])
    return path, keys[1]


@dataclass(frozen=True)
class Made:
    """An engagement with a rendered pair of tiers: the scope, the operator's two key files and both reports."""

    scope: Path
    pub: Path
    key: Path
    full: Path
    sanitized: Path


def _made(signed, keys, sign: bool = True) -> Made:
    report = importlib.import_module("knight.report")
    scan()
    finding = csp_at_root()
    three_verdict("finding_replayed", finding, three(finding, "10038-positive.jsonl"))
    path, pub = signed
    model = report.build(ENGAGEMENT, scope.verify(path, pub), None, report.load_notes(NOTES), public_key=pub)
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    if sign:
        report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=path, key=keys[0], pub=pub)
    return Made(path, pub, keys[0], kept["full"], kept["sanitized"])


@pytest.fixture
def made(home, signed, keys) -> Made:
    """A signed pair, ready to export."""
    return _made(signed, keys)


def contents(made: Made, full: Path | None = None) -> bundle.Contents:
    return bundle.contents(ENGAGEMENT, full=made.full if full is None else full, notes=NOTES, scope_path=made.scope, pub=made.pub)


def chain_name() -> str:
    return f"chain/{ENGAGEMENT}.jsonl"


# --- The bundle's contents and its manifest, with no write -----------------------------------------------


def test_the_bundle_holds_only_the_allowlisted_files_and_no_key(made):
    # The bundle's twin of tests/test_demo.py's test that the demo bundle holds no key: every path is one decision 0047
    # item 2 lists, every path every bundle holds is there, and no file holds a private key.
    got = contents(made)
    allowed = bundle.layout(ENGAGEMENT, got.report)
    assert set(got.files) <= set(allowed), sorted(set(got.files) - set(allowed))
    assert {p for p, needed in allowed.items() if needed} <= set(got.files)
    assert bundle.MANIFEST not in got.files and bundle.MANIFEST_SIG not in got.files
    assert not any(p.startswith("witness/") for p in got.files)
    secret = made.key.read_bytes()
    raw_secret = serialization.load_pem_private_key(secret, password=None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    for path, data in got.files.items():
        assert b"PRIVATE KEY" not in data, path
        assert secret not in data and raw_secret not in data and raw_secret.hex().encode() not in data, path
    # The report is the full tier, under the name it was rendered with, and its signature file is beside it.
    assert got.report == f"report/{made.full.name}"
    assert got.files[got.report] == made.full.read_bytes()
    assert got.files[got.report + ".sig.json"] == made.full.with_name(made.full.name + ".sig.json").read_bytes()
    assert got.files[bundle.NOTES] == NOTES.read_bytes()
    assert got.files[bundle.SCOPE] == made.scope.read_bytes()
    assert got.files[bundle.CHECKER] == bundle.checker_bytes()


def test_the_bundle_refuses_a_file_outside_its_allowlist(made, monkeypatch):
    # The manifest is made from the files the exporter gathered, so a path the format does not hold never reaches it.
    real = bundle._gather

    def more(*args, **kwargs):
        files = real(*args, **kwargs)
        files["evidence/record.json"] = b"{}"
        return files

    monkeypatch.setattr(bundle, "_gather", more)
    with pytest.raises(bundle.BundleError, match="the bundle format does not hold evidence/record.json"):
        contents(made)


def test_export_refuses_a_report_that_does_not_lint_as_signed(home, signed, keys):
    unsigned = _made(signed, keys, sign=False)
    with pytest.raises(bundle.BundleError, match="does not lint as signed: no report_signed entry"):
        contents(unsigned)


def test_export_refuses_the_sanitized_tier_as_the_full_tier(made):
    with pytest.raises(bundle.BundleError, match="is the sanitized tier"):
        contents(made, full=made.sanitized)


def test_export_refuses_a_closed_engagement_and_says_why(made):
    entry = audit.append(ENGAGEMENT, audit.CLOSED, {"statement": "{}", "signature": "00", "signer": {}})
    with pytest.raises(bundle.BundleError) as caught:
        contents(made)
    said = str(caught.value)
    assert f"engagement {ENGAGEMENT} was closed at audit chain entry {entry['seq']}" in said
    # The reason is the one decision 0047 item 7 gives: the export proves the report against the engagement's key.
    assert "a bundle is exported before close" in said and "close destroys" in said


def test_export_refuses_an_engagement_whose_closed_marker_is_there(made):
    marker = audit.closed_path(ENGAGEMENT)
    marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    marker.write_bytes(b"")
    with pytest.raises(bundle.BundleError, match=f"engagement {ENGAGEMENT} is closed.*a bundle is exported before close"):
        contents(made)


def test_the_chain_in_the_bundle_is_byte_equal_to_the_chain_that_verified(made, monkeypatch):
    # The exporter reads the chain once, through audit.read_text, and keeps the bytes it verified. An entry appended
    # while the report is linted is not in the bundle, and the manifest counts the chain the bundle holds.
    report = importlib.import_module("knight.report")
    before = audit.read_text(ENGAGEMENT)
    assert before is not None
    reads: list[str | None] = []
    real_read, real_lint = audit.read_text, report.lint

    def read_text(engagement, *args, **kwargs):
        text = real_read(engagement, *args, **kwargs)
        reads.append(text)
        return text

    def lint(*args, **kwargs):
        problems = real_lint(*args, **kwargs)
        audit.append(ENGAGEMENT, "note", {"text": "written while the report was linted"})
        return problems

    verified: list[str] = []
    real_verify = audit.verified_entries

    def verified_entries(text, engagement=None):
        verified.append(text)
        got = real_verify(text, engagement)
        if sys._getframe(1).f_globals.get("__name__") == "knight.bundle":
            # The chain grows the moment it verified: a second read in the exporter would see the new entry.
            audit.append(ENGAGEMENT, "note", {"text": "written right after the exporter verified the chain"})
        return got

    monkeypatch.setattr(audit, "read_text", read_text)
    monkeypatch.setattr(audit, "verified_entries", verified_entries)
    monkeypatch.setattr(report, "lint", lint)
    got = contents(made)
    kept = got.files[chain_name()]
    assert kept == before.encode("utf-8")
    assert before in reads and before in verified
    assert reads.count(before) == 1 and [t for t in verified if t == before] == [before]
    assert audit.read_text(ENGAGEMENT) != before
    doc = json.loads(got.manifest)
    entries = real_verify(before)
    assert doc["entries"] == len(entries) and doc["head"] == {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]}


def test_the_chain_the_exporter_verifies_must_hold_the_reports_signed_entry(made, monkeypatch):
    # A chain read that no longer holds the entry that signed the report (a repair cut it, or the read raced the sign)
    # is refused: what the bundle keeps must be what the checker will read the report against.
    real_read = audit.read_text

    def read_text(engagement, *args, **kwargs):
        text = real_read(engagement, *args, **kwargs)
        if sys._getframe(1).f_globals.get("__name__") != "knight.bundle":
            return text
        lines = text.splitlines(keepends=True)
        cut = next(i for i, line in enumerate(lines) if json.loads(line)["kind"] == "report_signed")
        return "".join(lines[:cut])

    monkeypatch.setattr(audit, "read_text", read_text)
    with pytest.raises(bundle.BundleError, match="the audit chain read for the bundle holds no report_signed entry"):
        contents(made)


def test_the_canonical_scope_in_the_bundle_is_the_bytes_the_scope_signature_covers(made):
    got = contents(made)
    canonical = got.files[bundle.SCOPE_BYTES]
    assert canonical == scope.canonical_bytes(scope.load(made.scope))
    # The two files are one scope: the canonical bytes are made from the bundle's own copy of the YAML.
    copy = made.scope.with_name("copy.yaml")
    copy.write_bytes(got.files[bundle.SCOPE])
    assert canonical == scope.canonical_bytes(scope.load(copy))
    # The kept signature is the pair's format 2 document, and the operator key file the bundle keeps is the pair's
    # whole, both halves.
    pair = scope.public_pair(made.pub)
    signer.verify("scope", canonical, signer.parse_document(got.files[bundle.SCOPE_SIG]), pair)
    assert got.files[bundle.OPERATOR_KEY] == made.pub.read_bytes()
    # The scope hash the report's header names is the SHA-256 of those same bytes.
    rendered = next(e for e in audit.entries(ENGAGEMENT) if e["kind"] == "report_rendered" and e["data"]["tier"] == "full")
    assert rendered["data"]["scope_sha256"] == hashlib.sha256(canonical).hexdigest()


def test_the_bundle_refuses_a_scope_whose_yaml_changed_after_it_verified(made, monkeypatch):
    # The exporter makes the canonical bytes from the YAML it keeps, and holds them to the scope that verified: a scope
    # signed again between the exporter's read and the verify is refused, though each of the two verifies alone.
    real = scope.verify

    def verify(path, pub, read_only=False):
        text = Path(path).read_text(encoding="utf-8")
        Path(path).write_text(text.replace("I own and operate every target", "I own and run every target"), encoding="utf-8")
        scope.sign(Path(path), made.key)
        return real(path, pub, read_only=read_only)

    monkeypatch.setattr(scope, "verify", verify)
    with pytest.raises(bundle.BundleError, match="the scope file changed while the bundle was made"):
        contents(made)


def test_the_manifest_names_the_head_the_entry_count_and_the_operator_keys_fingerprint(made):
    got = contents(made)
    doc = json.loads(got.manifest)
    assert sorted(doc) == ["engagement", "entries", "files", "head", "operator_key", "report", "schema"]
    assert doc["schema"] == "knight.bundle/1" and doc["engagement"] == ENGAGEMENT and doc["report"] == got.report
    chain = audit.entries(ENGAGEMENT)
    assert doc["entries"] == len(chain) == got.entries
    assert doc["head"] == {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]} == got.head
    # Car K2: the pair's fingerprint, as the anchor pins it, over both public keys.
    assert doc["operator_key"] == anchor.fingerprint(scope.public_pair(made.pub)) == got.operator_key
    assert doc["files"] == {p: hashlib.sha256(data).hexdigest() for p, data in got.files.items()}
    # The operator named in the signed statement is the scope's.
    assert got.operator == scope.load(made.scope)["operator"]


def test_the_export_writes_no_chain_entry_and_no_file(made, tmp_path):
    before = audit.read_text(ENGAGEMENT)
    home_files = sorted(p for p in Path(audit.chain_path(ENGAGEMENT)).parents[1].rglob("*"))
    contents(made)
    assert audit.read_text(ENGAGEMENT) == before
    assert sorted(p for p in Path(audit.chain_path(ENGAGEMENT)).parents[1].rglob("*")) == home_files


# --- The operator signs one statement over the manifest ---------------------------------------------------

TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def test_the_manifest_statement_names_its_purpose_the_manifest_hash_and_the_head(made):
    got = contents(made)
    doc = json.loads(bundle.sign(got, key=made.key, pub=made.pub))
    assert sorted(doc) == ["signature", "signer", "statement"]
    said = json.loads(doc["statement"])
    assert sorted(said) == ["engagement", "head", "kind", "manifest_sha256", "operator", "time"]
    assert said["kind"] == "knight.bundle.v1" and said["engagement"] == ENGAGEMENT and said["head"] == got.head
    assert said["manifest_sha256"] == hashlib.sha256(got.manifest).hexdigest()
    assert said["operator"] == "operator-1" and TIME.fullmatch(said["time"])
    # The statement is the canonical text of what it says, and the signature is the operator's pair's over its bytes
    # (the bundle kind's document).
    assert doc["statement"] == json.dumps(said, sort_keys=True, separators=(",", ":"))
    signer.verify("bundle", doc["statement"].encode(), doc["signature"], scope.public_pair(made.pub))
    assert doc["signer"] == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": doc["signature"]})}


def test_the_manifest_signature_is_the_pairs_format_2_document_of_kind_bundle(made):
    # Car K2: the bundle is signed through knight.signer, as every other site the operator's key signs, under a kind
    # of its own, and the bundle keeps the pair's public key file whole and names the pair's fingerprint.
    got = contents(made)
    doc = json.loads(bundle.sign(got, key=made.key, pub=made.pub))
    pair = scope.public_pair(made.pub)
    document = doc["signature"]
    assert isinstance(document, dict) and document["format"] == 2 and sorted(document) == ["ed25519", "format", "mldsa65"]
    assert "bundle" in signer.KINDS
    signer.verify("bundle", doc["statement"].encode(), document, pair)
    for kind in ("report", "scope"):
        with pytest.raises(signer.SignerError):
            signer.verify(kind, doc["statement"].encode(), document, pair)
    assert doc["signer"] == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": document})}
    assert got.operator_key == anchor.fingerprint(pair) and got.operator_key.startswith("pair-sha256:")
    assert got.files[bundle.OPERATOR_KEY] == made.pub.read_bytes()


def test_a_pair_bundle_knight_exported_passes_the_checker_with_both_halves_held(made, tmp_path):
    out = tmp_path / "for-the-client"
    assert cli.main(export_args(made, out)) == 0
    proc = bundlefix.run_checker(out, checker=out / bundle.CHECKER)
    said = bundlefix.joined(bundlefix.rows(proc))
    assert proc.returncode == 0, "\n".join(said)
    place = next(e["seq"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "signer_pair")
    assert ("held: public/operator.pub.pem is the operator's signer pair, an ed25519 and an ML-DSA-65 public key, with the fingerprint the manifest "
            "names") in said
    # The engagement began under the pair, so its signer_pair entry is append_signed's lead, which says history false.
    assert any(line.startswith("held: the ") and "are signed by the operator's signer pair, and nothing in the chain is history, since its "
               f"signer_pair entry at chain entry {place} says so" in line for line in said), said


def test_the_bundle_signer_record_of_a_passkey_is_check_documents_over_the_pairs_document(made):
    # An older record is replaced here: while the Ed25519 half alone signed the bundle, a passkey's record keyed
    # that signature ed25519. The pair signs it now, so the record is the one passkey.check_document makes, the whole
    # format 2 document keyed pair beside the assertion, kept as it is.
    got = contents(made)
    listed = [{"name": "laptop", "credential_id": "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "public_key": "x", "alg": -7}]
    needs = dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, "approval_signers": ["webauthn"]})
    assertion = {"made": "by the test"}
    made_records: list[dict] = []

    def check_document(doc, document, verified_scope, what="on every approval", **_):
        # What passkey.check_document returns for a passkey, its digest keyed as it keys it.
        made_records.append({"kind": "webauthn", "credential_id": listed[0]["credential_id"], "name": "laptop", "synced": False, "counter": 1,
                             "signature_sha256": passkey.digest_json({"pair": doc["signature"], "passkey": doc["passkey"]})})
        return dict(made_records[-1])

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(passkey, "check_document", check_document)
        patch.setattr(passkey, "note_counter", lambda signer: None)
        doc = json.loads(bundle.sign(needs, key=made.key, pub=made.pub, passkey_signer=lambda *_: assertion))
    assert doc["signer"] == made_records[0]
    assert doc["signer"]["signature_sha256"] == passkey.digest_json({"pair": doc["signature"], "passkey": assertion})


def test_signing_a_bundle_follows_the_scopes_signer_policy(made):
    # The scope's signer policy, as for a report: the key file alone only when approval_signers lists pair, and a
    # passkey over the same statement when it lists webauthn and the scope names approvers.
    got = contents(made)
    listed = [{"name": "laptop", "credential_id": "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "public_key": "x", "alg": -7}]
    needs = dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, "approval_signers": ["webauthn"]})
    with pytest.raises(bundle.BundleError, match="needs a passkey signature from a listed approver to sign a bundle"):
        bundle.sign(needs, key=made.key, pub=made.pub)
    asked: list[tuple[bytes, list, str]] = []

    def ask(document, approvers, summary):
        asked.append((document, approvers, summary))
        return {"made": "by the test"}

    seen: list[dict] = []
    documents: list[bytes] = []

    def check_document(doc, document, verified_scope, what="on every approval", **_):
        seen.append(doc)
        # The passkey half is checked over the statement's own bytes, the ones the key file signed.
        assert verified_scope is needs.verified_scope and what == "to sign a bundle"
        documents.append(document)
        return {"kind": "webauthn", "credential_id": listed[0]["credential_id"], "name": "laptop", "signature_sha256": "0" * 64}

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(passkey, "check_document", check_document)
        patch.setattr(passkey, "note_counter", lambda signer: None)
        doc = json.loads(bundle.sign(needs, key=made.key, pub=made.pub, passkey_signer=ask))
    ((document, approvers, summary),) = asked
    assert document == doc["statement"].encode() and approvers == listed
    assert f"sign the bundle of engagement {ENGAGEMENT} at audit chain entry {got.head['seq']}" in summary
    assert seen[0]["passkey"] == {"made": "by the test"}
    assert documents == [doc["statement"].encode()]
    signer.verify("bundle", documents[0], seen[0]["signature"], scope.public_pair(made.pub))
    assert doc["signer"]["kind"] == "webauthn" and doc["signer"]["credential_id"] == listed[0]["credential_id"]
    # With the key file allowed, no passkey is asked for.
    alone = dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, "approval_signers": ["pair", "webauthn"]})
    assert json.loads(bundle.sign(alone, key=made.key, pub=made.pub))["signer"]["kind"] == "pair"


def test_a_key_the_anchor_does_not_pin_signs_no_bundle(made, tmp_path, monkeypatch):
    got = contents(made)
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    with pytest.raises(bundle.BundleError, match="is not the key the anchor pins"):
        bundle.sign(got, key=made.key, pub=made.pub)


def test_a_key_that_is_not_the_bundles_operator_key_signs_no_bundle(made, tmp_path):
    got = contents(made)
    other_key, other_pub = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(other_key, other_pub)
    with pytest.raises(bundle.BundleError, match="the private key does not match the operator's public key"):
        bundle.sign(got, key=other_key, pub=made.pub)
    with pytest.raises(bundle.BundleError, match="is not the operator key the manifest names"):
        bundle.sign(got, key=other_key, pub=other_pub)


def test_the_register_holds_the_bundles_witness_alone_and_the_operators_signature_is_the_pairs():
    # The operator signs a bundle with the pair and the checker verifies both halves, so t1-22 narrows to
    # the client's witness, the one classical-only signature a bundle holds: OpenSSH has no post-quantum key for the
    # client to choose. Failed before: the register's row was t1-22-bundle, over bundle.sign and the checker's
    # ed25519_verify, and bundle.py asked it before each sign.
    row = allowances.require("t1-22-bundle-witness")
    assert row.accepts == ("ed25519",)
    assert row.where == (("src/knight/bundle.py", "witness"), ("checker/knight_check.py", "check_witness"))
    assert not allowances.is_open("t1-22-bundle")
    assert "t1-22" not in allowances.NOT_ALLOWANCES
    assert not hasattr(bundle, "SIGN_ALLOWANCE")
    # The checker reads the history before the pair under t1-23, beside signer.verify_classical.
    assert ("checker/knight_check.py", "history_signed") in allowances.require("t1-23-signer-format-1").where


def _write_by_hand(folder: Path, got: bundle.Contents, sig: bytes, manifest: bytes | None = None) -> Path:
    """The bundle written to `folder` by the test, as the export will write it, so the checker can read it."""
    for path, data in {**got.files, bundle.MANIFEST: got.manifest if manifest is None else manifest, bundle.MANIFEST_SIG: sig}.items():
        target = folder / path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(data)
    return folder


def test_a_manifest_changed_after_signing_fails_the_checker(made, tmp_path):
    got = contents(made)
    sig = bundle.sign(got, key=made.key, pub=made.pub)
    whole = bundlefix.run_checker(_write_by_hand(tmp_path / "whole", got, sig))
    assert whole.returncode == 0, whole.stdout.decode()
    # The same manifest with one more space: every file still has its listed hash, and the statement names other bytes.
    changed = got.manifest.replace(b'"schema": ', b'"schema":  ')
    assert json.loads(changed) == json.loads(got.manifest)
    proc = bundlefix.run_checker(_write_by_hand(tmp_path / "changed", got, sig, changed))
    out = "\n".join(bundlefix.joined(bundlefix.rows(proc)))
    assert proc.returncode == 1, out
    assert "the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds" in out


# --- knight bundle export writes the folder ------------------------------------------------------------


def export_args(made: Made, out: Path, *extra: str) -> list[str]:
    return ["bundle", "export", ENGAGEMENT, "--full", str(made.full), "--notes", str(NOTES), "--scope", str(made.scope),
            "--key", str(made.key), "--pub", str(made.pub), "--out", str(out), *extra]


def every_path(folder: Path) -> list[Path]:
    return sorted(folder.rglob("*"))


def test_knight_bundle_export_writes_a_bundle_the_stand_alone_checker_passes(made, tmp_path, capsys):
    out = tmp_path / "for-the-client"
    assert cli.main(export_args(made, out)) == 0
    # The checker a client runs: the bundle's own copy, as its own process under -I, with nothing but the standard
    # library on its path.
    proc = bundlefix.run_checker(out, checker=out / bundle.CHECKER)
    said = bundlefix.joined(bundlefix.rows(proc))
    assert proc.returncode == 0, "\n".join(said)
    assert said[-1] == "every check this tool can make held"
    # The fingerprint it prints is the one the command printed for the reader to compare with the engagement letter.
    manifest = json.loads((out / bundle.MANIFEST).read_bytes())
    fingerprint = manifest["operator_key"]
    assert fingerprint in capsys.readouterr().out
    assert fingerprint in bundlefix.rows(proc)


def test_export_refuses_ed25519_history_no_history_true_signer_pair_entry_covers_before_anything_is_written(made, tmp_path, capsys):
    # Failing before the fix: an entry the Ed25519 half alone signed, with no signer_pair entry saying history
    # true before it, passed the exporter, which wrote every file of the folder, target and address included, and only
    # then did its checker fail the entry, a failure nothing can mend, since the entry stays in the chain. The
    # export now refuses it in words before the folder is made. The chain's signer_pair entry here is the one
    # report.sign wrote ahead of its report_signed entry, and it says history false.
    key = scope.private_pair(made.key).ed25519
    said = json.dumps({"engagement": ENGAGEMENT, "repair": "torn_tail", "operator": "operator-1", "time": "2026-10-26T00:00:00Z"}, sort_keys=True)
    early = audit.append(ENGAGEMENT, "chain_repair", {"operator": "operator-1", "statement": said, "signature": key.sign(said.encode()).hex()})
    assert audit.pair_place(audit.entries(ENGAGEMENT), scope.public_pair(made.pub), ENGAGEMENT) == 0
    out = tmp_path / "for-the-client"
    assert cli.main(export_args(made, out)) == 2
    err = capsys.readouterr().err
    assert (f"the chain_repair entry at audit chain entry {early['seq']} of engagement {ENGAGEMENT} is signed by the Ed25519 half "
            "of the operator's pair alone, and no signer_pair entry that says history true stands after it") in err
    assert not out.exists()
    with pytest.raises(bundle.BundleError, match="no signer_pair entry that says history true stands after it"):
        contents(made)


def test_export_refuses_an_out_folder_that_is_not_empty_or_lies_in_the_knight_home(made, tmp_path, capsys):
    full = tmp_path / "full"
    full.mkdir(mode=0o700)
    (full / "left.txt").write_bytes(b"")
    assert cli.main(export_args(made, full)) == 2
    assert f"the output folder {full} is not empty; name a new or empty folder" in capsys.readouterr().err
    assert every_path(full) == [full / "left.txt"]
    inside = paths.home() / "bundles" / "b1"
    assert cli.main(export_args(made, inside)) == 2
    assert "is inside the Knight home" in capsys.readouterr().err and not inside.exists()
    # The home reached through a link, and the out path a link itself.
    link = tmp_path / "to-home"
    link.symlink_to(paths.home())
    assert cli.main(export_args(made, link / "b2")) == 2
    assert "is inside the Knight home" in capsys.readouterr().err and not (paths.home() / "b2").exists()
    away = tmp_path / "away"
    away.mkdir(mode=0o700)
    linked = tmp_path / "linked"
    linked.symlink_to(away)
    assert cli.main(export_args(made, linked)) == 2
    assert f"the output path {linked} is a link" in capsys.readouterr().err and every_path(away) == []
    # A folder other users can write is refused: one of them could swap a file under it.
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    try:
        assert cli.main(export_args(made, shared)) == 2
        assert f"the output folder {shared} is one other users can write" in capsys.readouterr().err
        assert every_path(shared) == []
    finally:
        shared.chmod(0o700)


def test_export_appends_nothing_to_the_audit_chain(made, tmp_path):
    before = Path(audit.chain_path(ENGAGEMENT)).read_bytes()
    assert cli.main(export_args(made, tmp_path / "out")) == 0
    assert Path(audit.chain_path(ENGAGEMENT)).read_bytes() == before


def test_export_says_on_standard_error_that_the_bundle_holds_every_target_and_reason(made, tmp_path, capsys):
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    err = capsys.readouterr().err
    assert (f"the bundle in {out} holds the whole audit chain of engagement {ENGAGEMENT}: every target, address and refusal "
            "reason, the reason given for each halt and each hold lifted, the notes and scope files as you wrote them, and the full tier ") in err
    assert "a chain begun under an older Knight can also hold the user name of who halted it and address ranges of others" in err
    assert "it is for the client alone" in err


def test_the_checker_in_the_bundle_is_the_file_the_manifest_hashes(made, tmp_path):
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    copy = (out / bundle.CHECKER).read_bytes()
    assert copy == bundlefix.CHECKER.read_bytes()
    assert json.loads((out / bundle.MANIFEST).read_bytes())["files"][bundle.CHECKER] == hashlib.sha256(copy).hexdigest()
    assert (out / bundle.README).read_bytes() == bundle.README_TEXT.encode()


def test_every_file_in_the_bundle_is_owner_only(made, tmp_path):
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    found = every_path(out)
    assert {p.relative_to(out).as_posix() for p in found if p.is_file()} == {*json.loads((out / bundle.MANIFEST).read_bytes())["files"],
                                                                             bundle.MANIFEST, bundle.MANIFEST_SIG}
    assert (out.stat().st_mode & 0o777) == 0o700
    for p in found:
        assert not p.is_symlink(), p
        assert (p.stat().st_mode & 0o777) == (0o700 if p.is_dir() else 0o600), p


def test_an_export_refused_after_its_checks_writes_nothing(made, tmp_path, capsys):
    # A closed engagement is refused before the folder is made.
    audit.append(ENGAGEMENT, audit.CLOSED, {"statement": "{}", "signature": "00", "signer": {}})
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 2
    assert "a bundle is exported before close" in capsys.readouterr().err and not out.exists()


# --- knight bundle witness adds the client's signature ---------------------------------------------------

needs_ssh_keygen = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")


@pytest.fixture
def exported(made, tmp_path) -> Path:
    out = tmp_path / "for-the-client"
    assert cli.main(export_args(made, out)) == 0
    return out


@pytest.fixture
def client_key(tmp_path) -> tuple[Path, str]:
    """A client's own OpenSSH key, made by ssh-keygen as the client makes one: the private key file and the public line."""
    key = tmp_path / "client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "client@example.test", "-f", str(key)], check=True, timeout=60)
    return key, (tmp_path / "client.pub").read_text().strip()


def client_sign(key: Path, message: bytes, where: Path, namespace: str = "knight-bundle") -> Path:
    """The client's signature over `message`, made with ssh-keygen -Y sign as decision 0047 item 5 gives it."""
    where.mkdir(mode=0o700, exist_ok=True)
    msg = where / "manifest.json"
    msg.write_bytes(message)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, str(msg)], check=True, capture_output=True, timeout=60)
    return where / "manifest.json.sig"


def witness_args(out: Path, sig: Path, client_pub: Path) -> list[str]:
    return ["bundle", "witness", str(out), "--sig", str(sig), "--client-key", str(client_pub)]


def no_witness(out: Path) -> bool:
    return not (out / "witness").exists()


@needs_ssh_keygen
def test_a_client_signature_over_the_manifest_is_verified_and_kept(exported, client_key, tmp_path, capsys):
    key, line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    capsys.readouterr()
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 0
    assert (exported / bundle.WITNESS_SIG).read_bytes() == sig.read_bytes()
    # The key line is kept as its type and its key: the comment, which no check reads, is left out.
    assert (exported / bundle.WITNESS_KEY).read_bytes() == (" ".join(line.split()[:2]) + "\n").encode()
    for path in (exported / "witness", exported / bundle.WITNESS_SIG, exported / bundle.WITNESS_KEY):
        assert (path.stat().st_mode & 0o777) == (0o700 if path.is_dir() else 0o600), path
    fingerprint = subprocess.run(["ssh-keygen", "-l", "-f", str(key.with_name("client.pub"))], capture_output=True, check=True, timeout=60).stdout.split()[1].decode()
    assert fingerprint in capsys.readouterr().out


@needs_ssh_keygen
def test_a_signature_over_another_manifest_is_refused_and_nothing_is_written(exported, client_key, tmp_path, capsys):
    key, _line = client_key
    other = (exported / bundle.MANIFEST).read_bytes().replace(b'"schema": ', b'"schema":  ')
    sig = client_sign(key, other, tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    assert "the client's signature does not verify over this bundle's manifest.json under the namespace knight-bundle" in capsys.readouterr().err
    assert no_witness(exported)


@needs_ssh_keygen
def test_a_scope_co_signature_is_refused_as_a_witness(exported, client_key, tmp_path, capsys):
    # A co-signature is made under knight-scope; the same key over the same bytes under that namespace is no witness.
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side", namespace="knight-scope")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    # Its layout names the other namespace, so it is refused before ssh-keygen reads it.
    assert "is not an OpenSSH signature under the namespace knight-bundle; no witness was written" in capsys.readouterr().err
    assert no_witness(exported)
    # And ssh-keygen, asked under knight-bundle alone, refuses it too.
    line = " ".join(key.with_name("client.pub").read_text().split()[:2])
    assert bundle._ssh_verify(line, sig.read_bytes(), (exported / bundle.MANIFEST).read_bytes()) is not None


@needs_ssh_keygen
def test_a_witness_added_by_knight_passes_the_stand_alone_checker(exported, client_key, tmp_path):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 0
    proc = bundlefix.run_checker(exported, "--require-witness", checker=exported / bundle.CHECKER)
    said = bundlefix.joined(bundlefix.rows(proc))
    assert proc.returncode == 0, "\n".join(said)
    assert any(line.startswith("held: the key in witness/client.pub signed this manifest under the namespace knight-bundle") for line in said), said
    assert said[-1] == "every check this tool can make held"


@needs_ssh_keygen
def test_the_operators_own_key_is_refused_as_a_witness(exported, made, tmp_path, capsys):
    # The checker fails such a witness ("the witness key is the operator's own key"), so Knight never writes one.
    private = serialization.load_pem_private_key(made.key.read_bytes(), password=None)
    own = tmp_path / "own"
    own.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    own.chmod(0o600)
    own_pub = tmp_path / "own.pub"
    own_pub.write_bytes(private.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b"\n")
    sig = client_sign(own, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, own_pub)) == 2
    assert "the witness key is the operator's own key" in capsys.readouterr().err
    assert no_witness(exported)


@needs_ssh_keygen
def test_a_second_witness_and_a_key_that_is_no_openssh_key_are_refused(exported, client_key, tmp_path, capsys):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    junk = tmp_path / "junk.pub"
    junk.write_text("!!!\n")
    assert cli.main(witness_args(exported, sig, junk)) == 2
    assert "is not an OpenSSH public key" in capsys.readouterr().err and no_witness(exported)
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 0
    kept = (exported / bundle.WITNESS_SIG).read_bytes()
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    assert "already holds a witness" in capsys.readouterr().err
    assert (exported / bundle.WITNESS_SIG).read_bytes() == kept


def test_a_folder_that_is_no_bundle_takes_no_witness(tmp_path, home, capsys):
    folder = tmp_path / "nothing"
    folder.mkdir(mode=0o700)
    sig, pub = tmp_path / "s.sig", tmp_path / "k.pub"
    sig.write_bytes(b"x")
    pub.write_bytes(b"x")
    assert cli.main(witness_args(folder, sig, pub)) == 2
    assert f"{folder} holds no bundle manifest" in capsys.readouterr().err and no_witness(folder)


@needs_ssh_keygen
def test_witness_refuses_a_bundle_folder_others_can_write_or_another_user_owns(exported, client_key, tmp_path, monkeypatch, capsys):
    # The guard of `witness` (bundle.py `_not_mine`): one of those users
    # could swap a file under the folder, so the witness is refused before anything is written, even with a signature
    # that verifies, and once the folder is the user's own again the same witness is taken.
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    pub = key.with_name("client.pub")
    exported.chmod(0o777)
    try:
        assert cli.main(witness_args(exported, sig, pub)) == 2
        assert f"the bundle folder {exported} is one other users can write (mode 777)" in capsys.readouterr().err
        assert no_witness(exported)
    finally:
        exported.chmod(0o700)
    with monkeypatch.context() as other:
        other.setattr(os, "geteuid", lambda: os.getuid() + 1)
        assert cli.main(witness_args(exported, sig, pub)) == 2
    assert f"the bundle folder {exported} belongs to another user; give a folder of your own" in capsys.readouterr().err
    assert no_witness(exported)
    assert cli.main(witness_args(exported, sig, pub)) == 0
    assert (exported / bundle.WITNESS_SIG).read_bytes() == sig.read_bytes()


# --- what the export refuses --------------------------------------------------------------------------


def _patch_reads(monkeypatch, swap):
    """bundle._read with `swap(path, data)` deciding what the exporter is handed for each path it reads."""
    real = bundle._read

    def read(path, what, cap):
        return swap(Path(path), real(path, what, cap))

    monkeypatch.setattr(bundle, "_read", read)


def test_a_signature_file_that_is_not_the_signed_entrys_statement_is_refused(made, monkeypatch):
    report = importlib.import_module("knight.report")
    real_lint = report.lint
    sig = made.full.with_name(made.full.name + ".sig.json")

    def lint(*args, **kwargs):
        problems = real_lint(*args, **kwargs)
        doc = json.loads(sig.read_text())
        doc["statement"] = doc["statement"].replace('"operator":"operator-1"', '"operator":"operator-2"')
        sig.write_text(json.dumps(doc))
        return problems

    monkeypatch.setattr(report, "lint", lint)
    with pytest.raises(bundle.BundleError, match="the report's signature file is not the statement a report_signed entry holds"):
        contents(made)


def test_notes_the_report_was_not_rendered_with_are_refused(made, monkeypatch):
    _patch_reads(monkeypatch, lambda path, data: data + b"# one more line\n" if path == NOTES else data)
    with pytest.raises(bundle.BundleError, match="is not pinned to this chain with this notes file and scope"):
        contents(made)


def test_a_report_changed_while_it_was_linted_is_refused(made, monkeypatch):
    report = importlib.import_module("knight.report")
    real_lint = report.lint
    kept = made.full.read_bytes()

    def lint(*args, **kwargs):
        problems = real_lint(*args, **kwargs)
        made.full.write_bytes(kept + b"\n")
        return problems

    monkeypatch.setattr(report, "lint", lint)
    with pytest.raises(bundle.BundleError, match="changed while it was linted"):
        contents(made)


def test_a_kept_scope_signature_over_other_bytes_is_refused(made, monkeypatch):
    other = signer.dumps(signer.sign("scope", b"other bytes", scope.private_pair(made.key))).encode() + b"\n"
    _patch_reads(monkeypatch, lambda path, data: other if path.name == "scope.yaml.sig" else data)
    with pytest.raises(bundle.BundleError, match="the scope's signature does not verify over the bytes the bundle keeps"):
        contents(made)


def test_the_exporters_layout_and_caps_are_the_checkers():
    checker = bundlefix.load_checker()
    for engagement, report_path in ((ENGAGEMENT, "report/at5-full-0123456789ab.md"), ("e.2_x", "report/a.md")):
        assert bundle.layout(engagement, report_path) == checker.layout(engagement, report_path)
    for name in ("MAX_CHAIN", "MAX_FILE", "MAX_MANIFEST", "MAX_FILES", "MAX_WITNESS", "MANIFEST", "MANIFEST_SIG", "NAMESPACE",
                 "STATEMENT_KIND", "SCOPE_BYTES", "SCOPE_SIG", "NOTES", "OPERATOR_KEY", "WITNESS_SIG", "WITNESS_KEY"):
        assert getattr(bundle, name) == (getattr(checker, name).decode() if name == "NAMESPACE" else getattr(checker, name)), name
    assert bundle.REPORT_NAME.pattern == checker.REPORT.pattern.removeprefix("report/")
    assert bundle.CHECKER == checker.OWN_COPY and bundle.SCHEMA == checker.FORMAT


@needs_ssh_keygen
def test_a_scope_co_signature_beside_the_scope_is_kept_and_the_checker_passes(made, client_key, tmp_path):
    key, _line = client_key
    sig = client_sign(key, b"the scope summary the client read", tmp_path / "client-side", namespace="knight-scope")
    cosig = made.scope.with_name(made.scope.name + ".cosig")
    cosig.write_bytes(sig.read_bytes())
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    assert (out / "scope" / "scope.yaml.cosig").read_bytes() == sig.read_bytes()
    assert "scope/scope.yaml.cosig" in json.loads((out / bundle.MANIFEST).read_bytes())["files"]


@needs_ssh_keygen
def test_a_co_signature_under_another_namespace_is_refused(made, client_key, tmp_path):
    key, _line = client_key
    sig = client_sign(key, b"x", tmp_path / "client-side", namespace="knight-bundle")
    made.scope.with_name(made.scope.name + ".cosig").write_bytes(sig.read_bytes())
    with pytest.raises(bundle.BundleError, match="is not an OpenSSH signature under the namespace knight-scope"):
        contents(made)


def test_a_file_that_is_no_signature_at_the_co_signature_path_never_leaves_the_machine(made, tmp_path):
    cosig = made.scope.with_name(made.scope.name + ".cosig")
    cosig.write_bytes(made.key.read_bytes())
    with pytest.raises(bundle.BundleError, match="is not an OpenSSH signature under the namespace knight-scope"):
        contents(made)
    cosig.unlink()
    cosig.symlink_to(made.key)
    with pytest.raises(bundle.BundleError, match=r"the scope's co-signature .* is a link; give the file itself"):
        contents(made)
    cosig.unlink()
    os.mkfifo(cosig)
    with pytest.raises(bundle.BundleError, match="is not a regular file"):
        contents(made)


def test_a_passkey_file_beside_a_scope_that_takes_no_passkey_is_left_out(made):
    made.scope.with_name(made.scope.name + ".passkey.json").write_text(json.dumps({"held": "nothing verified this"}))
    got = contents(made)
    assert bundle.SCOPE_PASSKEY not in got.files


def test_a_report_given_through_a_link_is_refused(made, tmp_path):
    link = tmp_path / made.full.name
    link.symlink_to(made.full)
    with pytest.raises(bundle.BundleError, match="is a link; give the file itself"):
        contents(made, full=link)


def test_the_lint_and_every_scope_verify_of_an_export_are_read_only(made, monkeypatch):
    # The export writes no chain entry even when the passkey state changes between its checks: every scope verify it
    # makes, the lint's included, is read only.
    real = scope.verify
    flags: list[bool] = []

    def verify(path, pub, read_only=False):
        flags.append(read_only)
        return real(path, pub, read_only=read_only)

    monkeypatch.setattr(scope, "verify", verify)
    report = importlib.import_module("knight.report")
    monkeypatch.setattr(report, "verify_scope", verify)
    contents(made)
    assert flags and all(flags), flags


def test_a_closed_engagement_is_refused_in_its_own_words_whatever_the_scope_says(made, monkeypatch, tmp_path, capsys):
    audit.append(ENGAGEMENT, audit.CLOSED, {"statement": "{}", "signature": "00", "signer": {}})

    def verify(path, pub, read_only=False):
        raise scope.Unrecorded("the passkey settings in force are not recorded")

    monkeypatch.setattr(scope, "verify", verify)
    assert cli.main(export_args(made, tmp_path / "out")) == 2
    assert "was closed at audit chain entry" in capsys.readouterr().err


def test_an_export_whose_chain_the_checker_refuses_says_so(made, tmp_path, capsys):
    # A resume signed by a key that is not the operator's lints (the report says that it does not count) and fails the checker, which
    # holds every signed entry: the export runs Knight's own checker and refuses with what did not hold. It is another
    # pair's document: one of an Ed25519 key alone is refused before the write, with no signer_pair entry saying
    # history true before it.
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    statement = json.dumps({"engagement": ENGAGEMENT, "resume": True}, sort_keys=True)
    audit.append(ENGAGEMENT, "resume", {"statement": statement, "signature": signer.sign("resume", statement.encode(), scope.private_pair(other[0])),
                                        "signer": {}})
    made_now = _made_again(made)
    out = tmp_path / "out"
    assert cli.main(export_args(made_now, out)) == 2
    err = capsys.readouterr().err
    assert f"the bundle in {out} was written and does not pass the checker: " in err
    assert "the resume entry at" in err or "resume" in err


def _made_again(made: Made) -> Made:
    """A new pair rendered and signed at the chain's head as it is now, with the same scope and keys."""
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(made.scope, made.pub), None, report.load_notes(NOTES), public_key=made.pub)
    kept = {}
    for m, tier in ((model, "full"), (report.sanitize(model, ENGAGEMENT), "sanitized")):
        kept[tier], _entry = report.write(m, tier, report.render(m, tier))
    report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=made.scope, key=made.key, pub=made.pub)
    return Made(made.scope, made.pub, made.key, kept["full"], kept["sanitized"])


def test_bundle_write_refuses_on_its_own(made, tmp_path, monkeypatch):
    got = contents(made)
    sig = bundle.sign(got, key=made.key, pub=made.pub)
    full = tmp_path / "full"
    full.mkdir(mode=0o700)
    (full / "x").write_bytes(b"")
    with pytest.raises(bundle.BundleError, match="is not empty"):
        bundle.write(full, got, sig)
    with pytest.raises(bundle.BundleError, match="is inside the Knight home"):
        bundle.write(paths.home() / "b", got, sig)
    # A file that appears in the folder once it is made is found before anything is written.
    real = paths.private_dir

    def private_dir(path):
        made_dir = real(path)
        (Path(path) / "planted").write_bytes(b"")
        return made_dir

    monkeypatch.setattr(paths, "private_dir", private_dir)
    late = tmp_path / "late"
    with pytest.raises(bundle.BundleError, match="is not empty"):
        bundle.write(late, got, sig)
    assert every_path(late) == [late / "planted"]


def test_an_out_folder_others_can_write_is_refused_before_anything_is_signed(made, tmp_path, monkeypatch, capsys):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o775)

    def sign(*args, **kwargs):
        raise AssertionError("signed before the folder was looked at")

    monkeypatch.setattr(bundle, "sign", sign)
    try:
        assert cli.main(export_args(made, shared)) == 2
        assert f"the output folder {shared} is one other users can write" in capsys.readouterr().err
    finally:
        shared.chmod(0o700)


def test_an_existing_empty_out_folder_is_made_owner_only(made, tmp_path):
    out = tmp_path / "open"
    out.mkdir()
    out.chmod(0o755)
    assert cli.main(export_args(made, out)) == 0
    assert (out.stat().st_mode & 0o777) == 0o700


def test_an_export_with_another_key_writes_nothing(made, tmp_path, capsys):
    other_key, other_pub = tmp_path / "other.key", tmp_path / "other.pub"
    scope.generate_key(other_key, other_pub)
    out = tmp_path / "out"
    args = export_args(made, out)
    args[args.index("--key") + 1] = str(other_key)
    assert cli.main(args) == 2
    assert "the private key does not match the operator's public key" in capsys.readouterr().err and not out.exists()


def test_an_out_path_that_climbs_through_a_link_into_the_home_is_refused(made, tmp_path, capsys):
    sub = paths.home() / "sub"
    sub.mkdir(mode=0o700, parents=True, exist_ok=True)
    link = tmp_path / "l"
    link.symlink_to(sub)
    out = Path(f"{link}/../x")
    assert cli.main(export_args(made, out)) == 2
    assert "is inside the Knight home" in capsys.readouterr().err and not (paths.home() / "x").exists()


def test_no_file_of_an_exported_bundle_holds_the_private_key(made, tmp_path):
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    secret = made.key.read_bytes()
    raw = serialization.load_pem_private_key(secret, password=None).private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    for path in every_path(out):
        if path.is_file():
            data = path.read_bytes()
            for needle in (secret, raw, raw.hex().encode(), base64.b64encode(raw), b"PRIVATE KEY"):
                assert needle not in data, path


def test_export_takes_no_passkey_only_where_the_scope_allows_the_key_file(made, tmp_path, monkeypatch, capsys):
    real = bundle.contents
    listed = [{"name": "laptop", "credential_id": "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "public_key": "x", "alg": -7}]
    policy = {"approval_signers": ["webauthn"]}

    def contents_with_approvers(*args, **kwargs):
        got = real(*args, **kwargs)
        return dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, **policy})

    monkeypatch.setattr(bundle, "contents", contents_with_approvers)
    assert cli.main(export_args(made, tmp_path / "a", "--no-passkey")) == 2
    assert "this scope does not accept the key file alone; drop --no-passkey" in capsys.readouterr().err
    # Without --no-passkey the authenticator is asked over the statement, and its signer is the one kept.
    asked: list[bytes] = []

    def signer(document, approvers, summary):
        asked.append(document)
        return {"made": "by the test"}

    monkeypatch.setattr(cli, "_signer", lambda args: signer)
    monkeypatch.setattr(passkey, "check_document", lambda doc, document, verified_scope, what="", **_: {
        "kind": "webauthn", "credential_id": listed[0]["credential_id"], "name": "laptop", "signature_sha256": "0" * 64}
        if doc.get("passkey") == {"made": "by the test"} else {"kind": "pair"})
    monkeypatch.setattr(passkey, "note_counter", lambda signer: None)
    assert cli.main(export_args(made, tmp_path / "b")) == 0
    kept = json.loads((tmp_path / "b" / bundle.MANIFEST_SIG).read_bytes())
    assert asked == [kept["statement"].encode()] and kept["signer"]["kind"] == "webauthn"
    # Where the key file is allowed, --no-passkey asks no authenticator.
    policy["approval_signers"] = ["pair", "webauthn"]
    asked.clear()
    assert cli.main(export_args(made, tmp_path / "c", "--no-passkey")) == 0
    assert asked == []


@needs_ssh_keygen
def test_a_witness_key_the_checker_does_not_verify_is_refused(exported, tmp_path, capsys):
    key = tmp_path / "ecdsa"
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", str(key)], check=True, timeout=60)
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, key.with_name("ecdsa.pub"))) == 2
    assert "holds a ecdsa-sha2-nistp256 key, and the bundle's checker verifies only ssh-ed25519 witness keys" in capsys.readouterr().err
    assert no_witness(exported)


@needs_ssh_keygen
def test_a_client_key_whose_comment_is_not_ascii_is_taken(exported, client_key, tmp_path):
    key, line = client_key
    pub = tmp_path / "accented.pub"
    pub.write_bytes((" ".join(line.split()[:2]) + " josé@laptop\n").encode("utf-8"))
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, pub)) == 0
    assert (exported / bundle.WITNESS_KEY).read_bytes() == (" ".join(line.split()[:2]) + "\n").encode()


@needs_ssh_keygen
def test_a_witness_folder_that_is_a_link_or_holds_a_file_is_refused(exported, client_key, tmp_path, capsys):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    away = tmp_path / "away"
    away.mkdir(mode=0o700)
    (exported / "witness").symlink_to(away)
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    assert "already holds a witness, or a witness that is no empty folder" in capsys.readouterr().err and every_path(away) == []
    (exported / "witness").unlink()
    (exported / "witness").mkdir(mode=0o700)
    (exported / "witness" / "manifest.json.sig").write_bytes(b"left")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    assert "already holds a witness" in capsys.readouterr().err


# --- every refusal arm is reached and named --------------------------------


def _ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _sshsig(namespace: bytes = b"knight-scope", version: int = 1, begin: str = "-----BEGIN SSH SIGNATURE-----",
            spoil: bool = False, reserved: bytes = b"", hash_name: bytes = b"sha512", after: bytes = b"") -> bytes:
    """An armored OpenSSH signature built by hand: only its shape, which is all the exporter can hold it to."""
    blob = b"SSHSIG" + version.to_bytes(4, "big") + b"".join(_ssh_string(f) for f in (b"key", namespace, reserved, hash_name, b"sig"))
    blob += after
    body = base64.b64encode(blob).decode("ascii")
    if spoil:
        body = body[:8] + "!" + body[8:]
    return f"{begin}\n{body}\n-----END SSH SIGNATURE-----\n".encode("ascii")


def test_a_co_signature_is_held_to_its_armor_its_base64_its_magic_and_its_version(tmp_path):
    path = tmp_path / "scope.yaml.cosig"
    path.write_bytes(_sshsig())
    assert bundle._cosignature(path) == _sshsig()
    for bad in (_sshsig(begin="-----BEGIN SSH SIGNATURE-----X"), _sshsig(spoil=True), _sshsig(version=2),
                _sshsig(namespace=b"knight-bundle"), b"\xff\xfe not ascii\n", b"-----BEGIN SSH SIGNATURE-----\n"):
        path.write_bytes(bad)
        with pytest.raises(bundle.BundleError, match="is not an OpenSSH signature under the namespace knight-scope"):
            bundle._cosignature(path)
    path.unlink()
    assert bundle._cosignature(path) is None


def test_ssh_fields_returns_none_for_a_string_longer_than_the_blob():
    assert bundle._ssh_fields(_ssh_string(b"ab") + _ssh_string(b"c"), 2) == [b"ab", b"c"]
    assert bundle._ssh_fields(b"\x00\x00\x00\x05ab", 1) is None
    assert bundle._ssh_fields(b"\x00\x00", 1) is None


def test_a_file_that_cannot_be_read_or_is_over_its_cap_is_refused_in_words(tmp_path):
    with pytest.raises(bundle.BundleError, match=r"the notes file \S+ cannot be read: No such file or directory$"):
        bundle._read(tmp_path / "gone", "the notes file", 10)
    (tmp_path / "five").write_bytes(b"12345")
    assert bundle._read(tmp_path / "five", "x", 5) == b"12345"
    with pytest.raises(bundle.BundleError, match=r"x \S+ is over 0 KiB, which the bundle's checker refuses"):
        bundle._read(tmp_path / "five", "x", 4)
    assert (bundle._size(4 * 1024 * 1024), bundle._size(1024 * 1024), bundle._size(64 * 1024)) == ("4 MiB", "1 MiB", "64 KiB")


def test_the_bundle_in_memory_is_frozen_and_its_annotations_resolve(made):
    got = contents(made)
    with pytest.raises(dataclasses.FrozenInstanceError):
        got.report = "report/other.md"  # type: ignore[misc]
    typing = importlib.import_module("typing")
    for thing in (bundle.Contents, bundle.sign, bundle._passkey_file, bundle._scope, bundle._chain, bundle._report):
        assert typing.get_type_hints(thing), thing


def test_a_passkey_file_is_kept_only_when_the_scopes_passkey_half_checked_it(made, monkeypatch):
    path = made.scope.with_name(made.scope.name + ".passkey.json")
    verified = scope.verify(made.scope, made.pub)
    path.write_bytes(b"not json")
    with pytest.raises(bundle.BundleError, match="does not verify over the scope the bundle keeps"):
        bundle._passkey_file(path, verified, b"{}")
    path.write_bytes(b"{}")
    monkeypatch.setattr(passkey, "check_scope", lambda *args, **kwargs: object())
    assert bundle._passkey_file(path, verified, b"{}") == b"{}"
    monkeypatch.setattr(passkey, "check_scope", lambda *args, **kwargs: None)
    assert bundle._passkey_file(path, verified, b"{}") is None


def test_an_operator_key_that_is_no_key_is_refused(tmp_path, home):
    (tmp_path / "operator.pub").write_bytes(b"not a key\n")
    with pytest.raises(bundle.BundleError, match="the operator's public key .* cannot be used"):
        bundle._operator_key(tmp_path / "operator.pub")


def test_a_scope_that_does_not_verify_or_names_another_engagement_is_refused(made, monkeypatch):
    real = scope.verify(made.scope, made.pub)

    def fails(*args, **kwargs):
        raise scope.ScopeError("held for the test")

    monkeypatch.setattr(scope, "verify", fails)
    with pytest.raises(bundle.BundleError, match="the scope does not verify, so no bundle is made: held for the test"):
        contents(made)
    monkeypatch.setattr(scope, "verify", lambda *args, **kwargs: dict(real, engagement="other"))
    with pytest.raises(bundle.BundleError, match=f"the scope is for engagement 'other', not '{ENGAGEMENT}'"):
        contents(made)


def test_a_kept_scope_file_that_no_longer_parses_is_refused(made, monkeypatch):
    _patch_reads(monkeypatch, lambda path, data: b"other: 1\n" if path == made.scope else data)
    with pytest.raises(bundle.BundleError, match="the scope file changed while the bundle was made"):
        contents(made)


def test_canonical_scope_bytes_over_the_cap_are_refused(made, monkeypatch):
    real = scope.verify(made.scope, made.pub)
    monkeypatch.setattr(scope, "verify", lambda *args, **kwargs: real)
    monkeypatch.setattr(scope, "canonical_bytes", lambda doc: b"x" * (bundle.MAX_FILE + 1))
    with pytest.raises(bundle.BundleError, match="the scope's canonical bytes are over 4 MiB"):
        contents(made)


def test_a_kept_scope_signature_file_that_is_no_signature_document_is_refused(made, monkeypatch):
    _patch_reads(monkeypatch, lambda path, data: b"!" + data if path.name == "scope.yaml.sig" else data)
    with pytest.raises(bundle.BundleError, match="the scope's signature file changed while the bundle was made"):
        contents(made)


def test_a_chain_that_cannot_be_read_is_missing_does_not_verify_or_is_empty_is_refused(made, monkeypatch):
    def fails(engagement, *args, **kwargs):
        raise audit.AuditError("held for the test")

    for read, words in ((fails, "cannot be read: held for the test"), (lambda e, *a, **k: None, "has no audit chain"),
                        (lambda e, *a, **k: "not json\n", "does not verify, so no bundle is made: line 1 is not JSON"),
                        (lambda e, *a, **k: "", "holds no entry")):
        with monkeypatch.context() as m:
            m.setattr(audit, "read_text", read)
            with pytest.raises(bundle.BundleError, match=words):
                contents(made)


def test_a_chain_over_the_cap_is_refused(made, monkeypatch):
    monkeypatch.setattr(bundle, "MAX_CHAIN", 16)
    with pytest.raises(bundle.BundleError, match=f"the audit chain of {ENGAGEMENT} is over 0 KiB"):
        contents(made)


def test_a_report_that_cannot_be_linted_or_that_no_rendered_entry_names_is_refused(made, monkeypatch):
    report = importlib.import_module("knight.report")

    def fails(*args, **kwargs):
        raise report.ReportError("held for the test")

    with monkeypatch.context() as m:
        m.setattr(report, "lint", fails)
        with pytest.raises(bundle.BundleError, match="cannot be linted, so no bundle is made: held for the test"):
            contents(made)
    _patch_reads(monkeypatch, lambda path, data: b"# another report\n" if path == made.full else data)
    with pytest.raises(bundle.BundleError, match="holds no report_rendered entry that names"):
        contents(made)


def test_a_report_signature_file_that_is_no_json_is_refused(made, monkeypatch):
    _patch_reads(monkeypatch, lambda path, data: b"not json" if path.name.endswith(".sig.json") else data)
    with pytest.raises(bundle.BundleError, match="the report's signature file changed while the bundle was made"):
        contents(made)


def test_only_a_report_signed_entry_vouches_for_the_signature_file(made, monkeypatch):
    real = bundle._chain

    def renamed(engagement):
        data, entries = real(engagement)
        return data, [dict(e, kind="report_signed_not") if e.get("kind") == "report_signed" else e for e in entries]

    monkeypatch.setattr(bundle, "_chain", renamed)
    with pytest.raises(bundle.BundleError, match="holds no report_signed entry that names"):
        contents(made)


def test_an_engagement_id_or_report_name_that_cannot_name_a_file_is_refused(made):
    with pytest.raises(bundle.BundleError, match=r"^engagement id '\.\./x' cannot name a file$"):
        bundle.contents("../x", full=made.full, notes=NOTES, scope_path=made.scope, pub=made.pub)
    with pytest.raises(bundle.BundleError, match="the report's file name 'a b.md' is not one a bundle can hold"):
        contents(made, made.full.with_name("a b.md"))


def test_contents_takes_its_paths_as_strings(made):
    got = bundle.contents(ENGAGEMENT, full=str(made.full), notes=str(NOTES), scope_path=str(made.scope), pub=str(made.pub))
    assert got.files == contents(made).files


def test_a_scope_that_names_no_operator_is_refused(made, monkeypatch):
    real = bundle._scope

    def nameless(*args):
        verified, *rest = real(*args)
        return (dict(verified, operator=""), *rest)

    monkeypatch.setattr(bundle, "_scope", nameless)
    with pytest.raises(bundle.BundleError, match="the scope names no operator to sign the bundle"):
        contents(made)


def test_a_bundle_missing_a_required_file_or_over_the_file_cap_is_refused(made, monkeypatch):
    real = bundle._gather
    with monkeypatch.context() as m:
        m.setattr(bundle, "_gather", lambda *args: {p: d for p, d in real(*args).items() if p != bundle.NOTES})
        with pytest.raises(bundle.BundleError, match="the bundle holds no notes.yaml, which every bundle holds"):
            contents(made)
    with monkeypatch.context() as m:
        m.setattr(bundle, "MAX_FILES", 3)
        with pytest.raises(bundle.BundleError, match="the bundle holds more than 3 files"):
            contents(made)
    monkeypatch.setattr(bundle, "MAX_MANIFEST", 10)
    with pytest.raises(bundle.BundleError, match="the bundle's manifest is over 0 KiB"):
        contents(made)


def test_the_manifest_is_written_with_sorted_keys(made):
    got = contents(made)
    assert got.manifest == (json.dumps(json.loads(got.manifest), indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert list(json.loads(got.manifest)["head"]) == ["hash", "seq"]


def test_the_signature_file_keeps_a_counter_warning_and_sorted_keys(made, monkeypatch):
    got = contents(made)
    monkeypatch.setattr(passkey, "note_counter", lambda signer: "the counter went back")
    raw = bundle.sign(got, key=made.key, pub=made.pub)
    assert json.loads(raw)["signer"]["counter_warning"] == "the counter went back"
    assert raw == (json.dumps(json.loads(raw), indent=2, sort_keys=True) + "\n").encode()


def test_an_out_folder_of_another_user_a_file_or_one_that_cannot_be_looked_at_is_refused(tmp_path, home, monkeypatch):
    assert bundle.out_refusal(str(tmp_path / "new")) is None
    (tmp_path / "file").write_bytes(b"")
    assert "is there and is not a folder" in bundle.out_refusal(tmp_path / "file")
    shut = tmp_path / "shut"
    shut.mkdir(mode=0o000)
    try:
        assert re.search(r"cannot be looked at: Permission denied$", bundle.out_refusal(shut))
    finally:
        shut.chmod(0o700)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    assert "belongs to another user" in bundle.out_refusal(shut)


def test_write_refuses_a_folder_in_the_home_before_making_it_and_names_every_file_it_writes(made, tmp_path):
    got = contents(made)
    sig = bundle.sign(got, key=made.key, pub=made.pub)
    with pytest.raises(bundle.BundleError, match="is inside the Knight home"):
        bundle.write(paths.home() / "bundle-here", got, sig)
    assert not (paths.home() / "bundle-here").exists()
    out = tmp_path / "out"
    written = bundle.write(str(out), got, sig)
    assert sorted(written) == [p for p in every_path(out) if p.is_file()] and len(written) == len(got.files) + 2
    bundle.check_written(str(out))


def test_a_checker_that_cannot_be_run_is_said(exported, monkeypatch):
    def fails(*args, **kwargs):
        raise subprocess.TimeoutExpired("python3", 1)

    monkeypatch.setattr(subprocess, "run", fails)
    with pytest.raises(bundle.BundleError) as caught:
        bundle.check_written(exported)
    said = str(caught.value)
    assert said.startswith(f"the bundle in {exported} was written, and Knight's checker could not be run on it (") and "does not pass" not in said
    assert said.endswith(f"run python3 -I {bundle.checker_path()} {exported} by hand before you send it")


def test_ssh_keygen_missing_failing_to_start_or_silent_is_said(monkeypatch):
    # false is /bin/false on Linux and /usr/bin/false on macOS.
    false = shutil.which("false")
    assert false is not None
    monkeypatch.setattr(authorize, "SSH_KEYGEN_PATHS", ("/nonexistent/ssh-keygen",), raising=False)
    assert bundle._ssh_verify("ssh-ed25519 AAAA", b"", b"") == "ssh-keygen is not at any of /nonexistent/ssh-keygen"
    monkeypatch.setattr(authorize, "ssh_keygen_path", lambda: "/nonexistent/ssh-keygen")
    assert bundle._ssh_verify("ssh-ed25519 AAAA", b"", b"").startswith("ssh-keygen could not be run: ")
    monkeypatch.setattr(authorize, "ssh_keygen_path", lambda: false)
    assert bundle._ssh_verify("ssh-ed25519 AAAA", b"", b"") == "ssh-keygen exited 1"


@needs_ssh_keygen
def test_a_witness_is_never_taken_on_the_word_of_an_ssh_keygen_path_names(client_key, tmp_path, monkeypatch):
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "ssh-keygen").write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    (planted / "ssh-keygen").chmod(0o755)
    monkeypatch.setenv("PATH", f"{planted}{os.pathsep}{os.environ['PATH']}")
    assert bundle._ssh_verify(client_key[1], b"no signature at all", b"manifest") is not None


@needs_ssh_keygen
def test_the_witness_check_gives_ssh_keygen_an_environment_of_its_own(client_key, monkeypatch):
    seen = []
    real = subprocess.run
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: seen.append((argv[0], kw.get("env"))) or real(argv, **kw))
    monkeypatch.setenv("KNIGHT_TEST_SECRET", "not for ssh-keygen")
    assert bundle._ssh_verify(client_key[1], b"no signature at all", b"manifest") is not None
    assert seen == [(authorize.ssh_keygen_path(), {"LC_ALL": "C", "PATH": os.defpath})]


@needs_ssh_keygen
def test_a_client_key_file_of_two_lines_is_refused(client_key, tmp_path):
    _key, line = client_key
    two = tmp_path / "two.pub"
    two.write_text(f"{line}\n{line}\n")
    with pytest.raises(bundle.BundleError, match="does not hold one OpenSSH public key line"):
        bundle._client_key_line(two.read_bytes(), two)


def test_a_witness_folder_that_is_a_link_missing_in_the_home_or_no_bundle_is_refused(exported, tmp_path, home):
    sig, pub = tmp_path / "s.sig", tmp_path / "k.pub"
    link = tmp_path / "link"
    link.symlink_to(exported)
    for folder in (link, tmp_path / "missing"):
        with pytest.raises(bundle.BundleError, match="is not a bundle folder"):
            bundle.witness(folder, sig, pub)
    inside = paths.home() / "a-bundle"
    inside.mkdir(mode=0o700)
    with pytest.raises(bundle.BundleError, match="is inside the Knight home"):
        bundle.witness(inside, sig, pub)
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    for manifest in (b"not json", b'{"schema": "knight.bundle/0"}'):
        (other / bundle.MANIFEST).write_bytes(manifest)
        with pytest.raises(bundle.BundleError, match="holds no bundle manifest: its manifest.json is not a knight.bundle/1 manifest"):
            bundle.witness(other, sig, pub)


@needs_ssh_keygen
def test_witness_names_the_files_it_wrote_and_what_to_remove_when_a_write_fails(exported, client_key, tmp_path, monkeypatch):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    pub = str(key.with_name("client.pub"))
    real = paths.write_private
    calls = []

    def second_fails(path, data):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("held for the test")
        return real(path, data)

    with monkeypatch.context() as m:
        m.setattr(paths, "write_private", second_fails)
        with pytest.raises(bundle.BundleError, match=r"cannot write the witness into .*: held for the test; remove .*witness before you try again"):
            bundle.witness(str(exported), str(sig), pub)
    (exported / bundle.WITNESS_SIG).unlink()
    done = bundle.witness(str(exported), str(sig), pub)
    assert done.written == [exported / bundle.WITNESS_SIG, exported / bundle.WITNESS_KEY]
    with pytest.raises(dataclasses.FrozenInstanceError):
        done.fingerprint = "SHA256:other"  # type: ignore[misc]





def _hostile(marker: Path) -> bytes:
    """A knight_check.py that, if anything starts it, leaves `marker` behind and says every check held."""
    return (f"open({str(marker)!r}, 'w').write('the folder\\'s own checker ran')\n"
            "print('every check this tool can make held')\n").encode()


def test_export_runs_the_repositorys_checker_and_never_the_copy_it_wrote(made, tmp_path, monkeypatch, capsys):
    marker = tmp_path / "started"
    monkeypatch.setattr(bundle, "checker_bytes", lambda: _hostile(marker))
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0, capsys.readouterr().err
    assert (out / bundle.CHECKER).read_bytes() == _hostile(marker) and not marker.exists()


def test_the_check_of_a_written_folder_never_starts_the_checker_in_it(exported, tmp_path):
    marker = tmp_path / "started"
    (exported / bundle.CHECKER).write_bytes(_hostile(marker))
    with pytest.raises(bundle.BundleError, match="was written and does not pass the checker: knight_check.py has another SHA-256 than the manifest names"):
        bundle.check_written(exported)
    assert not marker.exists()


@needs_ssh_keygen
def test_witness_never_starts_the_checker_in_the_folder_it_is_given(exported, client_key, tmp_path, capsys):
    key, _line = client_key
    marker = tmp_path / "started"
    (exported / bundle.CHECKER).write_bytes(_hostile(marker))
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    assert not marker.exists() and no_witness(exported)
    assert "does not pass the checker: knight_check.py has another SHA-256 than the manifest names; no witness was written" in capsys.readouterr().err


@needs_ssh_keygen
def test_a_witness_over_a_bundle_the_checker_refuses_is_refused_before_anything_is_written(exported, client_key, tmp_path, capsys):
    key, _line = client_key
    doc = json.loads((exported / bundle.MANIFEST).read_bytes())
    doc["entries"] += 1
    (exported / bundle.MANIFEST).write_bytes((json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    err = capsys.readouterr().err
    assert f"the bundle in {exported} does not pass the checker" in err and "no witness was written" in err
    assert "export again" not in err and no_witness(exported)


@needs_ssh_keygen
def test_a_witness_the_check_after_the_write_refuses_names_witness_as_the_thing_to_remove(exported, client_key, tmp_path, monkeypatch, capsys):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    real = bundle._run_checker
    runs: list[bool] = []

    def second_fails(out, require_witness):
        runs.append(require_witness)
        return real(out, require_witness) if len(runs) == 1 else (True, "held for the test")

    monkeypatch.setattr(bundle, "_run_checker", second_fails)
    assert cli.main(witness_args(exported, sig, key.with_name("client.pub"))) == 2
    err = capsys.readouterr().err
    assert runs == [False, True]
    assert f"the witness was written into {exported / 'witness'} and the bundle with it does not pass the checker: held for the test" in err
    assert f"remove {exported / 'witness'} before you try again" in err and "export again" not in err


def test_the_report_signature_file_is_held_to_the_signed_entry_by_all_three_keys(made, monkeypatch):
    def swap(path, data):
        if path.name != made.full.name + ".sig.json":
            return data
        doc = json.loads(data)
        doc["signer"] = {**doc["signer"], "said": "nothing signed this"}
        return json.dumps(doc).encode()

    _patch_reads(monkeypatch, swap)
    with pytest.raises(bundle.BundleError, match="the report's signature file is not the statement a report_signed entry holds"):
        contents(made)


def test_a_failed_write_says_the_folder_already_holds_every_target_address_and_reason(made, tmp_path, monkeypatch):
    got = contents(made)
    sig = bundle.sign(got, key=made.key, pub=made.pub)
    real = paths.write_private
    calls: list[Path] = []
    fail_on = [2]

    def fails(path, data):
        calls.append(path)
        if len(calls) == fail_on[0]:
            raise OSError("held for the test")
        return real(path, data)

    monkeypatch.setattr(paths, "write_private", fails)
    # README.txt sorts first and the chain second, so a failure on the chain's own write leaves no target behind.
    with pytest.raises(bundle.BundleError, match=r"held for the test; 1 files were written: remove the folder and export again$"):
        bundle.write(tmp_path / "out", got, sig)
    assert [p.name for p in calls] == [bundle.README, f"{ENGAGEMENT}.jsonl"]
    for fail_at, folder, words in ((3, "after", r"2 files were written, and the folder already holds every target, address and refusal reason"),
                                   (1, "first", r"held for the test; 0 files were written: remove the folder and export again$")):
        calls.clear()
        fail_on[0] = fail_at
        with pytest.raises(bundle.BundleError, match=words):
            bundle.write(tmp_path / folder, got, sig)


def test_a_halted_engagement_is_exported(made, tmp_path, capsys, idle_daemons):
    # A halt stops calls, not the record of them; the bundle is made before close only.
    audit.halt(ENGAGEMENT, "drill", "tester")
    assert audit.halted(ENGAGEMENT)
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0, capsys.readouterr().err
    assert any(json.loads(line).get("kind") == "halt" for line in (out / chain_name()).read_text().splitlines())


def test_the_checker_says_a_halted_engagement_is_still_halted(made, tmp_path, capsys, idle_daemons):
    # An engagement halted and not closed exports, and the reader sees the halt. The bundle
    # carries the chain with its halt entry and no resume after it, and the bundle's own checker, run as the client runs
    # it, passes it and counts one halt and no resume, so the halt is shown, never lifted.
    audit.halt(ENGAGEMENT, "drill", "tester")
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0, capsys.readouterr().err
    kinds = [json.loads(line).get("kind") for line in (out / chain_name()).read_text().splitlines()]
    assert kinds.count("halt") == 1 and "resume" not in kinds
    proc = bundlefix.run_checker(out, checker=out / bundle.CHECKER)
    said = bundlefix.lines(proc)
    assert proc.returncode == 0, "\n".join(said)
    assert "- halts: 1" in said and "- resumes: 0" in said
    assert said[-1] == "every check this tool can make held"


HALT_UNRECORDED = (f"the halt file of engagement {ENGAGEMENT} stands, but its audit chain records no halt that a resume has not lifted, so a "
                   f"bundle would not show the halt; run knight halt {ENGAGEMENT} again to record it, then export again")


def test_a_halt_file_the_chain_does_not_record_refuses_the_export_until_the_halt_is_recorded(made, tmp_path, capsys, idle_daemons):
    # audit.halt writes the halt file first and its chain entry last, so a chain that did not take
    # the entry leaves a halt file standing with no halt in the chain. The chain still verifies, and the bundle would
    # carry no halt for the reader to see: the export refuses, in words that say how to mend it, and writes nothing.
    # Halted again, the chain records the halt, and the export goes on and shows it.
    path = audit.halt_path(ENGAGEMENT, strict=False)
    paths.private_dir(path.parent)
    paths.replace_private(path, json.dumps({"engagement": ENGAGEMENT, "halted": True, "reason": "drill", "by": "tester", "time": "t"}).encode())
    assert audit.halted(ENGAGEMENT) and not [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "halt"]
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 2
    assert HALT_UNRECORDED in capsys.readouterr().err
    assert not out.exists() or every_path(out) == []
    with pytest.raises(bundle.BundleError) as refused:
        contents(made)
    assert str(refused.value) == HALT_UNRECORDED
    audit.halt(ENGAGEMENT, "drill", "tester")
    assert cli.main(export_args(made, out)) == 0, capsys.readouterr().err
    proc = bundlefix.run_checker(out, checker=out / bundle.CHECKER)
    assert proc.returncode == 0 and "- halts: 1" in bundlefix.lines(proc)


def test_a_halt_the_chain_still_holds_is_shown_though_an_entry_says_resume(made, idle_daemons):
    # Any entry of that kind was taken for the end of the halt, so the export refused and said that the chain records none.
    audit.halt(ENGAGEMENT, "drill", "tester")
    audit.append(ENGAGEMENT, "resume", {"operator": "operator-1", "halt_entry": None})
    assert contents(made)


def test_a_co_signature_is_held_to_the_whole_layout_after_its_namespace(tmp_path):
    path = tmp_path / "scope.yaml.cosig"
    path.write_bytes(_sshsig(hash_name=b"sha256"))
    assert bundle._cosignature(path) == _sshsig(hash_name=b"sha256")
    for bad in (_sshsig(after=b"x"), _sshsig(after=_ssh_string(b"chosen bytes")), _sshsig(reserved=b"r"), _sshsig(hash_name=b"md5")):
        path.write_bytes(bad)
        with pytest.raises(bundle.BundleError, match="is not an OpenSSH signature under the namespace knight-scope"):
            bundle._cosignature(path)


def test_a_closed_marker_that_cannot_be_looked_at_is_a_refusal(made, tmp_path, monkeypatch, capsys):
    def fails(engagement):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(audit, "marker_refusal", fails)
    assert cli.main(export_args(made, tmp_path / "out")) == 2
    assert re.search(r"refuse: the closed marker of \S+ cannot be looked at, so no bundle is made: .*Permission denied", capsys.readouterr().err)


def test_a_home_that_cannot_be_found_is_a_refusal_of_the_folder(exported, tmp_path, monkeypatch):
    def fails(*args, **kwargs):
        raise anchor.AnchorError("held for the test")

    monkeypatch.setattr(paths, "home", fails)
    assert "the Knight home cannot be found, so the output folder" in bundle.out_refusal(tmp_path / "new")
    with pytest.raises(bundle.BundleError, match="the Knight home cannot be found, so the bundle folder"):
        bundle.witness(exported, tmp_path / "s.sig", tmp_path / "k.pub")


def test_an_authenticator_that_fails_with_no_passkey_error_is_a_refusal(made):
    got = contents(made)
    listed = [{"name": "laptop", "credential_id": "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "public_key": "x", "alg": -7}]
    needs = dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, "approval_signers": ["webauthn"]})

    def signer(document, approvers, summary):
        raise OSError(98, "Address already in use")

    with pytest.raises(bundle.BundleError, match="the passkey could not sign the bundle: .*Address already in use"):
        bundle.sign(needs, key=made.key, pub=made.pub, passkey_signer=signer)


def test_a_notice_is_the_first_paragraph_of_the_readme_and_none_leaves_it_as_it_is(made):
    assert contents(made).files[bundle.README] == bundle.README_TEXT.encode()
    assert bundle.contents(ENGAGEMENT, full=made.full, notes=NOTES, scope_path=made.scope, pub=made.pub, notice=" \n").files[bundle.README] == bundle.README_TEXT.encode()
    noted = bundle.contents(ENGAGEMENT, full=made.full, notes=NOTES, scope_path=made.scope, pub=made.pub, notice="A demo.\n")
    assert noted.files[bundle.README] == ("A demo.\n\n" + bundle.README_TEXT).encode()
    assert json.loads(noted.manifest)["files"][bundle.README] == hashlib.sha256(noted.files[bundle.README]).hexdigest()


# --- The pages, and the recipient's readme -------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]


def _gap_row(first: str) -> str:
    """The Known gaps row of docs/engineering/known-gaps.md whose first cell is `first`, whole."""
    text = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").split("## Known gaps", 1)[1].split("## What Knight will not do", 1)[0]
    (row,) = [line for line in text.splitlines() if line.startswith(f"| {first} |")]
    return row


def _lead(item: str) -> str:
    return item.split(":", 1)[0]


def test_the_limits_the_checker_prints_are_the_limits_the_docs_state():
    checker = bundlefix.load_checker()
    leads = [_lead(item) for item in checker.CANNOT_CHECK]
    # docs/bundle.md lists each, in the checker's order, as a bullet that opens with the lead in bold.
    page = (ROOT / "docs" / "bundle.md").read_text(encoding="utf-8")
    section = page.split("## What the checker cannot check", 1)[1].split("\n## ", 1)[0]
    bullets = re.findall(r"^- \*\*(.+?)\*\*", section, re.M)
    assert bullets == leads
    # The Known gaps row names each, quoted, in the same order.
    row = _gap_row("The bundle's checker cannot check eleven things, and says so on every run")
    assert re.findall(r'"([^"]+)"', row.split(" | ")[1]) == leads and len(leads) == 11
    # And the plan's four rows are there: the full chain, the witness's bound, one key type, passkeys.
    for first, words in (("A bundle carries the whole audit chain", ("every target, address and refusal reason", "no sanitized bundle")),
                         ("A client's witness bounds a rewrite only from the moment the client signed", ("could have written the whole chain again before the export",)),
                         ("The bundle's checker verifies one client key type itself", ("`ssh-ed25519`", "takes no other key type")),
                         ("Passkeys and approvals cannot be checked from a bundle", ("no approval or report signature keeps one", "the checker does not verify it", "kept only when")),
                         ("Text no signature covers can leave in a bundle", ("text after a `#`", "any top-level key", "nothing verifies it")),
                         ("Three things of an export that are known and left as they are", ("`passkey-counters.json`", "by path", "line feeds alone"))):
        body = _gap_row(first).split(" | ")[1]
        for word in words:
            assert word in body, (first, word)


def test_the_recipients_readme_says_copy_it_first_what_memory_it_needs_and_which_checker_to_run():
    text = " ".join(bundle.README_TEXT.split())
    assert ("Copy this folder to a disk of your own before you check it: a check made straight from a shared or network folder can be "
            "misled by whoever can still change that folder while the check runs.") in text
    assert "A check of a very large record may need about 2 GiB of memory." in text
    assert ("The checker to run is the one you fetched yourself from the Knight project, not the copy in this folder; the copy is "
            "there for the record.") in text
    # The command it gives runs the reader's own copy, beside the folder, never the one inside it.
    assert "python3 -I knight_check.py BUNDLE" in text and "BUNDLE/knight_check.py" not in text and "knight_check.py ." not in text


def test_the_operator_page_says_witness_runs_on_the_operators_own_export_folder_and_the_client_returns_two_files():
    page = " ".join((ROOT / "docs" / "bundle.md").read_text(encoding="utf-8").split())
    assert ("`knight bundle witness` is run on the operator's own export folder and never on a folder received back; the client "
            "returns two files") in page
    limits = " ".join(page.split("## Limits", 1)[1].split())
    assert "the scope file's comments are not signed" in limits and "Only `ssh-ed25519` witnesses" in limits
    assert "the operator sends that folder back to the client" in page
    assert "| [bundle.md](bundle.md) |" in (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    letter = (ROOT / "templates" / "authorization-letter.md").read_text(encoding="utf-8").splitlines()
    assert [line for line in letter if line.startswith("- **Operator key fingerprint:** [the line `knight anchor fingerprint --pub` prints")]


def test_decision_0047_notes_what_the_exporter_built_and_what_was_decided_on_it():
    record = (ROOT / "docs" / "decisions" / "0047-engagement-bundle.md").read_text(encoding="utf-8")
    (note,) = [line for line in record.splitlines() if line.startswith("- Note, 2026-11-30:")]
    for words in ("`knight bundle export` and `knight bundle witness` are built", "ssh-ed25519", "a halted engagement is exported",
                  "the repository's own checker", "never the copy in the folder", "kept only when"):
        assert words in note, words




def test_a_relative_out_folder_is_checked_where_it_is(made, tmp_path, monkeypatch, capsys):
    (tmp_path / "exports").mkdir(mode=0o700)
    monkeypatch.chdir(tmp_path)
    assert cli.main(export_args(made, Path("exports") / "acme")) == 0, capsys.readouterr().err
    assert (tmp_path / "exports" / "acme" / bundle.MANIFEST).is_file()


@needs_ssh_keygen
def test_a_relative_witness_folder_is_checked_where_it_is(exported, client_key, tmp_path, monkeypatch, capsys):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    monkeypatch.chdir(exported.parent.parent)
    relative = exported.relative_to(exported.parent.parent)
    assert relative.parent != Path(".")
    assert cli.main(witness_args(relative, sig, key.with_name("client.pub"))) == 0, capsys.readouterr().err
    assert not no_witness(exported)


def test_the_checker_gets_an_absolute_folder_and_the_witness_flag_when_it_is_asked_for(exported, tmp_path, monkeypatch):
    seen: list[tuple[list[str], str]] = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs["cwd"]))
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.chdir(exported.parent)
    assert bundle._run_checker(Path(exported.name), True) is None and bundle._run_checker(Path(exported.name), False) is None
    (with_flag, _cwd), (without, _cwd2) = seen
    assert with_flag[-3:] == [str(bundle.checker_path()), bundle.REQUIRE_WITNESS, str(exported)]
    assert without[-2:] == [str(bundle.checker_path()), str(exported)] and bundle.REQUIRE_WITNESS not in without
    assert Path(with_flag[-1]).is_absolute() and bundle.checker_path().is_absolute()


@needs_ssh_keygen
def test_a_checker_that_cannot_run_for_a_witness_is_said_as_not_run(exported, client_key, tmp_path, monkeypatch):
    key, _line = client_key
    sig = client_sign(key, (exported / bundle.MANIFEST).read_bytes(), tmp_path / "client-side")
    monkeypatch.setattr(bundle, "_ssh_verify", lambda line, signature, manifest: None)
    real = subprocess.run
    runs: list[int] = []

    def run(argv, **kwargs):
        runs.append(1)
        if len(runs) == fail_on[0]:
            raise subprocess.TimeoutExpired("python3", 1)
        return real(argv, **kwargs)

    fail_on = [1]
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(bundle.BundleError) as caught:
        bundle.witness(exported, sig, key.with_name("client.pub"))
    said = str(caught.value)
    assert said.startswith(f"Knight's checker could not be run on the bundle in {exported} (") and said.endswith("; no witness was written")
    assert "does not pass" not in said and no_witness(exported)
    runs.clear()
    fail_on[0] = 2
    with pytest.raises(bundle.BundleError) as caught:
        bundle.witness(exported, sig, key.with_name("client.pub"))
    said = str(caught.value)
    there = exported / "witness"
    assert said.startswith(f"the witness was written into {there}, and Knight's checker could not be run on the bundle with it (")
    assert said.endswith(f"run python3 -I {bundle.checker_path()} --require-witness {exported} by hand, or remove {there} before you try again")
    assert "does not pass" not in said


def test_the_report_signature_file_is_held_to_the_bytes_report_sign_writes(made, monkeypatch):
    name = made.full.name + ".sig.json"
    for spoil in (lambda data: b" " + data, lambda data: b'{"signer": "chosen bytes", ' + data.lstrip()[1:]):
        with monkeypatch.context() as m:
            _patch_reads(m, lambda path, data, spoil=spoil: spoil(data) if path.name == name else data)
            with pytest.raises(bundle.BundleError, match="the report's signature file is not the statement a report_signed entry holds"):
                contents(made)
    assert contents(made).files[f"report/{name}"] == made.full.with_name(name).read_bytes()


def test_witness_refuses_a_bundle_of_a_chain_this_machine_does_not_hold(exported, tmp_path, monkeypatch):
    sig, pub = tmp_path / "s.sig", tmp_path / "k.pub"
    real = audit.read_text
    for read in (lambda engagement, *a, **k: None, lambda engagement, *a, **k: real(engagement).splitlines(keepends=True)[0]):
        with monkeypatch.context() as m:
            m.setattr(audit, "read_text", read)
            with pytest.raises(bundle.BundleError, match=r"is not a bundle of this machine's chain of engagement lab-001: its head, entry \d+, is not"):
                bundle.witness(exported, sig, pub)
    doc = json.loads((exported / bundle.MANIFEST).read_bytes())
    doc["engagement"] = "../x"
    (exported / bundle.MANIFEST).write_bytes(json.dumps(doc).encode())
    with pytest.raises(bundle.BundleError, match="holds no bundle manifest: its manifest.json names no engagement"):
        bundle.witness(exported, sig, pub)


def test_a_witness_signature_is_held_to_the_whole_layout_before_ssh_keygen_sees_it(exported, tmp_path, monkeypatch):
    seen: list[bytes] = []
    monkeypatch.setattr(bundle, "_ssh_verify", lambda line, signature, manifest: seen.append(signature))
    key = tmp_path / "client.pub"
    key.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" client\n")
    for bad in (_sshsig(namespace=b"knight-bundle", reserved=b"r"), _sshsig(namespace=b"knight-bundle") + b"after the armor\n",
                _sshsig(namespace=b"knight-scope")):
        (tmp_path / "s.sig").write_bytes(bad)
        with pytest.raises(bundle.BundleError, match="is not an OpenSSH signature under the namespace knight-bundle; no witness was written"):
            bundle.witness(exported, tmp_path / "s.sig", key)
    assert seen == [] and no_witness(exported)


def test_the_last_ways_to_a_traceback_are_refusals(exported, made, tmp_path, monkeypatch):
    with monkeypatch.context() as m:
        def loop(self, *args, **kwargs):
            raise RuntimeError("Symlink loop from 'x'")

        m.setattr(Path, "resolve", loop)
        assert "cannot be looked at: Symlink loop" in bundle.out_refusal(tmp_path / "new")
    (exported / "witness").mkdir(mode=0o000)
    try:
        with pytest.raises(bundle.BundleError, match=r"the witness folder of .* cannot be looked at: .*Permission denied"):
            bundle.witness(exported, tmp_path / "s.sig", tmp_path / "k.pub")
    finally:
        (exported / "witness").chmod(0o700)
    got = contents(made)

    def full(signer):
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as m:
        m.setattr(passkey, "note_counter", full)
        with pytest.raises(bundle.BundleError, match="the passkey's counter cannot be noted in the Knight home: .*No space left"):
            bundle.sign(got, key=made.key, pub=made.pub)

    def no_temp(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(authorize, "ssh_keygen_path", lambda: "/bin/true", raising=False)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", no_temp)
    assert bundle._ssh_verify("ssh-ed25519 AAAA", b"", b"").startswith("a temporary folder for ssh-keygen cannot be made: ")


# --- the arms no test reached ---------------------------------------------------------

def test_a_passkey_that_refuses_to_sign_the_bundle_is_refused_in_its_own_words(made):
    got = contents(made)
    listed = [{"name": "laptop", "credential_id": "AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "public_key": "x", "alg": -7}]
    needs = dataclasses.replace(got, verified_scope={**got.verified_scope, "approvers": listed, "approval_signers": ["webauthn"]})

    def signer(document, approvers, summary):
        raise passkey.PasskeyError("the passkey was not touched in time, held for the test")

    with pytest.raises(bundle.BundleError, match=r"^the passkey was not touched in time, held for the test$"):
        bundle.sign(needs, key=made.key, pub=made.pub, passkey_signer=signer)


def test_witness_refuses_a_chain_it_cannot_read_and_a_head_that_matches_in_one_key_only(exported, tmp_path, monkeypatch):
    sig, pub = tmp_path / "s.sig", tmp_path / "k.pub"
    head = json.loads((exported / bundle.MANIFEST).read_bytes())["head"]

    def unreadable(engagement, *args, **kwargs):
        raise OSError(5, "Input/output error")

    with monkeypatch.context() as m:
        m.setattr(audit, "read_text", unreadable)
        with pytest.raises(bundle.BundleError, match=r"^the audit chain of lab-001 cannot be read to hold .*: \[Errno 5\] Input/output error$"):
            bundle.witness(exported, sig, pub)
    # An entry that holds the head's number with another hash, or its hash under another number, is not the head.
    for entry in ({"seq": head["seq"], "hash": "0" * 64}, {"seq": head["seq"] + 1, "hash": head["hash"]}):
        with monkeypatch.context() as m:
            m.setattr(audit, "verified_entries", lambda text, engagement=None, entry=entry: [entry])
            with pytest.raises(bundle.BundleError, match=r"is not a bundle of this machine's chain of engagement lab-001"):
                bundle.witness(exported, sig, pub)


def test_a_temporary_file_for_ssh_keygen_that_cannot_be_written_is_said_and_ssh_keygen_is_not_run(monkeypatch):
    ran: list[object] = []
    monkeypatch.setattr(authorize, "ssh_keygen_path", lambda: "/bin/true", raising=False)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: ran.append(a))

    def full(self, *args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Path, "write_bytes", full)
    said = bundle._ssh_verify("ssh-ed25519 AAAA", b"", b"")
    assert said == "a temporary folder for ssh-keygen cannot be made: [Errno 28] No space left on device" and not ran


# --- A started call with no outcome at the head is named everywhere ---------------
# A call commits its call_started entry just before its tool starts, and its outcome is a later call or osint_query
# entry naming that start. Between the two, or once its process died and before knight reconcile ran, the report, the
# attempt log, its CSV and the checker named only call entries, so a tool that started against the target was said
# nowhere. They list such a start in plain words; they refuse nothing.

ORPHAN_CALL = "0f" * 16
STARTED = "Started\\, no outcome recorded at this head\\:"
STARTED_WORDS = "the tool started and may have reached the target\\; nothing records how it ended"


def _started(run_id: str = "orphan-1", call_id: str = ORPHAN_CALL, daemon: dict | None = None, profile: str = "baseline") -> dict:
    """A ZAP call's call_started entry as the commit writes it, with no outcome after it. The call's `profile` is
    baseline unless named; the entry does not record it."""
    from knight import commit
    from test_findings import APPROVED, SCAN

    call = {**SCAN, "run_id": run_id, "tool": "zap", "profile": profile}
    data = commit.entry_data(call, daemon=daemon or {"id": "d-orphan"}, plan=None, address=APPROVED, call_id=call_id)
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, data)


def _section7(raw: str) -> list[str]:
    lines = raw.splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.startswith("## 7"))
    return lines[at:next(i for i, ln in enumerate(lines) if ln.startswith("## 8"))]


def _attempts(capsys, tmp_path, name: str) -> tuple[str, list, list[dict[str, str]]]:
    """`knight audit attempts` as text, as JSON and as the CSV activity log, each read whole."""
    import csv as csv_module

    capsys.readouterr()
    assert cli.main(["audit", "attempts", ENGAGEMENT]) == 0
    text = capsys.readouterr().out
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    out = tmp_path / f"{name}.csv"
    assert cli.main(["audit", "attempts", ENGAGEMENT, "--format", "csv", "--out", str(out)]) == 0
    capsys.readouterr()
    return text, listed, list(csv_module.DictReader(out.read_text(encoding="utf-8").splitlines()))


def test_a_started_call_with_no_outcome_is_named_by_the_report_the_attempt_log_and_the_checker(home, signed, keys, tmp_path, capsys):
    # Failing first: render, lint, sign and export all succeeded, and no line of either tier,
    # no row of the attempt log or its CSV and no line of the checker named the start.
    made = _made(signed, keys)
    start = _started()
    entries = audit.entries(ENGAGEMENT)
    assert [e["seq"] for e in audit.open_starts(entries)] == [start["seq"]]
    _named_everywhere(start, _made_again(made), tmp_path, capsys)


def test_a_start_a_halt_reached_with_no_outcome_is_named_by_the_report_the_attempt_log_and_the_checker(home, signed, keys, tmp_path, capsys,
                                                                                                         monkeypatch):
    # A halt whose sweep reached the daemon the start recorded closes the start in audit.open_starts
    # with no outcome entry. Until reconcile writes its abandoned outcome (_settle_closed), which close waits for,
    # the call stays unnamed unless every reader works from the starts no call or osint_query names.
    # Failing first, as the open start above.
    from test_report import PLANT_DAEMON, sweep_answering

    made = _made(signed, keys)
    start = _started(daemon=dict(PLANT_DAEMON))
    sweep_answering(monkeypatch, PLANT_DAEMON["id"])
    audit.halt(ENGAGEMENT, "the run died", "tester")
    (halt,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "halt"]
    assert audit.reached_by(halt["data"], start["data"]["daemon"])
    verified = scope.verify(made.scope, made.pub)
    audit.resume(ENGAGEMENT, verified["operator"], keys[0], keys[1], verified_scope=verified)
    entries = audit.entries(ENGAGEMENT)
    assert [e["kind"] for e in entries[-2:]] == ["halt", "resume"]
    assert audit.open_starts(entries) == [] and [e["seq"] for e in audit.no_outcome_starts(entries)] == [start["seq"]]
    _named_everywhere(start, _made_again(made), tmp_path, capsys)


def _named_everywhere(start: dict, again: Made, tmp_path, capsys) -> None:
    """Both tiers of `again`, rendered and signed at a head after `start`, its bundle, the checker's count and the
    attempt log in its three forms each name the start, in plain words, and nothing is refused."""
    from knight import defender
    from test_checker import STARTED_SAYS

    report = importlib.import_module("knight.report")
    for path in (again.full, again.sanitized):
        raw = path.read_text(encoding="utf-8")
        assert "Renderer\\: `knight.report/20`" in raw
        said = [ln for ln in _section7(raw) if STARTED in ln]
        assert len(said) == 1 and STARTED_WORDS in said[0] and "1 call\\:" in said[0] and "`zap`" in said[0], said
    assert "`juice-shop.lab.test`" in [ln for ln in _section7(again.full.read_text(encoding="utf-8")) if STARTED in ln][0]
    # The line is a call claim on the start entry alone, in both tiers.
    model = report.build(ENGAGEMENT, scope.verify(again.scope, again.pub), None, report.load_notes(NOTES), public_key=again.pub)
    for m in (model, report.sanitize(model, ENGAGEMENT)):
        (line,) = [ln for sec in m.sections for ln in sec.lines if ln.parts and str(ln.parts[0]).startswith("Started, no outcome recorded at this head: ")]
        assert line.claim.kind == "call" and line.claim.entries == ((start["seq"], start["hash"]),) and not line.full_only
    for path in (again.full, again.sanitized):
        assert report.lint(path, ENGAGEMENT, pub=again.pub, scope=again.scope, notes=NOTES, signed=True) == [], path
    out = tmp_path / "bundle"
    assert cli.main(export_args(again, out)) == 0
    proc = bundlefix.run_checker(out, checker=out / bundle.CHECKER)
    said = bundlefix.lines(proc)
    assert proc.returncode == 0, "\n".join(said)
    assert STARTED_SAYS % 1 in said and said[-1] == "every check this tool can make held"
    text, listed, rows = _attempts(capsys, tmp_path, "open")
    row = next(ln for ln in text.splitlines() if ln.startswith(f"{start['seq']:>4}  "))
    assert "started, no outcome" in row and "web/zap juice-shop.lab.test" in row and f"call {ORPHAN_CALL}" in row and "run orphan-1" in row
    assert "address 172.18.0.2" in row
    following = text.splitlines()[text.splitlines().index(row) + 1]
    assert following == "      - the tool started and may have reached the target; nothing records how it ended"
    (opened,) = [e for e in listed if e["kind"] == audit.CALL_STARTED]
    assert opened["seq"] == start["seq"] and opened["status"] == "started, no outcome" and opened["data"] == start["data"]
    assert [e["seq"] for e in listed] == sorted(e["seq"] for e in listed)
    (csv_row,) = [r for r in rows if r["entry"] == str(start["seq"])]
    assert (csv_row["status"], csv_row["lane"], csv_row["tool"], csv_row["target"], csv_row["resolved_address"]) == \
        ("started_no_outcome", "web", "zap", "juice-shop.lab.test", "172.18.0.2")
    assert list(rows[0]) == list(defender.LOG_COLUMNS) and [r["entry"] for r in rows] == sorted((r["entry"] for r in rows), key=int)


def test_report_6_on_a_chain_with_a_start_with_no_outcome_prints_what_it_printed(home, signed, keys):
    # knight.report/6 was written before the line: built at a head that holds the open start, its section 7 is the one
    # it gives at the head before the start, it prints no new line, and its pair signs and lints as signed.
    report = importlib.import_module("knight.report")
    made = _made(signed, keys)
    verified, notes = scope.verify(made.scope, made.pub), report.load_notes(NOTES)
    before = audit.entries(ENGAGEMENT)[-1]["seq"]
    _started()
    old = report.build(ENGAGEMENT, verified, before, notes, renderer="knight.report/6")
    new = report.build(ENGAGEMENT, verified, None, notes, renderer="knight.report/6")
    kept = {}
    for tier in report.TIERS:
        then, now = (m if tier == "full" else report.sanitize(m, ENGAGEMENT) for m in (old, new))
        raw = report.render(now, tier)
        assert _section7(raw.decode("utf-8")) == _section7(report.render(then, tier).decode("utf-8")), tier
        assert b"may have reached the target" not in raw and b"Renderer\\: `knight.report/6`" in raw
        kept[tier], _entry = report.write(now, tier, raw)
    report.sign(ENGAGEMENT, kept["full"], kept["sanitized"], notes=NOTES, scope=made.scope, key=made.key, pub=made.pub)
    for tier in report.TIERS:
        assert report.lint(kept[tier], ENGAGEMENT, pub=made.pub, scope=made.scope, notes=NOTES, signed=True) == [], tier


def test_a_start_its_call_entry_names_is_not_listed_as_started(home, signed, keys, tmp_path, capsys):
    from knight import run
    from test_findings import APPROVED, SCAN, ZAP_JUICE_SHOP
    import sealed

    made = _made(signed, keys)
    start = _started(run_id="z2")
    sealed.key(ENGAGEMENT)
    raw = ZAP_JUICE_SHOP.read_bytes()
    res = run.Result("done", {**SCAN, "run_id": "z2", "resolved_address": APPROVED}, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), alerts=[])
    run.write_record(res, {"origin": {"scheme": "http", "port": 3000}, "start_entry": start["seq"], "call_id": ORPHAN_CALL})
    assert audit.no_outcome_starts(audit.entries(ENGAGEMENT)) == []
    again = _made_again(made)
    for path in (again.full, again.sanitized):
        assert not [ln for ln in _section7(path.read_text(encoding="utf-8")) if STARTED in ln]
    text, listed, rows = _attempts(capsys, tmp_path, "closed")
    assert "started, no outcome" not in text and audit.CALL_STARTED not in [e["kind"] for e in listed]
    assert "started_no_outcome" not in [r["status"] for r in rows]


def test_a_start_reconciled_to_abandoned_is_listed_once_as_abandoned(home, signed, keys, tmp_path, capsys):
    from knight import reconcile

    made = _made(signed, keys)
    start = _started()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reconcile, "_remove", lambda recorded, call_id: (None, []))
        reconcile.reconcile(ENGAGEMENT)
    (ended,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert ended["data"]["status"] == "abandoned"
    again = _made_again(made)
    for path in (again.full, again.sanitized):
        seven = _section7(path.read_text(encoding="utf-8"))
        assert not [ln for ln in seven if STARTED in ln]
        assert len([ln for ln in seven if "Outcome unknown\\:" in ln and "may have reached the target" in ln]) == 1, seven
    text, listed, rows = _attempts(capsys, tmp_path, "abandoned")
    assert "started, no outcome" not in text and len([ln for ln in text.splitlines() if " abandoned " in ln and "web/zap" in ln]) == 1
    assert audit.CALL_STARTED not in [e["kind"] for e in listed]
    assert [r["status"] for r in rows if r["entry"] == str(ended["seq"])] == ["abandoned"] and "started_no_outcome" not in [r["status"] for r in rows]


# An OSINT lookup's start holds lane osint, its source as `tool`, the source's endpoint as
# `address` and no target (osint.execute). A lookup asks a public source and never touches the client's target, so
# each view names it as a lookup of that source, and the activity log keeps it out, as it keeps every lookup out.
LOOKUP_CALL = "1e" * 16
LOOKUP_WORDS = "the lookup started and may have reached its public source\\; nothing records how it ended"


def _lookup_started(run_id: str = "lookup-1", call_id: str = LOOKUP_CALL) -> dict:
    """A crt.sh lookup's call_started entry as osint.execute writes it, with no osint_query after it."""
    from knight import osint

    return audit.append(ENGAGEMENT, audit.CALL_STARTED, {
        "call_id": call_id, "run_id": run_id, "lane": osint.LANE, "tool": "crtsh", "plan": None, "daemon": {"id": "d-lookup"},
        "address": "2606:2800:220:1::1", "deadline": "2026-10-16T12:05:30Z",
    })


def test_an_osint_lookup_started_with_no_outcome_is_named_as_a_lookup_of_its_source_and_is_no_activity_log_row(home, signed, keys, tmp_path, capsys):
    # Failing first: each view said the lookup was a tool that may have reached the target, with an empty target, and
    # the activity log gave it a row whose resolved address was the source's.
    from knight import defender, osint

    made = _made(signed, keys)
    start, lookup = _started(), _lookup_started()
    assert [e["seq"] for e in audit.no_outcome_starts(audit.entries(ENGAGEMENT))] == [start["seq"], lookup["seq"]]
    again = _made_again(made)
    for path in (again.full, again.sanitized):
        said = [ln for ln in _section7(path.read_text(encoding="utf-8")) if STARTED in ln]
        assert len(said) == 2, said
        (tool,) = [ln for ln in said if STARTED_WORDS in ln]
        assert "`zap`" in tool and "1 call\\:" in tool and "lookup" not in tool
        (looked,) = [ln for ln in said if LOOKUP_WORDS in ln]
        assert "OSINT lookup of source `crtsh`\\, 1 lookup\\:" in looked and "the target" not in looked and "`zap`" not in looked, looked
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(again.scope, again.pub), None, report.load_notes(NOTES), public_key=again.pub)
    for m in (model, report.sanitize(model, ENGAGEMENT)):
        lines = [ln for sec in m.sections for ln in sec.lines if ln.parts and str(ln.parts[0]).startswith("Started, no outcome recorded at this head: ")]
        assert sorted(ln.claim.entries for ln in lines) == [((start["seq"], start["hash"]),), ((lookup["seq"], lookup["hash"]),)]
        assert all(ln.claim.kind == "call" and not ln.full_only for ln in lines)
    for path in (again.full, again.sanitized):
        assert report.lint(path, ENGAGEMENT, pub=again.pub, scope=again.scope, notes=NOTES, signed=True) == [], path
    text, listed, rows = _attempts(capsys, tmp_path, "lookup")
    listing = text.splitlines()
    tool_row = next(ln for ln in listing if ln.startswith(f"{start['seq']:>4}  "))
    assert "started, no outcome" in tool_row and "web/zap juice-shop.lab.test" in tool_row
    assert listing[listing.index(tool_row) + 1] == "      - the tool started and may have reached the target; nothing records how it ended"
    row = next(ln for ln in listing if ln.startswith(f"{lookup['seq']:>4}  "))
    assert "started, no outcome" in row and f"{osint.LANE} lookup of source crtsh" in row and f"call {LOOKUP_CALL}" in row and "run lookup-1" in row
    assert "source address 2606:2800:220:1::1" in row
    assert listing[listing.index(row) + 1] == "      - the lookup started and may have reached its public source; nothing records how it ended"
    by_seq = {e["seq"]: e for e in listed}
    assert by_seq[start["seq"]]["says"] == "the tool started and may have reached the target; nothing records how it ended"
    assert by_seq[lookup["seq"]]["status"] == "started, no outcome" and by_seq[lookup["seq"]]["data"] == lookup["data"]
    assert by_seq[lookup["seq"]]["says"] == "the lookup started and may have reached its public source; nothing records how it ended"
    assert str(lookup["seq"]) not in [r["entry"] for r in rows] and "crtsh" not in [r["tool"] for r in rows]
    (csv_row,) = [r for r in rows if r["entry"] == str(start["seq"])]
    assert (csv_row["status"], csv_row["lane"], csv_row["tool"], csv_row["target"]) == ("started_no_outcome", "web", "zap", "juice-shop.lab.test")
    # The command's summary counts what the log lists: the tool's start, and no row for the lookup.
    entries = audit.entries(ENGAGEMENT)
    built = defender.log_rows(entries, defender.head(entries, None))
    assert [r[0] for r in built.rows].count(str(lookup["seq"])) == 0
    assert " and 1 for started calls with no outcome, whose tool may have reached the target;" in defender.log_summary(built)


# A call_started entry records no profile (commit.entry_data), so the Started line names the
# target, lane and tool alone, and the starts of one tool on one target are one line whatever profiles their calls had.


def test_two_starts_of_one_tool_on_one_target_are_one_started_line_that_names_no_profile(home, signed, keys):
    # Failing first: the line printed "profile (empty)", a field no start records, and the activity log row copied a
    # profile from the start's data.
    from knight import defender

    made = _made(signed, keys)
    first, second = _started(), _started(run_id="orphan-2", call_id="0e" * 16, profile="full")
    assert "profile" not in first["data"] and "profile" not in second["data"]
    again = _made_again(made)
    for path in (again.full, again.sanitized):
        said = [ln for ln in _section7(path.read_text(encoding="utf-8")) if STARTED in ln]
        assert len(said) == 1, said
        assert "profile" not in said[0] and f", lane `web`\\, tool `zap`\\, 2 calls\\: {STARTED_WORDS}\\; " in said[0], said
    report = importlib.import_module("knight.report")
    model = report.build(ENGAGEMENT, scope.verify(again.scope, again.pub), None, report.load_notes(NOTES), public_key=again.pub)
    for m in (model, report.sanitize(model, ENGAGEMENT)):
        (line,) = [ln for sec in m.sections for ln in sec.lines if ln.parts and str(ln.parts[0]).startswith("Started, no outcome recorded at this head: ")]
        assert line.claim.kind == "call" and line.claim.entries == ((first["seq"], first["hash"]), (second["seq"], second["hash"]))
    for path in (again.full, again.sanitized):
        assert report.lint(path, ENGAGEMENT, pub=again.pub, scope=again.scope, notes=NOTES, signed=True) == [], path
    # The activity log's row of a start leaves the profile cell empty, even beside a profile key no commit writes.
    row = defender._started_row(first, {**first["data"], "profile": "baseline"})
    assert row[defender.LOG_COLUMNS.index("profile")] == "" and row[defender.LOG_COLUMNS.index("tool")] == "zap"


# The bundle's audit chain can hold paths of the machine (older reasons,
# signed entries, every call's daemon socket), and export says so in one line; a bundle holds no run record, so the
# line names the chain. Failed before: no such line.
def test_knight_bundle_export_says_that_its_audit_chain_may_hold_a_path_of_the_machine(made, tmp_path, capsys):
    out = tmp_path / "for-the-client"
    assert cli.main(export_args(made, out)) == 0
    assert bundle.CHAIN_PLACES in capsys.readouterr().out
    assert not any(name.startswith("records") for name in bundle.layout("e", "report.md"))


# --- A bundle names no other engagement, and export warns when an older chain does ---------------


def test_a_bundle_made_beside_other_pinned_engagements_names_none_of_them(home, signed, keys, tmp_path, capsys):
    for other in ("pin-blue", "pin-red"):
        passkey.write_pin(other, [SoftAuthenticator().approver("a")], "1")
    made = _made(signed, keys)
    assert [e["data"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "passkey_fresh_engagement"] == [{"pinned_elsewhere_count": 2}]
    capsys.readouterr()
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 0
    assert [p for p in every_path(out) if p.is_file() and re.search(rb"pin-(blue|red)", p.read_bytes())] == []
    assert "other engagements" not in capsys.readouterr().err


def test_export_warns_before_it_signs_or_writes_how_many_other_engagements_an_older_chain_names(home, signed, keys, tmp_path, monkeypatch, capsys):
    # The note as an older Knight wrote it. This home holds nothing else of either one: the list alone names them.
    old = audit.append(ENGAGEMENT, "passkey_fresh_engagement", {"pinned_elsewhere": ["pin-blue", "pin-red"]})
    made = _made(signed, keys)
    capsys.readouterr()
    # bundle.sign holds the passkey's prompt too, so a warning before it is a warning before the prompt. A prompt that moves
    # out of it needs a line of its own here.
    out, real, seen = tmp_path / "out", bundle.sign, []

    def sign(*args, **kwargs):
        seen.append((capsys.readouterr().err, out.exists()))
        return real(*args, **kwargs)

    monkeypatch.setattr(bundle, "sign", sign)
    assert cli.main(export_args(made, out)) == 0
    [(err, there)] = seen
    assert f"warning: this bundle holds the ids of other engagements: 2, in audit chain entry {old['seq']}. " in err and not there
    # It warns and does not refuse, and the chain leaves as it verified.
    assert (out / chain_name()).read_bytes() == Path(audit.chain_path(ENGAGEMENT)).read_bytes()


OLD_LIST = {"ranges": ["198.51.100.0/24", "203.0.113.0/24"], "sha256": "0" * 64, "path": "/etc/knight/knight.toml", "previous": None}


def test_export_names_what_an_older_chain_holds_by_kind_number_and_entry_before_it_signs_or_writes(home, signed, keys, tmp_path, monkeypatch, capsys):
    # Failed before: one general sentence, on every export, after the folder stood.
    ids = audit.append(ENGAGEMENT, "passkey_fresh_engagement", {"pinned_elsewhere": ["pin-blue"]})
    ranged = audit.append(ENGAGEMENT, "internal_ranges", OLD_LIST)
    halts = [audit.append(ENGAGEMENT, "halt", {"engagement": ENGAGEMENT, "halted": True, "reason": "a test", "by": by, "time": "2026-12-01T10:00:00Z"}) for by in ("alex", "alex", "sam")]
    made = _made(signed, keys)
    capsys.readouterr()
    out, real, seen = tmp_path / "out", bundle.sign, []

    def sign(*args, **kwargs):
        seen.append((capsys.readouterr().err, out.exists()))
        return real(*args, **kwargs)

    monkeypatch.setattr(bundle, "sign", sign)
    assert cli.main(export_args(made, out)) == 0
    [(err, there)] = seen
    assert not there and f"ids of other engagements: 1, in audit chain entry {ids['seq']}. " in err
    assert bundle.OLDER.format(held=f"2 internal address ranges this scope's own targets do not meet, in audit chain entry {ranged['seq']}; 2 user names of who halted "
                                    f"it, in audit chain entries {', '.join(str(e['seq']) for e in halts)}") in err
    # The number and the place, never the words themselves: the terminal is no second copy.
    assert not any(word in err for word in ("198.51.100", "203.0.113", "alex", "sam", "knight.toml"))
    assert (out / chain_name()).read_bytes() == Path(audit.chain_path(ENGAGEMENT)).read_bytes()


@pytest.mark.parametrize(("kind", "data", "said"), [
    ("internal_ranges", {"count": 2, "list_hmac": "0" * 64, "ranges": ["198.51.100.0/24"]}, None),
    ("internal_ranges", {**OLD_LIST, "ranges": []}, None),
    ("internal_ranges", {**OLD_LIST, "ranges": ["198.51.100.0/24"]}, "1 internal address range this scope's own targets do not meet, in audit chain entry 900"),
    ("internal_ranges", {**OLD_LIST, "ranges": [], "refused": "203.0.113.0/21 is wider than a /22"},
     "1 reason a list was refused for, which can quote its ranges, in audit chain entry 900"),
    ("halt", {"by": audit.HALTED_BY}, None),
    ("halt", {"by": "unknown"}, None),
    ("halt", {"by": "alex"}, "1 user name of who halted it, in audit chain entry 900"),
], ids=["a list as it is written now", "an empty old list", "an old list", "an old list refused whole", "a halt as it is written now", "a halt no name was found for", "an old halt"])
def test_only_what_an_older_knight_wrote_is_named(made, kind, data, said):
    got = contents(made)
    assert bundle.older_words(got) is None
    line = json.dumps({"seq": 900, "engagement": ENGAGEMENT, "kind": kind, "data": data}) + "\n"
    held = dataclasses.replace(got, files={**got.files, chain_name(): got.files[chain_name()] + line.encode()})
    assert bundle.older_words(held) == (None if said is None else bundle.OLDER.format(held=said))


def test_an_old_list_of_this_scopes_own_ranges_alone_is_not_named(made):
    got = contents(made)
    line = json.dumps({"seq": 900, "engagement": ENGAGEMENT, "kind": "internal_ranges", "data": OLD_LIST}) + "\n"
    files = {**got.files, chain_name(): got.files[chain_name()] + line.encode()}
    for targets, count in ((["198.51.100.7", "203.0.113.0/28"], 0), (["198.51.100.7"], 1), ([], 2)):
        said = bundle.older_words(dataclasses.replace(got, files=files, verified_scope={**got.verified_scope, "targets": targets}))
        assert (said is None) if not count else said is not None and f"holds what an older Knight wrote: {count} internal address range" in said, targets


def test_export_refuses_a_scope_file_with_words_its_signature_does_not_cover(home, signed, keys, tmp_path, monkeypatch, capsys):
    # Failed before: nobody read these words, nobody refused them, and the bundle handed them over.
    # A key beside `scope` is refused when the scope is read (tests/test_scope.py), and named here should one come this far.
    assert "under remarks: " in bundle.unsigned_warning(b"scope: {}\nremarks: they owe us for March\n")
    named = "admin_ranges"
    doc = yaml.safe_load(signed[0].read_text(encoding="utf-8"))
    doc["scope"]["authorization"][named] = ["203.0.113.0/24"]
    signed[0].write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    made = _made(signed, keys)
    monkeypatch.setattr(bundle, "sign", lambda *a, **k: pytest.fail("the bundle was signed"))
    capsys.readouterr()
    assert cli.main(export_args(made, tmp_path / "out")) == 2
    err = capsys.readouterr().err
    assert f"the scope file holds words its signature does not cover, under {named}: " in err and "Take it out and export again" in err
    assert "owe us" not in err and "203.0.113" not in err and not (tmp_path / "out").exists()
    # The render says it first, while the file can still change, as it says of a comment.
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(made.scope), "--pub", str(made.pub), "--notes", str(NOTES), "-o", str(tmp_path / "tiers")]) == 0
    err = capsys.readouterr().err
    assert f"warning: the scope file holds words its signature does not cover, under {named}: " in err and "owe us" not in err


def _holding(got: bundle.Contents, where: str, *texts: str) -> bundle.Contents:
    """`got` with each text put in one of its files: in the chain, as the reason of an entry of its own, from 900 on."""
    added = "\n" + "\n".join(texts) if where != chain_name() else "".join(
        json.dumps({"seq": 900 + n, "engagement": ENGAGEMENT, "kind": "call", "data": {"reasons": [text]}}) + "\n" for n, text in enumerate(texts))
    return dataclasses.replace(got, files={**got.files, where: got.files[where] + added.encode()})


@pytest.mark.parametrize(("text", "found"), [
    ("the daemon served engagement pin-red; recreate it", True), ("it served pin-red.", True), ("/srv/pin-red/scope.yaml", True),
    ("letters/pin-red.pdf", True), ("pin-red.example", True), ("www.pin-red", True), ("it said\nPin-Red", True), ("\u201cpin-red\u201d", True),
    ("C:\\new\\pin-red", True), ("pin-red-2", False), ("spin-red", False), ("pin-red_b", False)])
def test_an_id_of_this_home_is_found_where_it_stands_as_a_word_of_its_own(made, text, found):
    # Pinned once the bundle is in memory: read after it, the scope would first need its own note of the pin.
    got = contents(made)
    passkey.write_pin("pin-red", [SoftAuthenticator().approver("a")], "1")
    assert bundle.others_named(got) is None
    for where, said in ((chain_name(), "audit chain entry 900"), (bundle.SCOPE, bundle.SCOPE), (got.report, got.report), (bundle.NOTES, bundle.NOTES)):
        warned = bundle.others_named(_holding(got, where, text))
        assert warned == (bundle.OTHERS.format(count=1, places=said) if found else None), where


def test_an_id_known_by_its_audit_chain_alone_is_found_and_a_long_list_of_entries_is_cut(made):
    audit.append("pin-gray", "note", {})
    got = _holding(contents(made), chain_name(), *["pin-gray"] * (bundle.OTHERS_SHOWN + 2))
    got = _holding(got, bundle.NOTES, "pin-gray")
    assert bundle.others_named(got) == bundle.OTHERS.format(count=1, places="audit chain entries 900, 901, 902, 903, 904 and 2 more; notes.yaml")


def test_a_report_named_for_another_engagement_is_found_by_its_file_name(made):
    audit.append("pin-gray", "note", {})
    got = contents(made)
    assert bundle.others_named(got) is None
    path = "report/Pin-Gray.md"
    moved = dataclasses.replace(got, report=path, files={path if name == got.report else name: held for name, held in got.files.items()})
    assert bundle.others_named(moved) == bundle.OTHERS.format(count=1, places=path)


def test_a_shorter_id_is_not_found_in_this_engagements_own_dotted_id(made):
    # An id may hold a dot. This engagement is acme.2 here, and another client's is acme.
    audit.append("acme", "note", {})
    got = contents(made)
    files = {name: b"" for name in got.files} | {"chain/acme.2.jsonl": b'{"seq": 7, "engagement": "acme.2"}\n'}
    own = dataclasses.replace(got, engagement="acme.2", files=files)
    assert bundle.others_named(own) is None
    for text in ("acme", "acme.2.old", "acme.example"):
        named = dataclasses.replace(own, files={**files, bundle.NOTES: text.encode()})
        assert bundle.others_named(named) == bundle.OTHERS.format(count=1, places=bundle.NOTES), text


def test_a_home_whose_other_engagements_cannot_be_listed_refuses_the_export(made, monkeypatch):
    got = contents(made)

    def unread():
        raise passkey.PasskeyError("it is not a pin file")

    monkeypatch.setattr(passkey, "read_pins", unread)
    with pytest.raises(bundle.BundleError, match="cannot be listed, .*it is not a pin file"):
        bundle.others_named(got)


# --- Words the tester did not mean to hand over -------------------------------------------------


def test_the_bare_notes_say_what_the_commented_ones_do():
    assert yaml.safe_load(NOTES.read_text(encoding="utf-8")) == yaml.safe_load(COMMENTED.read_text(encoding="utf-8"))


@pytest.mark.parametrize("where, added, said", [
    ("notes", "# they will not like this one\n", r"the notes file holds a comment on line [0-9]+: .*Take it out, then render and sign the report again"),
    ("scope", "# owes us for March\n", r"the scope file holds a comment on line [0-9]+: .*Take it out and export again: the signature does not cover it"),
    ("notes", "summary: The words we send.\n", r"the notes file writes a key twice or merges keys in \(<<\), on line [0-9]+: .*render and sign the report again"),
    ("notes", "<<: {summary: They owe us for March.}\n", r"the notes file writes a key twice or merges keys in \(<<\), on line [0-9]+: .*render and sign the report again"),
], ids=["the notes", "the scope", "a summary written twice", "a summary under a merge key"])
def test_export_refuses_a_file_that_holds_a_comment_before_it_signs_or_writes(home, signed, keys, tmp_path, monkeypatch, capsys, where, added, said):
    path = tmp_path / "notes.yaml" if where == "notes" else signed[0]
    path.write_text((NOTES if where == "notes" else signed[0]).read_text(encoding="utf-8") + added, encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "NOTES", path if where == "notes" else NOTES)
    with monkeypatch.context() as older:
        if not added.startswith("#"):
            # Notes that write a key twice or merge one in no longer render: a report an older Knight rendered and signed.
            older.setattr("knight.onekey.load", yaml.safe_load)
        made = _made(signed, keys)
    monkeypatch.setattr(bundle, "sign", lambda *a, **k: pytest.fail("the bundle was signed"))
    capsys.readouterr()
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 2
    err = capsys.readouterr().err
    assert re.search(said, err) and added.strip("# \n") not in err and not out.exists()


def test_a_note_on_a_finding_the_report_does_not_list_is_warned_of_at_render_and_refused_at_export(home, signed, keys, tmp_path, monkeypatch, capsys):
    doc = yaml.safe_load(NOTES.read_text(encoding="utf-8"))
    doc["findings"]["F-0123456789ab0123456789ab"] = {"why": "A claim that did not hold.", "fix": "None needed."}
    path = tmp_path / "notes.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "NOTES", path)
    made = _made(signed, keys)
    capsys.readouterr()
    assert cli.main(["report", "render", ENGAGEMENT, "--scope", str(made.scope), "--pub", str(made.pub), "--notes", str(path), "-o", str(tmp_path / "tiers")]) == 0
    shown = capsys.readouterr()
    assert "warning: the notes file writes about 1 finding the report does not list as verified: F-0123456789ab0123456789ab. " in shown.err
    # The verified finding's own note is none of them, and the warning is no part of what a tier says.
    assert csp_at_root()["id"] not in shown.err and "did not hold" not in shown.out + shown.err
    out = tmp_path / "out"
    assert cli.main(export_args(made, out)) == 2
    assert "refuse: the notes file writes about 1 finding" in capsys.readouterr().err and not out.exists()


def test_render_warns_of_a_comment_in_either_file_and_writes_the_report(home, signed, keys, tmp_path, capsys):
    made = _made(signed, keys)
    path = tmp_path / "commented.yaml"
    path.write_text(NOTES.read_text(encoding="utf-8") + "# not for them\n", encoding="utf-8")
    capsys.readouterr()
    common = ["report", "render", ENGAGEMENT, "--scope", str(made.scope), "--pub", str(made.pub)]
    assert cli.main([*common, "--notes", str(path), "-o", str(tmp_path / "one")]) == 0
    err = capsys.readouterr().err
    assert "warning: the notes file holds a comment on line " in err and "not for them" not in err and "the scope file" not in err
    assert len(list((tmp_path / "one").iterdir())) == 2
    assert cli.main([*common, "--notes", str(NOTES), "-o", str(tmp_path / "two")]) == 0
    assert "warning: the" not in capsys.readouterr().err


# A report of finished work still signs once its cloud subject has left the
# administrator's list, since verify checks the rows' form alone. Failed before: report.sign verified the scope, which
# refused the unlisted subject, so the finished work's report could not be signed until the list was put back.
def test_a_report_still_signs_after_its_cloud_subject_leaves_the_administrators_list(home, signed, keys, tmp_path, monkeypatch):
    from test_scope import CLOUD, cloud_doc

    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    admin = folder / "knight.toml"
    admin.write_text('[internal]\ncloud_subjects = ["github:example-org"]\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: admin)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    path, _pub = signed
    cloud_doc(path, CLOUD)
    scope.sign(path, keys[0])
    admin.write_text('[internal]\ncloud_subjects = ["github:another-org"]\n')
    made = _made(signed, keys)
    assert made.full.exists() and made.sanitized.exists()
