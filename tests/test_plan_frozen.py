"""The lab web-1 plan, frozen as a knight-plan/1 document beside the public key that checks its scope signature.

The fixture is the plan `plan.make` returned, before knight-plan/2, for the lab scope after one nmap top100 scan of the lab target, signed
the way tests/test_plan.py `signed` signs it, with each candidate's exec_sha256 held at sixty-four `e` characters as
`test_the_lab_plan_hash_is_pinned` held it. So its sha256 is PINNED_LAB_PLAN and it records exec_sha256, which
`check` needs. `recorded.gate_preflight` is left out: it is outside the plan hash and `check` does not read it. The
private key that signed the scope lived only in the writer test's temporary folder. The readers hand the document to
`plan.check` with the public key and nothing else: no OPA, no audit chain and no plan file, since the command line
refuses a plaintext plan.

The fixture is frozen for good. Since `make` writes knight-plan/2, the writer refuses any document that is not
knight-plan/1, and the writer test stops at its PINNED_LAB_PLAN assert, so the fixture is never rewritten. The writer
also refuses while CI is set, and refuses a document whose `candidates`, `selected` and `skipped` differ from
FROZEN_KEYS, FROZEN_SELECTED and FROZEN_SKIPPED below. Nobody edits either file by hand.

One change was made to the public key file since: Knight reads a public key file only
as the signer pair, so the file gained a second block after its Ed25519 block, which stays byte for byte:
a module lattice digital signature algorithm (ML-DSA) public key, ML-DSA-65, derived from the fixed seed MLDSA_SEED.
The plan records its scope signature as Knight wrote it before the pair, the Ed25519 half's alone, so `plan.check`
reads it only as history, with the pair's Ed25519 half.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest
from opabin import needs_opa
from parity import WRITE

from knight import binding, plan
from test_plan import PINNED_LAB_PLAN, home, keys, scan, signed  # noqa: F401 - fixtures

FOLDER = Path(__file__).resolve().parent / "fixtures" / "plan"
FIXTURE = FOLDER / "web-1-lab-v1.json"
PUB = FOLDER / "web-1-lab-v1.pub"
FROZEN_KEYS = ["scout/naabu/top1000/juice-shop.lab.test", "web/scrapling/http/juice-shop.lab.test/3000"]
FROZEN_SELECTED = "scout/naabu/top1000/juice-shop.lab.test"
FROZEN_SKIPPED: list[dict[str, str]] = []
# The Ed25519 public key the frozen plan's scope was signed with, as its block in PUB holds it, and the seed of the
# ML-DSA-65 key whose public half follows it there.
FROZEN_ED25519 = b"MCowBQYDK2VwAyEAoe+7hl6bJMx5m/nfdtBCtVnH/L9Ir0zwByGqCVwCIJ4="
MLDSA_SEED = hashlib.sha256(b"web-1-lab-v1 ml-dsa half").digest()


def frozen() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def write_fixture(doc: dict[str, Any], pub: bytes) -> None:
    """Write the frozen pair, only with KNIGHT_PARITY_WRITE=1 and CI unset, and only when the re-freeze rule holds."""
    if os.environ.get(WRITE) != "1":
        raise AssertionError(f"the frozen plan is written only with {WRITE}=1, so no test rewrites it by accident")
    if "CI" in os.environ:
        raise AssertionError(f"{WRITE}=1 is refused while CI is set: the frozen plan is rewritten on a developer's machine and its diff reviewed")
    if doc.get("format") != "knight-plan/1":
        raise AssertionError(f"the frozen plan is a knight-plan/1 document and is never rewritten as {doc.get('format')!r}: `make` writes knight-plan/2 now")
    if ([c["key"] for c in doc["candidates"]], doc["selected"], doc["skipped"]) != (FROZEN_KEYS, FROZEN_SELECTED, FROZEN_SKIPPED):
        raise AssertionError("a re-freeze must leave the candidates, selected and skipped as they were frozen")
    text = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    if "PRIVATE" in text or "PRIVATE" in pub.decode("ascii"):
        raise AssertionError("the frozen plan holds no private key")
    FOLDER.mkdir(exist_ok=True)
    FIXTURE.write_text(text, encoding="utf-8")
    PUB.write_bytes(pub)


@needs_opa
def test_the_frozen_fixture_can_be_regenerated(home, tmp_path, keys, monkeypatch):
    if os.environ.get(WRITE) != "1":
        pytest.skip(f"writes the frozen plan only with {WRITE}=1 and CI unset")
    if "CI" in os.environ:
        raise AssertionError(f"{WRITE}=1 is refused while CI is set")
    scan("top100")
    monkeypatch.setattr(binding, "exec_sha256", lambda *a, **k: "e" * 64)
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    del doc["recorded"]["gate_preflight"]
    assert doc["sha256"] == PINNED_LAB_PLAN
    assert plan.check(doc, keys[1]) == []
    text = json.dumps(doc)
    assert str(tmp_path) not in text and str(Path.home()) not in text
    write_fixture(doc, keys[1].read_bytes())


def test_the_frozen_fixture_writer_refuses_while_ci_is_set(monkeypatch):
    before = (FIXTURE.read_bytes(), PUB.read_bytes())
    monkeypatch.setenv(WRITE, "1")
    monkeypatch.setenv("CI", "true")
    with pytest.raises(AssertionError, match="refused while CI is set"):
        write_fixture(frozen(), PUB.read_bytes())
    assert (FIXTURE.read_bytes(), PUB.read_bytes()) == before


def test_the_frozen_fixture_writer_refuses_a_knight_plan_2_document(tmp_path, monkeypatch):
    # `make` writes knight-plan/2 now, and the knight-plan/1 fixture is never rewritten, so the writer refuses any other
    # format even with the variable set, CI unset and the candidates as frozen. It writes under tmp_path if it fails.
    before, old = (FIXTURE.read_bytes(), PUB.read_bytes()), frozen()
    doc = plan._assemble(old["engagement"], old["recorded"])
    assert doc["format"] == "knight-plan/2" and doc["candidates"] == old["candidates"]
    with monkeypatch.context() as m:
        for name, path in (("FOLDER", tmp_path), ("FIXTURE", tmp_path / FIXTURE.name), ("PUB", tmp_path / PUB.name)):
            m.setitem(globals(), name, path)
        m.setenv(WRITE, "1")
        m.delenv("CI", raising=False)
        with pytest.raises(AssertionError, match=r"^the frozen plan is a knight-plan/1 document and is never rewritten as 'knight-plan/2'"):
            write_fixture(doc, before[1])
        assert list(tmp_path.iterdir()) == []
    assert (FIXTURE.read_bytes(), PUB.read_bytes()) == before


def refused_writes(tmp_path, monkeypatch, doc: dict[str, Any], pub: bytes, refusal: str) -> None:
    """write_fixture refuses this pair with exactly this line, with the variable set and CI unset, and writes nothing.
    The fixture's paths point under tmp_path, so a writer that fails to refuse writes there."""
    before = (FIXTURE.read_bytes(), PUB.read_bytes())
    with monkeypatch.context() as m:
        for name, path in (("FOLDER", tmp_path), ("FIXTURE", tmp_path / FIXTURE.name), ("PUB", tmp_path / PUB.name)):
            m.setitem(globals(), name, path)
        m.setenv(WRITE, "1")
        m.delenv("CI", raising=False)
        with pytest.raises(AssertionError) as err:
            write_fixture(doc, pub)
        assert str(err.value) == refusal
        assert list(tmp_path.iterdir()) == []
    assert (FIXTURE.read_bytes(), PUB.read_bytes()) == before


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.update(selected=FROZEN_KEYS[1]),
        lambda d: d.update(skipped=[{"entry": "juice-shop.lab.test", "why": "a note the frozen plan never held"}]),
        lambda d: d["candidates"].reverse(),
    ],
)
def test_the_frozen_fixture_writer_refuses_a_re_freeze_that_moves_the_plan(tmp_path, monkeypatch, change):
    doc = copy.deepcopy(frozen())
    change(doc)
    refused_writes(tmp_path, monkeypatch, doc, PUB.read_bytes(), "a re-freeze must leave the candidates, selected and skipped as they were frozen")


@pytest.mark.parametrize("where", ["plan", "key"])
def test_the_frozen_fixture_writer_refuses_a_private_key(tmp_path, monkeypatch, where):
    doc, pub = copy.deepcopy(frozen()), PUB.read_bytes()
    if where == "plan":
        doc["recorded"]["scope"]["note"] = "-----BEGIN " + "PRIVATE KEY-----"
    else:
        pub = b"-----BEGIN " + b"PRIVATE KEY-----\n" + pub
    refused_writes(tmp_path, monkeypatch, doc, pub, "the frozen plan holds no private key")


def test_the_frozen_web_1_plan_still_checks():
    doc = frozen()
    assert (doc["format"], doc["rules"]) == ("knight-plan/1", "web-1")
    assert plan.check(doc, PUB, history=True) == []
    # Nothing that acts on a plan reads its signature as history: it is told to make the plan again.
    assert plan.check(doc, PUB) == [f"recorded inputs do not check out: {plan.BEFORE_PAIR}"]


def test_the_frozen_public_key_file_is_its_ed25519_block_then_the_seeded_mldsa_block():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    from knight import scope

    ed_block = b"-----BEGIN PUBLIC KEY-----\n" + FROZEN_ED25519 + b"\n-----END PUBLIC KEY-----\n"
    ml_block = MLDSA65PrivateKey.from_seed_bytes(MLDSA_SEED).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert PUB.read_bytes() == ed_block + ml_block
    assert b"PRIVATE" not in PUB.read_bytes()
    pair = scope.read_public_pair(PUB)
    assert pair.mldsa65 == MLDSA65PrivateKey.from_seed_bytes(MLDSA_SEED).public_key()


def test_the_frozen_plan_hash_is_the_pinned_lab_plan():
    doc = frozen()
    assert doc["sha256"] == PINNED_LAB_PLAN
    assert plan._hash(plan._body(doc)) == PINNED_LAB_PLAN
    assert "gate_preflight" not in doc["recorded"]
    assert doc["recorded"]["exec_sha256"] == {key: "e" * 64 for key in FROZEN_KEYS}


def test_the_frozen_plan_holds_the_candidates_it_was_frozen_with():
    doc = frozen()
    assert [c["key"] for c in doc["candidates"]] == FROZEN_KEYS
    assert [c["rank"] for c in doc["candidates"]] == [1, 2]
    assert doc["selected"] == FROZEN_SELECTED
    assert doc["skipped"] == FROZEN_SKIPPED


def test_a_changed_rank_in_a_copy_of_the_frozen_plan_fails_check():
    doc = copy.deepcopy(frozen())
    doc["candidates"][0]["rank"] = 2
    problems = plan.check(doc, PUB, history=True)
    assert any(p.startswith("rank 1 differs when recomputed in rank:") for p in problems), problems
