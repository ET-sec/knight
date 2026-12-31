"""The recorded report of milestone M6: one adversary profile from its plan to both signed reports.

`knight plan --emulate lab-discovery` plans the profile, one signature covers the plan, its two tests run through the real
run loop and the real gate, a sensor file is read, and Knight's own commands render, sign and lint both tiers. Docker is
stood in, as in the rehearsals of tests/live/test_m6_exit.py, whose steps this module walks: the tools' rows and the
sensor's file are made up here. So the pair in tests/fixtures/report shows what the report says, and not that the lab's host
and sensor were ever asked; the live test there shows that. The clock, the keys, every random draw and the binding hash are
held and the signatures are recorded, so the pair is byte equal at each run.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import random
import re
import secrets
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sealed

import fakebackend
import livelab
import parity
import test_report
from knight import audit, cli, credential, opa, run, signer
from opabin import needs_opa
from test_report import GOLDEN, M5_MLDSA_SEED, M5_SEED, M5_START, golden, held_clock, m5_replay, render_sign_lint, section, text_of
from test_run import home  # noqa: F401 - a fixture

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT = "lab-001"
NOTES = GOLDEN / "notes-m6-lab.yaml"
# An ML-DSA signature differs each time it is made, so the pair's are recorded once, as the M5 lab's are (test_report.M5Replay):
# signatures of the public test key alone, never a private key.
SIGNATURES = GOLDEN / "m6-signatures.json"
PAIR = {"full": "golden-m6-lab-full.md", "sanitized": "golden-m6-lab-sanitized.md"}
# An Ed25519 host key's public half in the form an ssh line gives it, of no host.
HOST_BODY = "AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"


def client_key() -> bytes:
    """The account's private key in OpenSSH form, made from a fixed number here, so none lies in the repository."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(bytes(range(32))).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())


def road():
    """tests/live/test_m6_exit.py, whose helpers walk the road by the knight command."""
    name = "m6_exit_road"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / "tests" / "live" / "test_m6_exit.py")
        assert spec is not None and spec.loader is not None
        sys.modules[name] = module = importlib.util.module_from_spec(spec)
        # It imports its neighbours by name, as pytest lets a module of tests/live do.
        sys.path.append(str(ROOT / "tests" / "live"))
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[name]
            raise
        finally:
            sys.path.remove(str(ROOT / "tests" / "live"))
    return sys.modules[name]


@pytest.fixture
def walked(home, tmp_path, monkeypatch, capsys):  # noqa: F811 - the fixture test_run defines
    """The road walked once: the engagement, its scope's path, its keys and the sensor file read."""
    m6, draw = road(), random.Random(6)
    # Every part of Knight that reads the clock reads the one held clock: a plan, its signature and its calls judge each other's times.
    # A part that asks whether a value is a datetime keeps the real class, of which every held time is one.
    timed = [module for name, module in sorted(sys.modules.items()) if name.startswith("knight.") and getattr(module, "datetime", None) is datetime
             and "datetime.now(" in (source := Path(str(module.__file__)).read_text(encoding="utf-8")) and not re.search(r"isinstance\([^)]*, datetime\)", source)]
    held_clock(monkeypatch, *timed, start=M5_START)
    # A dispatcher and a watcher wait in loops of their own, so how often they read the clock differs from run to run. It moves one
    # millisecond with each entry of the chain, and stands for every other reader.
    entries = [0]

    class Standing(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
            return datetime(*M5_START, tzinfo=tz) + timedelta(milliseconds=entries[0])

    class Stepping(Standing):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
            entries[0] += 1
            return super().now(tz)

    for module in (credential, run, *timed):
        monkeypatch.setattr(module, "datetime", Standing)
    monkeypatch.setattr(audit, "datetime", Stepping)
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    # A plan names the build of OPA that ran the gate, and a release has more than one for a platform.
    monkeypatch.setattr(opa, "identity", lambda: {"version": opa.VERSION, "platform": "linux_amd64", "sha256": "0" * 64})
    monkeypatch.setattr(os, "urandom", draw.randbytes)
    monkeypatch.setattr(secrets, "token_bytes", lambda n=32: draw.randbytes(n))
    monkeypatch.setattr(secrets, "token_hex", lambda n=32: draw.randbytes(n).hex())
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID(bytes=draw.randbytes(16), version=4))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

    pair = signer.PrivatePair(Ed25519PrivateKey.from_private_bytes(M5_SEED), MLDSA65PrivateKey.from_seed_bytes(M5_MLDSA_SEED))
    monkeypatch.setattr(signer, "generate", lambda: pair)
    monkeypatch.setattr(test_report, "M5_SIGNATURES", SIGNATURES)
    replay = m5_replay(monkeypatch, write=os.environ.get(parity.WRITE) == "1")
    monkeypatch.setattr(livelab, "engagement", lambda *a, **kw: ENGAGEMENT)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(subnets=["172.18.0.0/16"]))
    fake.answers["invoke-atomic.run"] = m6._row
    w = m6.engage(tmp_path, m6.Host(m6.STAND_IN, HOST_BODY, client_key()))

    def knight(*argv) -> str:
        capsys.readouterr()
        code, said = cli.main([*map(str, argv)]), capsys.readouterr()
        assert code == 0, (argv[0], code, said.out[-2000:], said.err[-2000:])
        return said.out

    calls, batch, key = tmp_path / "calls.json", tmp_path / "batch.json", tmp_path / f"{ENGAGEMENT}.key"
    said = knight("plan", ENGAGEMENT, *w.keys, "--emulate", m6.ACTOR, "--calls-out", calls, "--run-id", m6.RUN)
    [record] = [line.removeprefix("record: ") for line in said.splitlines() if line.startswith("record: ")]
    knight("approve", *w.keys, "--key", key, "--plan", record, "--run-id", m6.RUN, "--out", batch)
    knight("run", *w.keys, "--calls", calls, "--batch", batch, "--allow-rootful")
    m6.ingest(w, m6._alert_file(w))
    w.replay = replay
    return w


def reports(w, tmp_path) -> dict[str, Path]:
    full, clean = render_sign_lint(ENGAGEMENT, w.path, w.tmp / f"{ENGAGEMENT}.key", w.public, tmp_path / "out", notes=NOTES)
    return {"full": full, "sanitized": clean}


@needs_opa
def test_the_golden_m6_lab_reports_match(walked, tmp_path):
    for tier, path in reports(walked, tmp_path).items():
        golden(PAIR[tier], path.read_bytes())
    if walked.replay.write:
        walked.replay.save()
    walked.replay.check()


@needs_opa
def test_the_report_of_a_profile_holds_the_numbers_the_command_prints(walked, tmp_path, capsys):
    m6 = road()
    doc = m6.score(walked, capsys)
    assert (doc["listed"], doc["with_verdict"], doc["alerted"]) == (7, 2, 2)
    for path in reports(walked, tmp_path).values():
        five = text_of(section(path.read_bytes(), 5).encode()).replace("`", "")
        assert "Adversary profile lab-discovery: the plan names 7 techniques. 2 with a verdict, 5 with none, and 0 that Knight never runs." in five
        for technique, _guid, _left in m6.STEPS:
            # In both tiers: the client reads which technique ran, although the tool's own log repeats its id.
            assert f"technique {technique}, 1 step: alerted 1." in five and f"ATT&CK techniques {technique}." in five


@needs_opa
@pytest.mark.parametrize("control", ["a claim on no entry", "a flipped byte of a tool's evidence", "another count"])
def test_the_report_of_a_profile_fails_lint_when_it_is_touched(walked, tmp_path, control):
    report = importlib.import_module("knight.report")
    from knight import scope

    model = report.build(ENGAGEMENT, scope.verify(walked.path, walked.public), None, report.load_notes(NOTES))
    raw = report.render(model, "full")
    if control.startswith("a claim"):
        raw = raw.replace(str(audit.entries(ENGAGEMENT)[-1]["hash"]).encode(), b"0" * 64)
    if control.startswith("another"):
        assert raw.count(b"2 with a verdict\\, 5 with none") == 1
        raw = raw.replace(b"2 with a verdict\\, 5 with none", b"7 with a verdict\\, 0 with none")
    path, _entry = report.write(model, "full", raw)
    if control.startswith("a flipped"):
        digest = next(e["data"]["evidence_sha256"] for e in audit.entries(ENGAGEMENT) if e["kind"] == "call")
        held = bytearray(sealed.evidence_bytes(ENGAGEMENT, digest))
        held[len(held) // 2] ^= 1
        sealed.write_evidence(ENGAGEMENT, digest, bytes(held))
    problems = report.lint(path, ENGAGEMENT, scope=walked.path, pub=walked.public, notes=NOTES)
    want = {"a claim": "claim", "a flipp": "no longer matches its hash", "another": "differs from the report rendered again"}[control[:7]]
    assert any(want in p for p in problems), problems
