"""The recorded demo bundle under demo/: how it is built from the golden lab flow, and how a test installs it.

`build` runs the bundled lab's engagement of tests/test_report.py (`lab_engagement`) on the fake Docker under its held
clock, judges the hand-written sensor alerts of demo/falco-alerts.jsonl against that chain through the functions
`knight joust ingest` calls (`record_alerts`), copies an allowlist of the home into a folder laid out as demo/ (the
audit chain, which now ends with the verdict entries, and the engagement's sealed store, without its keys folder),
then renders, signs and lints both tiers with demo/notes.yaml in the home, so the bundle's chain ends at the head
that render is pinned at. `knight demo` judges nothing: it shows the verdicts this build recorded. No key of any kind is committed.
The engagement's root is the SHA-256 of src/knight/demo.py `SEED`, a plain phrase
anyone can read, so anyone can open the sealed demo evidence: the bundle is for a demo only, and its manifest says so.
`install` makes the key files in the Knight home from the same phrase through Knight's own key code, as `knight demo`
does (`demo.install`), and the recorded chain refuses any other root. The operator key that signed the scope and the reports is made fresh in the test's own folder
and never copied.

The bundle is rewritten only with KNIGHT_DEMO_WRITE=1 and CI unset (scripts/make_demo.py), the pattern of
KNIGHT_PARITY_WRITE in tests/parity.py, so a run meant to check it never rewrites it."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import secrets
import shutil
from datetime import datetime, timedelta
from pathlib import Path

from knight import audit, demo, keystore, scope

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ENGAGEMENT = demo.ENGAGEMENT
WRITE = "KNIGHT_DEMO_WRITE"
MANIFEST = demo.MANIFEST
SCHEMA = demo.SCHEMA
# The files a person writes and reviews; the build copies them as they are, and the manifest lists their hashes.
WRITTEN = ("README.md", demo.ALERTS, demo.NOTES, demo.SCOPE)
# The hand-written sensor alerts the build judges, and the copy under tests/fixtures/falco/ the parser tests read.
ALERTS = DEMO / demo.ALERTS
# When the bundle's alert file is pulled: after its last alert, at 10:00:02 on the held clock's day.
PULLED = datetime(2026, 10, 29, 10, 0, 3)
ALERTS_FIXTURE = ROOT / "tests" / "fixtures" / "falco" / "demo-alerts.jsonl"
# What the demo's scope holds beyond the example lab scope: the alert threshold `knight joust ingest` reads from the
# signed scope. The build appends JOUST_BLOCK under the `scope` key of its own copy of the example, so the example and
# its signature never move, and demo/scope.yaml holds the same block.
JOUST = {"alert_priority": "Warning"}
JOUST_BLOCK = "  joust:\n    alert_priority: Warning\n"
# The home's files the demo needs: the chain and the engagement's sealed store. Paths are relative to the home.
CHAIN = demo.CHAIN
STORE = f"engagements/{ENGAGEMENT}.noindex/"
KEYS = f"{STORE}keys/"
# The bundle's files whose bytes differ in every build, by path relative to the bundle: the sealed store's run records
# and evidence files. Each is sealed to the engagement's evidence key by the cryptography library's hybrid public key
# encryption, whose encapsulation draws a fresh ephemeral key from the operating system and not from the held clock,
# so no build seals the same bytes twice; holding that draw would need an edit to the sealing code. Their plaintext is pinned instead, by the record_sha256 and evidence_sha256 the
# chain names, which the builder test compares line for line and opens the committed files against.
SEALED = f"{demo.HOME}/{STORE}"
KEK = keystore.KEK
# The bundle's limits, which the tests hold: at most as many files as knight demo reads, and half the bytes.
MAX_FILES = demo.MAX_FILES
MAX_BYTES = 4 * 1024 * 1024
# Files the build leaves in the home that the demo does not need, each with the reason; a name ending in a slash covers
# the folder. Any other file fails the build.
LEFT_OUT: dict[str, str] = {
    "approvals.db": "the spent approval ledger; the demo approves nothing and its own home makes a fresh one if asked",
    KEK: "the build's key encryption key; an install makes a fresh one that wraps the root demo.SEED gives",
    KEYS: "the build's wrapped root and writer card; an install makes both from demo.SEED, so no key is committed",
    "tools/install.lock": "the tool install lock; the demo installs and runs no tool",
    "tools/manifest.json": "the installed tool manifest; the demo installs and runs no tool",
    "seccomp/": "the private copies of the seccomp profile the build's replay calls ran under, which Docker reads; sandbox/seccomp/ in the repository holds the profile",
}


def left_out(rel: str) -> bool:
    """Whether `rel`, a path relative to the home, is a file LEFT_OUT names."""
    return any(rel == name or (name.endswith("/") and rel.startswith(name)) for name in LEFT_OUT)


def allowlisted(rel: str) -> bool:
    """Whether `rel`, a path relative to the home, is a file the bundle carries: the chain, or the sealed store
    outside its keys folder."""
    return rel == CHAIN or (rel.startswith(STORE) and len(rel) > len(STORE) and not rel.startswith(KEYS))

def files_under(folder: Path) -> list[str]:
    """Every file under `folder`, as sorted paths relative to it with forward slashes; a link anywhere fails."""
    found = []
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder).as_posix()
        assert not path.is_symlink(), f"{rel} is a symbolic link"
        if path.is_file():
            found.append(rel)
        else:
            assert path.is_dir(), f"{rel} is neither a file nor a folder"
    return found


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def chain_entries(chain: Path) -> list[dict]:
    """The entries of a chain file, checked whole first."""
    text = chain.read_text(encoding="utf-8")
    return audit.verified_entries(text)


def manifest_of(into: Path) -> dict:
    """The manifest for the bundle laid out in `into`: the engagement, the chain's entry count and head, and the
    SHA-256 of every other file."""
    entries = chain_entries(into / demo.HOME / CHAIN)
    listed = {rel: sha256(into / rel) for rel in files_under(into) if rel != MANIFEST}
    return {"schema": SCHEMA, "demo_only": True, "engagement": ENGAGEMENT, "entries": len(entries),
            "head": {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]}, "files": listed}


def manifest_bytes(doc: dict) -> bytes:
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")


def copy_home(home: Path, into: Path) -> list[str]:
    """Copy the allowlisted files of `home` into `into`; fail naming any other file the home holds."""
    copied, unknown, skipped = [], [], []
    for rel in files_under(home):
        if allowlisted(rel):
            target = into / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(home / rel, target)
            copied.append(rel)
        elif left_out(rel):
            skipped.append(rel)
        else:
            unknown.append(rel)
    assert not unknown, f"the build left {', '.join(unknown)} in the home, which the bundle neither carries nor names in LEFT_OUT"
    assert CHAIN in copied, f"the build left no {CHAIN} in the home"
    assert any(rel.startswith(STORE) for rel in copied), f"the build left no {STORE} in the home"
    for made in (KEK, KEYS + keystore.WRAPPED, KEYS + keystore.CARD):
        assert made in skipped, f"the build made no {made}, so its engagement has no evidence key"
    return copied


def seeded_create(monkeypatch) -> None:  # noqa: ANN001 - a pytest fixture
    """Make keystore.create draw the engagement's root from demo.SEED, once, and every other byte as before.

    keystore.create draws the root first, with secrets.token_bytes; the held clock would give it a constant of 7s. Only
    that draw changes: the key encryption key and nonce that follow come from the held clock, and stay in the build."""
    made = keystore.create

    def create(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202 - the signature keystore.create has
        held = secrets.token_bytes
        draws = [demo.root()]

        def draw(n: int = 32) -> bytes:
            if not draws:
                return held(n)
            assert n == keystore.ROOT_BYTES, f"keystore.create drew {n} bytes first, where a root is {keystore.ROOT_BYTES}"
            return draws.pop()

        with monkeypatch.context() as patch:
            patch.setattr(secrets, "token_bytes", draw)
            card = made(*args, **kwargs)
        assert not draws, "keystore.create made a key without drawing its root"
        return card

    monkeypatch.setattr(keystore, "create", create)


def clock_from(monkeypatch, module, start: datetime) -> None:  # noqa: ANN001 - pytest fixture and a module
    """Set `module`'s clock to read `start` and then one millisecond later at each reading, as the held clock does."""
    tick = itertools.count()

    class Ticking(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001, ANN206 - the signature datetime.now has
            return start.replace(tzinfo=tz) + timedelta(milliseconds=next(tick))

    monkeypatch.setattr(module, "datetime", Ticking)


def record_alerts(signed: Path, pub: Path, monkeypatch) -> list[dict]:  # noqa: ANN001 - pytest fixture
    """Judge the bundle's alert file against the chain in the Knight home and write its verdict entries, through the
    functions `knight joust ingest` calls and in its order (cli.py `_joust_ingest`); the entries written.

    The threshold comes from the signed scope, the alerts from the Falco parser in the parser sandbox, and the file is
    sealed into the engagement's evidence before any verdict names its hash. Every judged step must get a verdict: a
    step the file's span does not cover would leave the demo with a step it cannot show."""
    from knight import decision, joust, parsers, run, sandbox

    verified = scope.verify(signed, pub)
    assert verified.get("engagement") == ENGAGEMENT
    # The file is pulled after its last alert, as a sensor's file is read once written: the chain's clock moves on to
    # PULLED, still a millisecond at each reading, so no alert is dated after the pull and the span reaches every step.
    clock_from(monkeypatch, audit, PULLED)
    threshold = joust.alert_priority(verified)
    before = audit.verified_entries(audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8"))
    data = ALERTS.read_bytes()
    alerts = sandbox.parse(parsers.get(joust.PARSER), data)
    joust.span(alerts)
    joust.prepare(alerts)
    digest = run.store_evidence(ENGAGEMENT, data)
    assert digest == hashlib.sha256(data).hexdigest(), "the sealed alert file is not named by the SHA-256 of its bytes"
    written, _unjudged, _pulled = joust.ingest(ENGAGEMENT, alerts, threshold, digest, decision.scope_sha256(verified))
    judged, _not = joust.steps(before)
    assert [e["data"]["call_entry"] for e in written] == [step["call_entry"] for step in judged], f"a judged step got no verdict from the demo's alert file: {sorted({(u.get('reason'), u.get('call_entry')) for u in _unjudged}, key=str)}"
    return written


def build(home: Path, work: Path, into: Path, docker, monkeypatch) -> tuple[dict, dict[str, Path]]:  # noqa: ANN001 - pytest fixtures
    """Run the golden lab flow in `home`, using `work` for the scope, keys and reports, judge the bundle's alert file
    against its chain under the same held clock, and lay the bundle out in `into`; return its manifest and the
    builder's own render of each tier, by tier.

    The home is copied before the render, so the bundle's chain ends at the head the builder's render is pinned at and
    holds no report_rendered entry and no report_signed entry made with the build's thrown-away key. The render then
    runs in the home, after the copy, so the notes lint and the builder test can hold knight demo's render to it."""
    from test_report import held_clock, lab_engagement, render_sign_lint

    from knight import run

    work.mkdir(parents=True)
    private, pub = work / "op.key", work / "op.pub"
    scope.generate_key(private, pub)
    path = work / "scope.yaml"
    path.write_bytes(EXAMPLE.read_bytes() + JOUST_BLOCK.encode("ascii"))
    scope.sign(path, private)
    held_clock(monkeypatch)
    seeded_create(monkeypatch)
    # Held as the golden lab test holds it, so an edit to a tool's build folder, profile or catalog entry never moves
    # the bundle; tests/test_binding.py checks the real value.
    monkeypatch.setattr(run.binding, "digest", lambda bound: "e" * 64)
    lab_engagement((path, pub), docker, monkeypatch)
    # Before the copy, so the bundle's chain ends with the verdict entries and its store holds the sealed alert file.
    record_alerts(path, pub, monkeypatch)
    into.mkdir(parents=True)
    copy_home(home, into / demo.HOME)
    for name in WRITTEN:
        shutil.copyfile(DEMO / name, into / name)
    doc = manifest_of(into)
    (into / MANIFEST).write_bytes(manifest_bytes(doc))
    full, clean = render_sign_lint(ENGAGEMENT, path, private, pub, work / "out", notes=DEMO / demo.NOTES)
    return doc, {"full": full, "sanitized": clean}


def write(built: Path) -> None:
    """Replace the committed bundle's home and manifest with the build in `built`; only with KNIGHT_DEMO_WRITE=1 and CI unset."""
    if os.environ.get(WRITE) != "1":
        raise AssertionError(f"the demo bundle is written only with {WRITE}=1")
    if "CI" in os.environ:
        raise AssertionError(f"{WRITE}=1 is refused while CI is set: the demo bundle is rebuilt on a developer's machine and its diff reviewed")
    for name in WRITTEN:
        assert (built / name).read_bytes() == (DEMO / name).read_bytes(), f"demo/{name} changed during the build"
    if (DEMO / demo.HOME).exists():
        shutil.rmtree(DEMO / demo.HOME)
    shutil.copytree(built / demo.HOME, DEMO / demo.HOME)
    (DEMO / MANIFEST).write_bytes((built / MANIFEST).read_bytes())


def install(bundle: Path, into_home: Path, *, alerts: bool = True) -> list[str]:
    """Install the bundle laid out in `bundle` into the Knight home `into_home` as `knight demo` does: demo.read_bundle
    checks it against its manifest, and demo.install copies its home owner-only and makes the engagement's key files
    from demo.SEED (demo.make_keys). With `alerts` false, a bundle recorded before the Joust, with no alert file, is
    installed too. Returns the files copied, which hold no key."""
    return demo.install(demo.read_bundle(bundle, alerts=alerts), into_home)
