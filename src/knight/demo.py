"""knight demo: the recorded lab engagement in demo/, replayed into a signed, linted report and its metrics.

The bundle under demo/ holds one engagement of the bundled lab, frozen: its audit chain, its sealed store without its
keys, the lab scope unsigned, the tester's notes and a manifest that lists the Secure Hash Algorithm 256 (SHA-256)
hash of every other file. `run` replays it and runs no tool. In order, it:

1. refuses on a machine with the root-owned anchor installed (anchor.py), or with one it cannot read, before it makes
   anything: the anchor pins the operator key and the state folder, and the demo neither reads, replaces nor routes
   around either;
2. reads the bundle and checks it against its manifest (`read_bundle`) before it writes anything: a file the manifest
   does not list, a listed file that is missing or has another hash, a symbolic link, more than MAX_FILES files or
   more than MAX_BYTES bytes are refused, and only the bytes it checked are used from then on;
3. refuses an output folder that exists and is not empty, or a path there that is not a folder;
4. makes a fresh temporary Knight home with `tempfile.mkdtemp` and names it as the Knight home of this process, with
   file custody in its own knight.toml, then copies the bundle's home into it, every folder through
   `paths.private_dir` and every file through `paths.write_private`, since git keeps no owner-only mode;
5. verifies the audit chain and holds its entry count and head to the manifest's;
6. makes the engagement's evidence key from SEED with Knight's own key code (`make_keys`);
7. makes a throwaway operator key with `scope.generate_key`, signs a copy of the bundled scope with it and verifies it;
8. builds the report model at the manifest's head, renders both tiers from it, writes them, signs them with the
   throwaway key and no passkey, and lints each tier as signed;
9. scores the engagement at the same head against lab/answer-key.yaml (metrics.py);
10. copies both tiers, their signature files and metrics.json into the output folder, owner-only.

The temporary home, with the throwaway key and every work copy in it, is removed in a `finally`, the Knight home entry
of the environment is put back as it was, and the keys this process unwrapped for it are dropped. Nothing is written
outside the temporary home and the output folder.

SEED is a plain phrase that says what it is. The engagement's root is its SHA-256 hash, so anyone can open the demo's
sealed evidence: the sealing shows the format of Knight's evidence store and keeps nothing confidential. No key of
any kind ships in the repository; the chain refuses a root made from any other phrase.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import anchor, audit, gate, keystore, metrics, paths, records, report, scope

ENGAGEMENT = "lab-001"
SCHEMA = "knight.demo/1"
BUNDLE = "demo"
MANIFEST = "manifest.json"
# The bundle's folder that is laid out as a Knight home, and the two files beside it the demo reads.
HOME = "home"
SCOPE = "scope.yaml"
NOTES = "notes.yaml"
# The engagement's audit chain, by path relative to the bundle's home.
CHAIN = f"audit/{ENGAGEMENT}.jsonl"
ANSWER_KEY = ("lab", "answer-key.yaml")
METRICS = "metrics.json"
DEFAULT_OUT = "knight-demo"
# The demo engagement's root is the SHA-256 of this phrase, which says what it is. It is public, so the demo's sealed
# evidence opens for anyone, and it is never a hexadecimal or base64 constant, so nothing in the repository looks
# like a key to a scanner or a reader.
SEED = b"knight demo lab-001: public seed, protects nothing"
# What `read_bundle` reads at most, before it hashes anything.
MAX_FILES = 2000
MAX_BYTES = 8 * 1024 * 1024
SETTINGS = b'[evidence]\ncustody = "file"\n'
NOTICE = "this is a recorded demo; no tool ran"
ANCHORED = ("knight demo runs only on a machine with no root-owned anchor installed; run it in a clean account, "
            "a container or a CI job")


class DemoError(Exception):
    pass


@dataclass(frozen=True)
class Bundle:
    """A bundle `read_bundle` checked: its manifest, and the bytes of every file it lists, by path relative to it."""

    manifest: dict[str, Any]
    files: dict[str, bytes]

    def home_files(self) -> dict[str, bytes]:
        """The files of the bundle's home, by path relative to that home."""
        prefix = HOME + "/"
        return {rel.removeprefix(prefix): raw for rel, raw in self.files.items() if rel.startswith(prefix)}


def root() -> bytes:
    """The demo engagement's root: the SHA-256 of SEED."""
    return hashlib.sha256(SEED).digest()


def _read(path: Path) -> bytes:
    """The bytes of the regular file `path`, opened without following a link."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        return handle.read()


def _walk(folder: Path) -> list[str]:
    """Every file under `folder`, as sorted paths relative to it with forward slashes; DemoError on a link, on
    anything but a file or a folder, and past MAX_FILES files or MAX_BYTES bytes."""
    found: list[str] = []
    total = 0
    for top, dirs, names in os.walk(folder, followlinks=False):
        for name in sorted(dirs + names):
            path = Path(top) / name
            if path.is_symlink():
                raise DemoError("the demo bundle holds a symbolic link; it is refused, and nothing was written")
            if name in dirs:
                continue
            if not path.is_file():
                raise DemoError("the demo bundle holds something that is neither a file nor a folder; nothing was written")
            found.append(path.relative_to(folder).as_posix())
            total += path.lstat().st_size
            if len(found) > MAX_FILES:
                raise DemoError(f"the demo bundle holds more than {MAX_FILES} files; nothing was written")
            if total > MAX_BYTES:
                raise DemoError(f"the demo bundle holds more than {MAX_BYTES // (1024 * 1024)} MiB; nothing was written")
    return sorted(found)


def _manifest(raw: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DemoError("the demo bundle's manifest is not JSON") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or doc.get("demo_only") is not True or doc.get("engagement") != ENGAGEMENT:
        raise DemoError(f"the demo bundle's manifest is not a {SCHEMA} manifest for engagement {ENGAGEMENT}")
    head, files = doc.get("head"), doc.get("files")
    if (type(doc.get("entries")) is not int or not isinstance(head, dict) or set(head) != {"seq", "hash"}
            or type(head["seq"]) is not int or not isinstance(head["hash"], str) or not isinstance(files, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items())):
        raise DemoError("the demo bundle's manifest lacks its entry count, its chain head or its file list")
    return doc


def read_bundle(folder: Path) -> Bundle:
    """The bundle laid out in `folder`, checked against its manifest; DemoError in fixed words when it does not hold."""
    if folder.is_symlink() or not folder.is_dir():
        raise DemoError("the demo bundle is not a folder; nothing was written")
    try:
        found = _walk(folder)
        if MANIFEST not in found:
            raise DemoError("the demo bundle holds no manifest; nothing was written")
        doc = _manifest(_read(folder / MANIFEST))
        listed = doc["files"]
        on_disk = [rel for rel in found if rel != MANIFEST]
        if set(on_disk) - set(listed):
            raise DemoError("the demo bundle holds a file its manifest does not list; nothing was written")
        if set(listed) - set(on_disk):
            raise DemoError("a file the demo bundle's manifest lists is missing; nothing was written")
        files: dict[str, bytes] = {}
        for rel in on_disk:
            raw = _read(folder / rel)
            if hashlib.sha256(raw).hexdigest() != listed[rel]:
                raise DemoError("a file of the demo bundle does not match the SHA-256 its manifest lists; nothing was written")
            files[rel] = raw
    except OSError as exc:
        raise DemoError("the demo bundle cannot be read; nothing was written") from exc
    for needed in (SCOPE, NOTES, f"{HOME}/{CHAIN}"):
        if needed not in files:
            raise DemoError("the demo bundle lacks its chain, its scope or its notes; nothing was written")
    return Bundle(doc, files)


def make_keys(engagement: str) -> keystore.WriterCard:
    """Make the key files of `engagement` in the Knight home from SEED, with Knight's own key code, and return its card.

    File custody wraps the root SEED gives under a fresh key encryption key it makes in the home; keystore.unwrapped
    derives the evidence key pair and the writer card from that root, and refuses it unless its public key is the
    one the chain's evidence_key entry names; keystore.writer_card then checks the card's SHA-256 against the same
    entry. Nothing is written for a root the chain refuses but the key encryption key and the wrapped root."""
    custody = keystore.FileCustody()
    seed = bytearray(root())
    try:
        wrapped = custody.wrap(engagement, seed)
    finally:
        seed[:] = bytes(len(seed))
    folder = paths.private_dir(records.keys_dir(engagement))
    paths.write_private(folder / keystore.WRAPPED, wrapped)
    with keystore.unwrapped(engagement, custody) as keys:
        card = keys.card
    paths.write_private(folder / keystore.CARD, card.encode())
    return keystore.writer_card(engagement)


def _copy(bundle: Bundle, into_home: Path) -> list[str]:
    if records.home().resolve() != Path(into_home).resolve():
        raise DemoError("the demo installs its bundle only into the Knight home this process names")
    copied = []
    for rel, raw in sorted(bundle.home_files().items()):
        target = Path(into_home) / rel
        paths.private_dir(target.parent)
        paths.write_private(target, raw)
        copied.append(rel)
    return copied


def install(bundle: Bundle, into_home: Path) -> list[str]:
    """Copy the home of `bundle` into the Knight home `into_home`, every folder owner-only through paths.private_dir
    and every file through paths.write_private, then make the engagement's key files there from SEED (`make_keys`).
    Returns the files copied, which hold no key."""
    copied = _copy(bundle, into_home)
    make_keys(ENGAGEMENT)
    return copied


def _head(manifest: dict[str, Any]) -> dict[str, Any]:
    """Verify the installed chain and hold its entry count and head to the manifest's; the head."""
    chain = audit.chain_path(ENGAGEMENT)
    count = audit.verify(chain)
    last = audit.verified_entries(chain.read_text(encoding="utf-8"))[-1]
    head = {"seq": last["seq"], "hash": last["hash"]}
    if count != manifest["entries"] or head != manifest["head"]:
        raise DemoError("the demo's audit chain does not end where its manifest says")
    return head


def _out_free(out: Path) -> None:
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise DemoError(f"the output path {out} is there and is not a folder; name a new or empty folder")
    if out.is_dir() and any(out.iterdir()):
        raise DemoError(f"the output folder {out} is not empty; name a new or empty folder")


@dataclass(frozen=True)
class Done:
    """What a demo wrote: the files in the output folder, and its metrics document."""

    written: list[Path]
    metrics: dict[str, Any]


def _replay(bundle: Bundle, home: Path, out: Path, show: Callable[[str], None]) -> Done:
    """Steps 4 to 10 of the module docstring, in the temporary Knight home `home`, which this process names."""
    paths.write_private(home / "knight.toml", SETTINGS)
    copied = _copy(bundle, home)
    show(f"copied the recorded engagement {ENGAGEMENT}, {len(copied)} files, into a fresh temporary Knight home")
    head = _head(bundle.manifest)
    show(f"audit chain intact: {bundle.manifest['entries']} entries, ending at entry {head['seq']} as the manifest records")
    try:
        make_keys(ENGAGEMENT)
    except keystore.KeystoreError as exc:
        raise DemoError("the demo's evidence key cannot be made from its public seed; the recorded chain names another") from exc
    show("made the demo's evidence key from its public seed; it protects nothing, and anyone can open the demo evidence")
    work = paths.private_dir(home / "work")
    scope_path, notes_path = work / SCOPE, work / NOTES
    paths.write_private(scope_path, bundle.files[SCOPE])
    paths.write_private(notes_path, bundle.files[NOTES])
    key, pub = work / "operator.key", work / "operator.pub"
    scope.generate_key(key, pub)
    scope.sign(scope_path, key)
    verified = scope.verify(scope_path, pub)
    if verified.get("engagement") != ENGAGEMENT:
        raise DemoError(f"the demo scope is not for engagement {ENGAGEMENT}")
    show("made a throwaway operator key in the temporary home and signed the demo scope with it")
    notes = report.load_notes(notes_path)
    model = report.build(ENGAGEMENT, verified, head["seq"], notes)
    made = [(tier, report.sanitize(model, ENGAGEMENT) if tier == "sanitized" else model) for tier in report.TIERS]
    rendered = [(tier, m, report.render(m, tier)) for tier, m in made]
    tiers = paths.private_dir(work / "tiers")
    files: dict[str, Path] = {}
    for tier, m, raw in rendered:
        kept, _entry = report.write(m, tier, raw, tiers)
        files[tier] = tiers / kept.name
    show(f"rendered the full and the sanitized report at audit chain entry {head['seq']}")
    _entry, signatures = report.sign(ENGAGEMENT, files["full"], files["sanitized"], notes=notes_path, scope=scope_path, key=key, pub=pub)
    show("signed both tiers with the throwaway operator key")
    for tier in report.TIERS:
        problems = report.lint(files[tier], ENGAGEMENT, pub=pub, scope=scope_path, notes=notes_path, signed=True)
        if problems:
            raise DemoError(f"the demo's {tier} report does not lint as signed: {len(problems)} problems")
        show(f"the {tier} report lints as signed: every claim resolves to an audit chain entry and its evidence")
    try:
        key_doc = metrics.load_key(gate.repo_root().joinpath(*ANSWER_KEY))
        doc = metrics.compute(ENGAGEMENT, key_doc, head["seq"])
        raw_metrics = metrics.render(doc)
    except metrics.MetricsError as exc:
        raise DemoError("the demo's metrics cannot be read against the lab answer key") from exc
    counts = doc["findings"]
    show(f"scored the engagement at audit chain entry {head['seq']} against the lab answer key: {counts['verified']} verified, "
         f"{counts['dropped']} dropped, {counts['candidate']} candidates")
    outputs = [(files["full"].name, files["full"].read_bytes()), (files["sanitized"].name, files["sanitized"].read_bytes()),
               *[(sig.name, sig.read_bytes()) for sig in signatures], (METRICS, raw_metrics)]
    try:
        paths.private_dir(out)
        _out_free(out)
        written = []
        for name, raw in outputs:
            paths.write_private(out / name, raw)
            written.append(out / name)
    except OSError as exc:
        raise DemoError(f"cannot write into the output folder {out}") from exc
    return Done(written, doc)


def refuse_anchored() -> None:
    """DemoError in the fixed words of ANCHORED when the root-owned anchor is installed or cannot be read.

    The words name no folder and no anchor path. The refusal of paths.home names the pinned folder and tells the reader
    to point the Knight home at it, and anchor.load's refusals name the anchor's path, so `knight demo` calls this
    before anything reads the home, the edition check of cli.main included, and replaces either refusal with ANCHORED."""
    try:
        found = anchor.load()
    except anchor.AnchorError as exc:
        raise DemoError(ANCHORED) from exc
    if found is not None:
        raise DemoError(ANCHORED)


def run(out: Path, show: Callable[[str], None] = print) -> Done:
    """Replay the bundled demo into `out`, in the order of the module docstring; DemoError in fixed words, before it
    makes anything, on an anchored machine, a bundle that does not match its manifest or an output folder in use."""
    started = time.monotonic()
    refuse_anchored()
    bundle = read_bundle(gate.repo_root() / BUNDLE)
    out = Path(out).absolute()
    _out_free(out)
    ((variable, value),) = paths.home_env(Path(tempfile.mkdtemp(prefix="knight-demo-"))).items()
    home = Path(value)
    before = os.environ.get(variable)
    try:
        os.environ[variable] = value
        done = _replay(bundle, home, out, show)
    finally:
        try:
            if before is None:
                os.environ.pop(variable, None)
            else:
                os.environ[variable] = before
            records.forget()
        finally:
            shutil.rmtree(home, ignore_errors=True)
            if os.path.lexists(home):
                raise DemoError(f"the temporary Knight home {home} could not be removed; it holds the demo's throwaway "
                                "operator key, so remove it by hand")
    show("removed the temporary Knight home, with the throwaway operator key and the demo's evidence key in it")
    for path in done.written:
        show(f"wrote {path}")
    show(f"finished in {int(time.monotonic() - started)} seconds")
    show("the demo's evidence key is made at run time from a public seed and protects nothing; its operator key was made "
         "for this run alone and removed with the temporary home")
    show(NOTICE)
    return done
