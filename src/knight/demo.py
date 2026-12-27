"""knight demo: the recorded lab engagement in demo/, replayed into a signed, linted report and its metrics.

The bundle under demo/ holds one engagement of the bundled lab, frozen: its audit chain, its sealed store without its
keys, the lab scope unsigned, the tester's notes, a file of hand-written sensor alerts and a manifest that lists the
Secure Hash Algorithm 256 (SHA-256) hash of every other file. `run` replays it and runs no tool. In order, it:

1. refuses on a machine with the root-owned anchor installed (anchor.py), or with one it cannot read, before it makes
   anything: the anchor pins the operator key and the state folder, and the demo neither reads, replaces nor routes
   around either;
2. reads the bundle and checks it against its manifest (`read_bundle`) before it writes anything: a file the manifest
   does not list, a listed file that is missing or has another hash, a symbolic link, more than MAX_FILES files or
   more than MAX_BYTES bytes are refused, and only the bytes it checked are used from then on;
3. refuses an output folder that exists and is not empty, or a path there that is not a folder, and one that
   `knight bundle export` would refuse: inside the Knight home, a link, or of another user or writable by others;
4. makes a fresh temporary Knight home with `tempfile.mkdtemp` and names it as the Knight home of this process, with
   file custody in its own knight.toml, then copies the bundle's home into it, every folder through
   `paths.private_dir` and every file through `paths.write_private`, since git keeps no owner-only mode;
5. verifies the audit chain and holds its entry count and head to the manifest's;
6. holds the bundle's alert file to the hash its manifest lists and to the file hash every recorded verdict entry of
   the chain names (`recorded_verdicts`), and refuses in fixed words when either differs or the chain holds no
   verdict, before it shows a verdict or renders anything;
7. makes the engagement's evidence key from SEED with Knight's own key code (`make_keys`);
8. makes a throwaway operator key with `scope.generate_key`, signs a copy of the bundled scope with it and verifies it;
9. builds the report model at the manifest's head, renders both tiers from it, writes them, signs them with the
   throwaway key and no passkey, and lints each tier as signed;
10. scores the engagement at the same head against lab/answer-key.yaml (metrics.py);
11. shows the Joust, Knight's detection score for each step: JOUST_NOTICE, then one line per judged step, built from
    the newest verdict entry of that step at the manifest's head and from nothing else, then one count line for each
    fidelity those entries name, as section 5 of the report counts them;
12. prints the advisor evaluation scores config/models.toml records (`advisor_scores`): the newest measurement of each
    listed model, and the status of a tier that lists none;
13. copies both tiers, their signature files and metrics.json into the output folder, owner-only;
14. exports the engagement bundle (bundle.py) into BUNDLE_OUT there, signed with the same throwaway key, with
    BUNDLE_NOTICE first in its README.txt. It does not run the checker on it, since the demo runs no tool: it prints
    the command that does, and tests/test_demo.py runs it as its own process.

The demo judges nothing. The build of the bundle (tests/demo_build.py) parsed the alert file, judged each step and wrote
the verdict entries the frozen chain ends with; the alerts are hand-written sample data, and no sensor recorded them.
`run` parses no alert, writes no chain entry and imports no module of the run path, so every Joust line it shows is a
recorded entry, and JOUST_NOTICE says so before the first of them.

The advisor evaluation scores are printed and nothing more. They are the text of config/models.toml, measured when each
line was added to that file; the demo calls no model and opens no connection to read them, and none of them reaches the
report, its signature statement or metrics.json.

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
import stat
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import anchor, audit, gate, joust, keystore, metrics, paths, records, report, scope
from knight import bundle as engagement_bundle
from knight.output import terminal

ENGAGEMENT = "lab-001"
SCHEMA = "knight.demo/1"
BUNDLE = "demo"
MANIFEST = "manifest.json"
# The bundle's folder that is laid out as a Knight home, and the two files beside it the demo reads.
HOME = "home"
SCOPE = "scope.yaml"
NOTES = "notes.yaml"
# The bundle's sensor alerts, in Falco's JSON output shape: hand-written sample data that no sensor recorded. The
# build judged them once; the demo holds the file to the verdicts the chain recorded and reads nothing else from it.
ALERTS = "falco-alerts.jsonl"
# The engagement's audit chain, by path relative to the bundle's home.
CHAIN = f"audit/{ENGAGEMENT}.jsonl"
ANSWER_KEY = ("lab", "answer-key.yaml")
# The recommended local models by hardware tier, a file in Tom's Obvious, Minimal Language (TOML), each model with its
# advisor evaluation measurements, oldest first.
MODELS = ("config", "models.toml")
MODELS_MAX = 1024 * 1024
METRICS = "metrics.json"
# The engagement bundle the demo ends with (knight bundle export), in this folder of the output folder.
BUNDLE_OUT = "bundle"
BUNDLE_NOTICE = ("This bundle was made by knight demo from a recorded lab engagement, and it proves nothing about any real "
                 "engagement. Its operator key was a throwaway, made for that one run and removed with it, so the operator "
                 "key fingerprint in manifest.json protects nothing: anyone could make a bundle like this one.")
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
# What the demo says before its first Joust line. tests/test_demo.py holds the report body to the same sentence.
JOUST_NOTICE = ("the sensor alerts in this demo are hand-written sample data, and its Joust verdicts were recorded when the "
                "bundle was built; nothing was judged in this run")
JOUST_HEADING = "the Joust, Knight's detection score for each step, as the bundle recorded it:"
JOUST_LINE = "Joust step at audit chain entry "
# How each line that counts one fidelity's recorded verdicts under each status begins.
JOUST_COUNT = "fidelity "
# Each refusal of the alert file, in fixed words: none carries a value from the file or the chain.
ALERTS_CHANGED = "the demo's alert file does not match the SHA-256 its manifest lists; no Joust verdict is shown"
ALERTS_UNNAMED = "the demo's alert file is not the file its recorded Joust verdicts name; no Joust verdict is shown"
NO_VERDICTS = "the demo's audit chain holds no Joust verdict for its alert file; no Joust verdict is shown"
ADVISOR_HEADING = ("the advisor evaluation scores config/models.toml records, the newest measurement of each listed model; "
                   "no model was called in this run:")
ADVISOR_LINE = "advisor evaluation, tier "
NO_MODEL = "no model listed"
# One refusal for a models file that is missing, too large, not TOML or not in the shape read here; no value from it.
MODELS_UNREADABLE = "the demo cannot read the advisor evaluation scores in config/models.toml; no output file was written"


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


def read_bundle(folder: Path, *, alerts: bool = True) -> Bundle:
    """The bundle laid out in `folder`, checked against its manifest; DemoError in fixed words when it does not hold.

    `knight demo` reads a bundle that must carry its alert file. With `alerts` false a bundle recorded before the Joust,
    which carries none, is read too, so its chain can still be installed and rendered; `recorded_verdicts` refuses it."""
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
    for needed in (SCOPE, NOTES, *((ALERTS,) if alerts else ()), f"{HOME}/{CHAIN}"):
        if needed not in files:
            raise DemoError("the demo bundle lacks its chain, its scope, its notes or its alert file; nothing was written")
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


def recorded_verdicts(bundle: Bundle, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The newest recorded verdict entry of each judged step among `entries`, a verified chain up to the manifest's
    head, once the bundle's alert file is held to the manifest and to every verdict entry; DemoError otherwise.

    The alert file's SHA-256 must be the one the manifest lists, which `read_bundle` held already and this holds again
    for a bundle built another way, and the `pull.file_sha256` of every verdict entry, superseded ones included, so
    the file a reader can open beside the report is the file each verdict was judged from. A chain with no verdict
    entry is refused too: the bundle carries an alert file, so a demo that showed no verdict would hide that nothing
    names it. Nothing is parsed or judged here, and nothing is written."""
    raw = bundle.files.get(ALERTS)
    listed = bundle.manifest.get("files")
    if raw is None or not isinstance(listed, dict) or hashlib.sha256(raw).hexdigest() != listed.get(ALERTS):
        raise DemoError(ALERTS_CHANGED)
    digest = hashlib.sha256(raw).hexdigest()
    recorded = [e for e in entries if e.get("kind") == joust.VERDICT]
    if not recorded:
        raise DemoError(NO_VERDICTS)
    for e in recorded:
        data = e.get("data")
        pull = data.get("pull") if isinstance(data, dict) else None
        if not isinstance(pull, dict) or pull.get("file_sha256") != digest:
            raise DemoError(ALERTS_UNNAMED)
    return joust.newest(entries)


# The counts a verdict holds beside its status, with the words the demo says them in when above 0 (`verdict_line`).
COUNTED = (("unattributed", "alerts in its window that name no usable address"),
           ("one_address", "alerts in its window that name its address with another source, or its source with another destination"))


def verdict_line(entry: dict[str, Any]) -> str:
    """One recorded verdict entry as the line the demo shows for its step; every value goes through `terminal`.

    Matched alerts another step also matched, and alerts in the step's window that the status does not count (COUNTED),
    are said when above 0, as section 5 of the report and `knight joust show` say them, so a step such an alert fired
    during never reads as plainly invisible."""
    d = entry["data"]
    notes = ""
    shared = d.get("shared")
    if type(shared) is int and shared > 0:
        notes += f"; matched alerts another step also matched: {terminal(shared)}"
    for key, words in COUNTED:
        held = d.get(key)
        if isinstance(held, dict) and type(held.get("count")) is int and held["count"] > 0:
            notes += f"; {words}: {terminal(held['count'])}, highest {terminal(held.get('highest_priority'))}"
    return (f"{JOUST_LINE}{terminal(d.get('call_entry'))}: {terminal(d.get('status'))}; {terminal(d.get('target'))} at "
            f"{terminal(d.get('address'))} from {terminal(d.get('source_address'))}; {terminal(d.get('matched'))} alerts matched, "
            f"highest priority {terminal(d.get('highest_priority') or 'none')}, threshold {terminal(d.get('threshold'))}{notes}; "
            f"recorded in entry {terminal(entry.get('seq'))}")


def _show_joust(verdicts: list[dict[str, Any]], show: Callable[[str], None]) -> None:
    """JOUST_HEADING, JOUST_NOTICE, one line per verdict, then for each fidelity a verdict names, in the order of
    joust.FIDELITIES, the count of its verdicts under each status. Each fidelity is counted apart, as section 5 of the
    report counts it: one count across fidelities would add steps whose traffic was made in different ways."""
    show(JOUST_HEADING)
    show(JOUST_NOTICE)
    for entry in verdicts:
        show(verdict_line(entry))
    for fidelity in joust.FIDELITIES:
        counted = [e for e in verdicts if e["data"].get("fidelity") == fidelity]
        if not counted:
            continue
        counts = {status: sum(1 for e in counted if e["data"].get("status") == status) for status in joust.STATUSES}
        show(f"{JOUST_COUNT}{fidelity}, {len(counted)} recorded verdict{'' if len(counted) == 1 else 's'}: "
             + ", ".join(f"{counts[status]} {status}" for status in joust.STATUSES))


def _out_free(out: Path) -> None:
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise DemoError(f"the output path {out} is there and is not a folder; name a new or empty folder")
    if out.is_dir() and any(out.iterdir()):
        raise DemoError(f"the output folder {out} is not empty; name a new or empty folder")


def _newest(benchmark: object) -> str:
    """The newest measurement of a model's `benchmark` field: the text itself, or the last text of a list, which the
    file keeps oldest first. A model nobody measured yet holds the file's unmeasured text there, and that is returned
    as it stands. DemoError when the field holds no text."""
    lines = benchmark if isinstance(benchmark, list) else [benchmark]
    if not lines or not all(isinstance(line, str) and line.strip() for line in lines):
        raise DemoError(MODELS_UNREADABLE)
    return lines[-1]


def _read_models(path: Path) -> bytes:
    """The bytes of the models file at `path`, read the way cli._joust_read reads a Falco file: opened without
    following a link and without waiting on a pipe, its type and size read from the open descriptor, and at most
    MODELS_MAX plus one byte read. DemoError in the fixed words of MODELS_UNREADABLE for anything but a regular file of
    at most MODELS_MAX bytes whose length the read confirms; OSError when the file cannot be opened or read."""
    # Nonblocking, so a pipe planted in the file's place is refused below instead of hanging the open or the read.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    handle = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MODELS_MAX:
            raise DemoError(MODELS_UNREADABLE)
        handle = os.fdopen(fd, "rb")
    finally:
        # Until the file object owns the descriptor, every way out closes it here.
        if handle is None:
            os.close(fd)
    with handle:
        data = handle.read(info.st_size + 1)
    if len(data) != info.st_size:
        # The file changed between the size read and the read.
        raise DemoError(MODELS_UNREADABLE)
    return data


def advisor_scores(path: Path) -> list[str]:
    """The lines the demo prints for the models file at `path`, in the file's order: for each tier one line per listed
    model with the tier, the model's name and its newest measurement, or one line with the tier's status when the tier
    lists no model. DemoError in the fixed words of MODELS_UNREADABLE otherwise.

    Every word that comes from the file goes through `terminal`, the tier names included, so a control or format
    character in the file is shown as a visible escape and cannot start a line of its own. The file is read from the
    disk and from nowhere else, and nothing here is kept for the report, its signature statement or the metrics."""
    try:
        doc = tomllib.loads(_read_models(path).decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        # ValueError covers text that is not UTF-8, a TOMLDecodeError, and an integer longer than Python converts;
        # RecursionError is nesting deeper than the parser's recursion. Each is the same refusal, with no traceback.
        raise DemoError(MODELS_UNREADABLE) from exc
    tiers = doc.get("tier")
    if not isinstance(tiers, dict) or not tiers:
        raise DemoError(MODELS_UNREADABLE)
    lines: list[str] = []
    for tier, held in tiers.items():
        models = held.get("models", []) if isinstance(held, dict) else None
        if not isinstance(models, list):
            raise DemoError(MODELS_UNREADABLE)
        if not models:
            status = held.get("status")
            if not isinstance(status, str) or not status.strip():
                raise DemoError(MODELS_UNREADABLE)
            lines.append(f"{ADVISOR_LINE}{terminal(tier)}: {NO_MODEL}; {terminal(status)}")
            continue
        for model in models:
            name = model.get("name") if isinstance(model, dict) else None
            if not isinstance(name, str) or not name.strip():
                raise DemoError(MODELS_UNREADABLE)
            lines.append(f"{ADVISOR_LINE}{terminal(tier)}, model {terminal(name)}: {terminal(_newest(model.get('benchmark')))}")
    return lines


@dataclass(frozen=True)
class Done:
    """What a demo wrote: the files in the output folder and its bundle folder, and its metrics document."""

    written: list[Path]
    metrics: dict[str, Any]


def _replay(bundle: Bundle, home: Path, out: Path, show: Callable[[str], None]) -> Done:
    """Steps 4 to 13 of the module docstring, in the temporary Knight home `home`, which this process names."""
    paths.write_private(home / "knight.toml", SETTINGS)
    copied = _copy(bundle, home)
    show(f"copied the recorded engagement {ENGAGEMENT}, {len(copied)} files, into a fresh temporary Knight home")
    head = _head(bundle.manifest)
    show(f"audit chain intact: {bundle.manifest['entries']} entries, ending at entry {head['seq']} as the manifest records")
    # `_head` held the chain to the manifest's entry count and head, so every entry read here is at or before that head.
    verdicts = recorded_verdicts(bundle, audit.verified_entries(audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")))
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
    model = report.build(ENGAGEMENT, verified, head["seq"], notes, public_key=pub)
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
        doc = metrics.compute(ENGAGEMENT, key_doc, head["seq"], public_key=pub, verified_scope=verified)
        raw_metrics = metrics.render(doc)
    except metrics.MetricsError as exc:
        raise DemoError("the demo's metrics cannot be read against the lab answer key") from exc
    # Read before the first line of either closing section is shown and before the output folder is made.
    scores = advisor_scores(gate.repo_root().joinpath(*MODELS))
    counts = doc["findings"]
    show(f"scored the engagement at audit chain entry {head['seq']} against the lab answer key: {counts['verified']} verified, "
         f"{counts['dropped']} dropped, {counts['candidate']} candidates")
    _show_joust(verdicts, show)
    show(ADVISOR_HEADING)
    for line in scores:
        show(line)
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
    # Made in the temporary home, which holds the chain and the throwaway key; it writes no chain entry.
    try:
        got = engagement_bundle.contents(ENGAGEMENT, full=files["full"], notes=notes_path, scope_path=scope_path, pub=pub,
                                         notice=BUNDLE_NOTICE)
        kept = engagement_bundle.write(out / BUNDLE_OUT, got, engagement_bundle.sign(got, key=key, pub=pub))
    except engagement_bundle.BundleError as exc:
        raise DemoError(f"the demo's engagement bundle cannot be made: {exc}") from exc
    show(f"exported the engagement bundle into {out / BUNDLE_OUT}, {len(kept)} files: its operator key was a throwaway and its "
         "fingerprint protects nothing")
    show(f"to check it with Knight's own checker: python3 -I {engagement_bundle.checker_path()} {out / BUNDLE_OUT}")
    return Done([*written, out / BUNDLE_OUT], doc)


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
    # The bundle is written while the temporary home is the Knight home, so the folder is held apart from the real
    # one, and to the owner and mode an export asks of it, before the home is switched.
    why = engagement_bundle.out_refusal(out)
    if why is not None:
        raise DemoError(why)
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
