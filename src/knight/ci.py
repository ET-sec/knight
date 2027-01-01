"""`knight ci`: one unattended run of recon and scan jobs under the offline-signed scope, the candidates it finds
replayed by `knight verify`, the report model written as a Static Analysis Results Interchange Format (SARIF) file,
and an exit code a continuous integration (CI) job can read.

`run` takes the scope file, the public key the anchor pins, a calls file of jobs, the SARIF path, and the pull request
diff when there is one. In order:

0. `artifact_refusal` refuses a SARIF path inside the Knight home: a job uploads the SARIF file, and the home holds the
   sealed store and the audit chain.
1. `preflight` refuses to start, before the scope is read and so before any call, in this order: when no anchor is
   installed or its admin mode is on (`Anchor.admin`, read from the root-owned anchor alone, never the environment);
   when the public key file cannot be read as a signer pair (`pair_refusal`), since the key check finds a half of
   the operator's pair only by the pair in it;
   when this user can read a private key Knight signs with or opens evidence with (`readable_keys`); and inside a
   GitHub Actions job, when the event is not one it runs under (ALLOWED_EVENTS) or its payload shows a fork
   (`event_refusal`).
2. `scope.verify` checks the scope's signature with the public key; it refuses a key the anchor does not pin. A
   letter mode scope (authorize.Prover.required) is refused next, before anything is made: the job's key is kept
   under file custody, which keystore.create refuses for a letter mode scope.
3. `check` reads every job before any call. A job names a lane, a tool, its catalog profile, a target and inputs
   (`JOB_KEYS`), nothing else: no approval, no plan rank or hash, no engagement or run id, which `run` fills from the
   verified scope and its options. Its target is one of the scope's `targets` entries, as written there. Its class is
   recon or scan (`CLASSES`) with no never-auto effect, outside the osint lane. Its lane, profile and inputs are ones
   the run loop takes, asked with the run loop's own profile code (`_profile_refusal`). A job may also name `focus`,
   the repository paths it covers. One job that fails any of these refuses the whole run, whatever the diff would
   leave out: no call is made and no file is written.
   `narrow` then reads the pull request diff (`read_diff`), the file of changed paths `git diff --name-only -z
   --no-renames` writes, or one path per line with git's quoting, which a GitHub Actions job makes from its own
   checkout with no network: the event payload holds no list of files.
   The diff can only leave jobs out. A job with a focus runs when a changed path matches one of its patterns; a job
   with none always runs; an empty diff, or none, leaves the run whole. A diff entry is only ever compared with focus
   patterns, never read as a target, host or address, so a target the signed scope does not hold is never scanned;
   each entry that selects no job is ignored, and the run names the first 20 of them (IGNORED_SHOWN) and counts the rest.
   `key_refusal` refuses a Knight home that holds a key encryption key or an evidence key for the engagement, so the
   job's key is its own; then `keystore.create` makes the engagement's evidence key under file custody
   (keystore.FileCustody), whatever knight.toml names: the key encryption key `$KNIGHT_HOME/kek.file`, the wrapped
   root and the writer card. Everything the run seals is sealed to it.
4. `dispatch.execute_many` runs the calls with no approval, no batch and no ledger, the path `knight run --calls`
   takes. The gate passes a recon or scan call with no approval when it carries no never-auto effect, so the run
   holds no approval path.
5. `verifier.verify` replays the candidates under the run id with `.verify` appended, the path `knight verify` takes.
   It is skipped when the run halted, paused or met an infrastructure failure.
6. `report.build` makes the model at the chain's head and `sarif.document` the SARIF document, which `write` keeps
   owner-only, outside the Knight home, in a folder this user owns that no other user can write. No chain entry is
   appended after the head the document names; `knight report sarif` writes through `write` too.
7. `shred` deletes the job's evidence key when the job ends, on every path out of `run` once the key is to be made:
   a clean exit, exit 2, an error, an exception, and an interrupt. The `knight` command makes SIGTERM and SIGHUP
   unwind as Ctrl+C does (cli._unwind_on_signals), so those end here too; a SIGKILL or a power loss does not. It
   deletes the key encryption key, the wrapped root (Custody.destroy, as knight engagement close shreds a key) and
   the writer card, and drops every key the process holds (records.forget). What was sealed opens nowhere after it,
   so the job's evidence never leaves the job; the SARIF file and the job log carry metadata and hashes only. A
   refusal of the calls file quotes Knight's own profile and binding error text about that file; a call's reasons and
   the text of an exception raised after a call (AfterCalls) never reach the job log.

`dry_run` is `knight ci --dry-run`: steps 2 and 3 with the scope verified read only, each refused job named in
Knight's own words, and no key made. The command then shows each call the diff leaves in with the gate's answer, as
`knight run --calls --dry-run` shows it; no call runs and no SARIF file, report model or record is written. A private
key this user can read, which `preflight` refuses, is named in one notice line and refuses nothing. Under an
internal mode scope the gate is not asked, since checking an owner's proof writes it to the audit chain, and each call
is shown as not checked. The read only verify refuses (scope.Unrecorded) where a verify that writes would first record
the engagement's passkey state: the pin of the scope's passkey approvers on first use, the note that the engagement
starts without the pin other engagements in the home have, or passkey settings other than the defaults. A job starts
in an empty Knight home (`key_refusal`), so for a scope with passkey approvers, or under passkey settings other than
the defaults, the dry run refuses where `run`, whose verify writes, records that state and goes on.

The exit code: `ERROR` (1) on any problem, `REACHED` (2) when a verified finding's ZAP risk is at or above
`--fail-on`, else `CLEAN` (0). A problem is an error before the run, a halted call, a paused run, a call refused or
failed for an infrastructure failure class (failure.INFRASTRUCTURE), a call or a replay that failed for any other
cause, one refused for something the target did (class target_caused or decoy), a run none of whose calls ended done
(`unfinished`), or a finding whose verdict could not be recorded; 1 wins over 2. A call the gate refuses for any other
reason, beside one that ended done, is coverage the SARIF file reports, and no problem, until
the gate has refused dispatch.PAUSE_AFTER_REFUSALS calls of the run for failure class target_caused: the dispatcher
then pauses the run as likely injection, and the pause is a problem. Every
finding section 4 of the report lists counts (`highest`): verified at the chain's head and rejected by no tester, at
the risk ZAP gave it, whether or not the SARIF file holds it as a `fail` result. A finding other work reported, ZAP's
active scan among them, has no SARIF rule and is counted in the file's coverage note only, and it sets the exit code
all the same. A candidate, an inconclusive finding and the tester's own severity do not count.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets
import stat
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from knight import anchor, asked, audit, authorize, binding, dispatch, failure, findings, gate, keystore, onekey, parse, paths, profile, records, report, run as runner, sarif, schema, scope, tools, verifier

# The levels --fail-on takes, highest first, and their rank. ZAP's risk tops out at high, so critical is never reached.
FAIL_ON = ("critical", "high", "medium", "low", "informational")
RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_FAIL_ON = "high"
CLEAN, ERROR, REACHED = 0, 1, 2
# The classes a job may have; verify calls run only through the verifier, which builds them from the chain.
CLASSES = ("recon", "scan")
# The job key that names the repository paths a job covers, as fnmatch patterns (`*` matches a slash too), which a pull
# request diff reads to leave the job out. knight ci reads it and never hands it to the call.
FOCUS = "focus"
JOB_KEYS = frozenset({"lane", "tool", "profile", "target", "inputs", FOCUS})
# How many ignored diff entries the job log names one by one; the rest are counted.
IGNORED_SHOWN = 20
VERIFY_SUFFIX = ".verify"
# The CI runner marker's file name, beside the anchor: /etc/knight/ci-runner. The CI job writes it with sudo, root
# owned and mode 0644, before Knight runs, holding the one lock hash it accepts (`marker_lock`); `mode_refusal` holds
# it to the checks the anchor is held to. It is what tells a runner from the owner's machine, where a process can set
# GITHUB_EVENT_NAME and an anchor is installed, and a marker left on a machine accepts that one lock only.
CI_MARKER = "ci-runner"
# The CI runner marker's whole content: a lock hash, 64 lower-case hexadecimal digits, and at most one newline.
MARKER_LOCK = re.compile(rb"([0-9a-f]{64})\n?")
# The notes the model is built with when no notes file is given. The SARIF document reads none of them.
NOTES: dict[str, Any] = {
    "tester": {
        "name": "Knight CI",
        "organization": "Unattended continuous integration run",
        "qualifications": "An unattended run of recon and scan jobs under the signed scope.",
        "independence": "No tester of record reviewed this run.",
    },
    "summary": "knight ci ran the jobs of a calls file under the offline-signed scope, replayed the candidates it found, and wrote the report model as SARIF.",
}


class CiError(Exception):
    """knight ci refuses before it makes any call, or cannot finish the run."""


class AfterCalls(Exception):
    """An error raised once the run's calls had started. Its text is the type name of the error it stands for (its
    cause), whose own text never reaches the job log; the audit chain and the run records hold what happened."""


@dataclass
class Outcome:
    code: int
    engagement: str
    run_id: str
    results: list[runner.Result]
    checked: verifier.Report | None
    problems: list[str]
    highest: str | None
    head: dict[str, Any] = field(default_factory=dict)
    sarif_sha256: str = ""
    focus: Focus | None = None
    shredded: bool = False
    # The signed scope's targets, as written there: the only target a result line in the job log names.
    targets: tuple[str, ...] = ()


@dataclass
class Focus:
    """What the pull request diff did to the run: the jobs left to run, the numbers (from 1) of those it left out, and
    the diff entries that select no job, which are ignored."""

    jobs: list[dict[str, Any]]
    total: int
    left_out: list[int]
    ignored: list[str]


# Any PEM private key header: unencrypted and encrypted PKCS #8, OpenSSH, and the traditional EC, RSA and DSA forms.
# A public key's header names no PRIVATE KEY.
PRIVATE_PEM = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
# How much of each file in a folder `readable_keys` reads to find a key; a larger file is searched for a PEM header
# alone. An operator key file is a few hundred bytes.
KEY_HEAD_BYTES = 64 * 1024
# The size of a raw Ed25519 private key, the bytes Ed25519PrivateKey.private_bytes gives in the Raw format, and of a
# raw module lattice digital signature algorithm (ML-DSA) seed, ML-DSA-65, the bytes MLDSA65PrivateKey.from_seed_bytes
# takes: one size, so a 32-byte file is tried as both.
RAW_ED25519_BYTES = 32
# The only events a GitHub Actions job may name in GITHUB_EVENT_NAME for knight ci to run. Every other name refuses,
# whatever the payload: pull_request_target, issue_comment, repository_dispatch, check_run and others run in the base
# repository's context, with its secrets, while what started them can come from a fork, and an event GitHub adds later
# is refused until it is judged. PULL_REQUEST_EVENTS run only once the payload shows the head repository is the base
# (`_fork`), and workflow_run only once it shows the run's head repository is the one it runs in.
PULL_REQUEST_EVENTS = frozenset({"pull_request", "pull_request_review", "pull_request_review_comment"})
ALLOWED_EVENTS = frozenset({"push", "schedule", "workflow_dispatch", "merge_group", "workflow_run"}) | PULL_REQUEST_EVENTS


# knight ci's refusal when anchor.require raises: no anchor installed, or one that cannot be trusted.
NO_ANCHOR = ("no root-owned anchor is installed, or the one installed cannot be trusted; knight ci runs only under "
             "an installed anchor with admin mode off (knight anchor init)")


def _anchor() -> anchor.Anchor | None:
    """The installed anchor once its admin mode is off: preflight's first refusal, which `dry_run` asks too.
    AnchorError with none installed or one that cannot be trusted; CiError with admin mode on."""
    found = anchor.require("scan")
    if found is not None and found.admin:
        raise CiError(f"the anchor at {found.path} has admin mode on; knight ci runs only under an anchor with admin mode off, "
                      "since admin mode waives the passkey every approval and plan batch needs; install the anchor without --admin")
    return found


def preflight(scope_path: Path, public_key: Path) -> anchor.Anchor | None:
    """The installed anchor once every refusal to start has passed (module docstring); AnchorError or CiError otherwise.

    It reads the anchor, the key files and the event, before the scope is read, so a refusal makes no call and writes
    nothing to the audit chain."""
    found = _anchor()
    why = pair_refusal(public_key)
    if why:
        raise CiError(why)
    held = readable_keys(scope_path, public_key, found.operator_keys if found is not None else ())
    if held:
        raise CiError(held_words(held))
    why = event_refusal(os.environ)
    if why:
        raise CiError(why)
    return found


def pair_refusal(public_key: Path) -> str | None:
    """Why the --pub file cannot be read as a signer pair, or None when it can. `readable_keys` finds
    the raw seed of a half of the operator's pair only by the pair in this file, so `preflight` and `dry_run` refuse
    to start without one rather than look for no half at all."""
    try:
        scope.read_public_pair(Path(public_key))
    except (OSError, scope.ScopeError) as exc:
        return (f"--pub {public_key} cannot be read as a signer pair ({exc}); knight ci finds a private half of the "
                "operator's pair on the runner only by the pair in that file")
    return None


def held_words(held: list[Path]) -> str:
    """preflight's refusal of the private keys `readable_keys` found, which `knight ci --dry-run` prints as a notice."""
    return (f"a private key this user can read: {', '.join(str(p) for p in held)}; the runner holds the public "
            "key only, the scope is signed offline, and evidence is sealed under a key the job makes for itself")


def _head(path: Path) -> tuple[bytes, bool] | None:
    """The first KEY_HEAD_BYTES of `path`, and whether they are the whole file, when it is a regular file this user can
    open; None otherwise.

    A file this user cannot open is no key it holds. A link is followed; anything but a regular file at its end, a
    named pipe among them, is never read, and the file opened must still be a regular file."""
    try:
        if not stat.S_ISREG(path.stat().st_mode) or not os.access(path, os.R_OK):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return None
        raw = handle.read(KEY_HEAD_BYTES + 1)
    return raw[:KEY_HEAD_BYTES], len(raw) <= KEY_HEAD_BYTES


def _private_key(path: Path, pinned: frozenset[str], halves: frozenset[bytes] = frozenset()) -> bool:
    """Whether `path` holds a private key this user can read (`readable_keys`): a PEM private key header in its first
    KEY_HEAD_BYTES, or, in a file no larger, a DER private key that loads or asks for a password, an OpenSSH private key
    that loads with no password, or 32 raw bytes that derive, as an Ed25519 key or as an ML-DSA-65 seed, a public key
    whose raw bytes are in `halves` (each half of the operator's pair), or an Ed25519 key whose `sha256:` pin is in
    `pinned` (an anchor written before the pair).

    A key is loaded here only to tell what the file holds; nothing is signed with it."""
    read = _head(path)
    if read is None:
        return False
    raw, whole = read
    if PRIVATE_PEM.search(raw):
        return True
    if not whole:
        return False
    try:
        serialization.load_der_private_key(raw, None)
    except TypeError:
        # The DER parsed as an encrypted private key and asks for the password: a key all the same.
        return True
    except (ValueError, UnsupportedAlgorithm):
        pass
    else:
        return True
    try:
        serialization.load_ssh_private_key(raw, None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        pass
    else:
        return True
    if len(raw) == RAW_ED25519_BYTES and (pinned or halves):
        derived = Ed25519PrivateKey.from_private_bytes(raw).public_key()
        if derived.public_bytes_raw() in halves or anchor.fingerprint(derived) in pinned:
            return True
        # The same 32 bytes as the seed of an ML-DSA-65 key: a raw seed of the pair's other half.
        return MLDSA65PrivateKey.from_seed_bytes(raw).public_key().public_bytes_raw() in halves
    return False


def _readable(path: Path) -> bool:
    """Whether `path` is a regular file this user can read, a link followed."""
    try:
        return stat.S_ISREG(path.stat().st_mode) and os.access(path, os.R_OK)
    except OSError:
        return False


def readable_keys(scope_path: Path, public_key: Path, pinned: tuple[str, ...] = ()) -> list[Path]:
    """The key files on this runner that Knight signs with or opens evidence with and this user can read, sorted.

    Checked: every file directly in the scope file's folder, the public key's folder and the Knight home that holds a
    private key (`_private_key`), which finds the private half `knight scope keygen` writes beside the public key
    under any name and in any encoding: PEM, encrypted or not, DER, encrypted or not, OpenSSH, or the 32 raw bytes of an Ed25519 key
    or an ML-DSA-65 seed whose public key is a half of the pair in `public_key`, or an Ed25519 key an anchor written
    before the pair pins (`pinned`); the home's file custody key
    encryption key (keystore.FileCustody.path), which unwraps every engagement root kept under file custody and so
    opens its evidence; and each `raw.key` of the plaintext layout before sealing (records.plaintext_raw_keys), which
    opens that layout's raw replies. A public key, a wrapped root and a writer card are no refusal: none signs, and
    none opens evidence without another key."""
    fingerprints = set(pinned)
    halves: set[bytes] = set()
    try:
        pair = scope.read_public_pair(Path(public_key))
    except (OSError, scope.ScopeError):
        pass
    else:
        halves.update((pair.ed25519.public_bytes_raw(), pair.mldsa65.public_bytes_raw()))
    home = paths.home()
    found: set[Path] = set()
    for folder in {Path(scope_path).parent, Path(public_key).parent, home}:
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        found.update(p for p in entries if _private_key(p, frozenset(fingerprints), frozenset(halves)))
    kek = keystore.FileCustody.path()
    if _readable(kek):
        found.add(kek)
    found.update(p for p in records.plaintext_raw_keys() if _readable(p))
    return sorted(found)


def _repository(value: object) -> tuple[str, bool] | None:
    """A payload repository object's full name and fork flag, or None when it holds no full name."""
    if not isinstance(value, dict) or not isinstance(value.get("full_name"), str) or not value["full_name"]:
        return None
    return value["full_name"], value.get("fork") is True


def _fork(head: object, base: object) -> bool:
    """Whether a head repository is not the base: it is gone, it has another name, or one of the two is marked a fork and the other not."""
    h, b = _repository(head), _repository(base)
    return h is None or b is None or h != b


def event_refusal(environ: Mapping[str, str]) -> str | None:
    """Why knight ci refuses the GitHub Actions event this job runs for; None outside GitHub Actions or for an event it runs under.

    GitHub Actions names the event in GITHUB_EVENT_NAME and writes its payload to the file GITHUB_EVENT_PATH names;
    both are read here and nothing is asked of the network. With no GITHUB_EVENT_NAME this is no GitHub Actions job
    and nothing is read. Refused: an empty name, and every name outside ALLOWED_EVENTS; a payload that is missing,
    unreadable or not a JSON object; a pull request event whose payload holds no pull request; and a fork, a pull
    request whose head repository is not its base repository (`_fork`), or a workflow_run whose head repository is not
    the repository it runs in. In knight ci each value read here can only refuse; none adds a target or lets a call
    through. Outside knight ci, an event this accepts is one part of CI mode (`mode_refusal`): together with the anchor
    and the root-owned CI runner marker, the values enable `knight tools install --accept-lock`."""
    name = environ.get("GITHUB_EVENT_NAME")
    if name is None:
        return None
    if not name:
        return "the GitHub Actions event name GITHUB_EVENT_NAME is empty, so knight ci cannot tell where the change came from"
    if name not in ALLOWED_EVENTS:
        return (f"the GitHub Actions event is {name}, which knight ci never runs under: it runs only under "
                f"{', '.join(sorted(ALLOWED_EVENTS))}, since other events run with the base repository's secrets for a change "
                "that can come from a fork")
    where = environ.get("GITHUB_EVENT_PATH")
    if not where:
        return f"the GitHub Actions event {name} names no payload file in GITHUB_EVENT_PATH, so knight ci cannot tell a fork from the base repository"
    try:
        payload = json.loads(Path(where).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return f"the GitHub Actions event payload {where} cannot be read as JSON, so knight ci cannot tell a fork from the base repository"
    if not isinstance(payload, dict):
        return f"the GitHub Actions event payload {where} is not a JSON object, so knight ci cannot tell a fork from the base repository"
    pr = payload.get("pull_request")
    if pr is None and name in PULL_REQUEST_EVENTS:
        return f"the GitHub Actions event {name} has no pull request in its payload {where}, so knight ci cannot tell a fork from the base repository"
    if pr is not None:
        if not isinstance(pr, dict) or not isinstance(pr.get("head"), dict) or not isinstance(pr.get("base"), dict) or _repository(pr["base"].get("repo")) is None:
            return f"the GitHub Actions event {name} payload {where} does not name the pull request's head and base repositories, so knight ci cannot tell a fork from the base repository"
        if _fork(pr["head"].get("repo"), pr["base"].get("repo")):
            return f"the GitHub Actions event {name} is a pull request from a fork, whose head repository is not the base repository; knight ci never runs a fork's change"
    if name == "workflow_run" or "workflow_run" in payload:
        run_doc = payload.get("workflow_run")
        if not isinstance(run_doc, dict) or _fork(run_doc.get("head_repository"), payload.get("repository")):
            return f"the GitHub Actions event {name} is a workflow run for a fork, or its payload {where} does not show it is not one; knight ci never runs a fork's change"
    return None


def marker_path() -> Path:
    """Where the CI runner marker lives: CI_MARKER in the anchor's folder, /etc/knight/ci-runner."""
    return anchor.anchor_path().parent / CI_MARKER


def marker_lock(marker: Path) -> str | None:
    """The lock hash the CI runner marker at `marker` holds, or None when it holds anything else (MARKER_LOCK).

    It is opened without following a symbolic link. OSError when it cannot be read. `mode_refusal` checks who can write
    it first; supply.consent takes the flag only when the flag, this hash and the current lock hash are the same.
    """
    fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(66)
    found = MARKER_LOCK.fullmatch(raw)
    return found.group(1).decode("ascii") if found else None


def mode_refusal(environ: Mapping[str, str]) -> str | None:
    """Why this process is not in CI mode; None when it is. supply.consent asks it before `--accept-lock` consents.

    CI mode is detected as knight ci detects the job it runs in, from what `preflight` reads: a GitHub Actions job,
    which names its event in GITHUB_EVENT_NAME, for an event `event_refusal` accepts (one in ALLOWED_EVENTS, from no
    fork), under an installed root-owned anchor with admin mode off. Any process running as the user can set the
    event's values, and the owner's machine has such an anchor, so CI mode also takes the CI runner marker
    (`marker_path`), which the CI job writes as root: a regular file, no symbolic link, owned by root and writable by
    no group and no one else, as are the folders above it (anchor.root_owned_problem), holding a lock hash
    (`marker_lock`). Which lock hash is supply.consent's check, against the flag and the lock in force."""
    if environ.get("GITHUB_EVENT_NAME") is None:
        return "GITHUB_EVENT_NAME is not set, so this is no GitHub Actions job"
    why = event_refusal(environ)
    if why:
        return why
    try:
        found = anchor.load()
    except anchor.AnchorError as exc:
        return f"the root-owned anchor cannot be trusted: {exc}"
    if found is None:
        return f"no root-owned anchor is installed at {anchor.anchor_path()}"
    if found.admin:
        return f"the anchor at {found.path} has admin mode on"
    marker = marker_path()
    try:
        problem = anchor.root_owned_problem(marker)
    except OSError as exc:
        return (f"no root-owned CI runner marker at {marker} ({exc.strerror or exc}): the CI job writes it as root, and "
                "the GitHub Actions event and the anchor alone can be found on any machine")
    if problem is not None:
        return f"the CI runner marker cannot be trusted: {problem}"
    try:
        held = marker_lock(marker)
    except OSError as exc:
        return f"the CI runner marker {marker} cannot be read ({exc.strerror or exc})"
    if held is None:
        return (f"the CI runner marker {marker} holds no lock hash: root writes the one lock hash it accepts into it, "
                "64 lower-case hexadecimal digits")
    return None


def notes(path: Path | None) -> report.Notes:
    """The notes file when given, else `NOTES`, checked against the notes schema either way."""
    if path is not None:
        try:
            return report.load_notes(path)
        except report.ReportError as exc:
            # Fixed text: a YAML or schema error quotes the file's own values.
            raise CiError(f"the notes file {path} cannot be read, or does not match the notes schema "
                          "(config/schemas/report-notes.schema.json); knight report lint names what is wrong") from exc
    s = report.notes_schema()
    wrong: list[str] = []
    schema.validate(NOTES, s, s, "notes", wrong)
    if wrong:
        raise CiError(f"knight ci's own notes do not match the notes schema: {wrong[0]}")
    return report.Notes(NOTES, hashlib.sha256(json.dumps(NOTES, sort_keys=True).encode("utf-8")).hexdigest())


def load(path: Path) -> list[dict[str, Any]]:
    """The jobs of a calls file: a JSON array, one JSON object, or JSON Lines with one job per line."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CiError(f"the calls file {path} cannot be read ({type(exc).__name__})") from exc
    try:
        jobs = onekey.calls(text)
    except onekey.FieldTwice as exc:
        raise CiError(f"the calls file {path} names one field twice in one object, so what a reviewer reads need not be what runs: "
                      "write it once") from exc
    except json.JSONDecodeError as exc:
        raise CiError(f"the calls file {path} is neither JSON nor JSON Lines (line {exc.lineno})") from exc
    except (ValueError, RecursionError) as exc:
        raise CiError(f"the calls file {path} holds a value nested too deep or a number too long to be read") from exc
    if not jobs or not all(isinstance(j, dict) for j in jobs):
        raise CiError(f"the calls file {path} holds no jobs, or an entry that is not an object")
    return jobs


def check(jobs: list[dict[str, Any]], verified_scope: dict[str, Any]) -> list[str]:
    """Why each job may not run under knight ci, one line per job refused; empty when every job may."""
    return [line for _, line in _refusals(jobs, verified_scope)]


def check_words(jobs: list[dict[str, Any]], verified_scope: dict[str, Any]) -> list[str]:
    """`check` in Knight's own words: one line per job refused, naming the job and what is wrong with it, and nothing
    from the calls file, the profile code's error text included. knight ci --dry-run prints these."""
    return [words for words, _ in _refusals(jobs, verified_scope)]


def _refusals(jobs: list[dict[str, Any]], verified_scope: dict[str, Any]) -> list[tuple[str, str]]:
    """One pair per job refused: the line in Knight's own words (`check_words`), and the line `check` gives, which
    quotes the job's values and the profile and binding error text about them."""
    targets = [t for t in verified_scope.get("targets") or [] if isinstance(t, str)]
    catalog = tools.catalog()
    wrong: list[tuple[str, str]] = []
    for n, job in enumerate(jobs, 1):
        extra = sorted(str(k) for k in set(job) - JOB_KEYS)
        if extra:
            wrong.append((f"job {n} carries a key a job does not name; a job names only {', '.join(sorted(JOB_KEYS))}",
                          f"job {n} carries {', '.join(repr(k) for k in extra)}; a job names only {', '.join(sorted(JOB_KEYS))}, "
                          "and knight ci takes no approval or plan and fills the engagement and run id itself"))
            continue
        focus = job.get(FOCUS)
        if FOCUS in job and (not isinstance(focus, list) or not focus or not all(isinstance(p, str) and p for p in focus)):
            wrong.append((f"job {n} names a focus that is not a list of repository path patterns, none empty",
                          f"job {n} names focus {focus!r}; a focus is a list of repository path patterns, none empty"))
            continue
        target = job.get("target")
        if not isinstance(target, str) or target not in targets:
            wrong.append((f"job {n} names a target the signed scope does not list, as written there",
                          f"job {n} names target {target!r}; knight ci runs only against the signed scope's targets, as written there"))
            continue
        tool, prof, lane = job.get("tool"), job.get("profile"), job.get("lane")
        if not isinstance(tool, str) or tool not in catalog:
            wrong.append((f"job {n} names a tool the catalog does not list", f"job {n} names tool {tool!r}, which the catalog does not list"))
            continue
        entry = catalog[tool]
        if prof is not None and not isinstance(prof, str):
            wrong.append((f"job {n} names a profile that is not a catalog profile name",
                          f"job {n} names profile {prof!r}, which is not a catalog profile name"))
            continue
        try:
            proj = binding.projection(tool, entry, prof)
        except binding.BindingError as exc:
            wrong.append((f"job {n} names a profile its tool does not have in the catalog, or none where the tool has catalog profiles",
                          f"job {n}: {exc}"))
            continue
        # The class, the lanes and the never-auto effects below are the catalog's own values, never the job's.
        if proj["class"] not in CLASSES:
            cls = f"has class {proj['class']}; knight ci runs recon and scan calls, and verify calls only through knight verify"
            wrong.append((f"job {n} {cls}", f"job {n} ({tool}{' ' + prof if prof else ''}) {cls}"))
        elif lane == "osint" or "osint" in proj["lanes"]:
            line = f"job {n} is an osint lane call; knight ci runs only calls against the scope's targets"
            wrong.append((line, line))
        elif proj["never_auto"] or proj["profile_never_auto"]:
            line = f"job {n} carries a never-auto effect ({', '.join(proj['never_auto'] + proj['profile_never_auto'])}), which needs a signed approval"
            wrong.append((line, line))
        else:
            why = _profile_refusal(job, target)
            if why:
                wrong.append((f"job {n} names a lane, profile or inputs the run loop refuses", f"job {n}: {why}"))
    return wrong


NEEDS_READER = ("its profile reads the engagement's sealed evidence (a replay or an API map), which knight ci opens no "
                "reader for; run it with knight run")


def _profile_refusal(job: dict[str, Any], target: str) -> str | None:
    """Why the run loop would refuse the job's lane, profile or inputs (run._execute), asked with the same profile code
    before any call; None when it would take them. The run loop records such a refusal as coverage, so without this a
    job that can never run would pass and the run would exit 0."""
    lane, tool, prof = job.get("lane"), job.get("tool"), job.get("profile")
    if not isinstance(lane, str) or not lane:
        return f"lane {lane!r} is not a lane name"
    inputs = job.get("inputs") or {}
    if not isinstance(inputs, dict):
        return "inputs is not a mapping of input names to values"
    try:
        loaded, _, _ = profile.read(lane, str(tool), catalog_profile=prof or None)
        # A replay or an API map reads the engagement's sealed evidence through the reader the command opens, and
        # knight ci hands its calls none, so the run loop would refuse each one as Knight's own fault.
        if runner.replays(loaded) or runner.maps_origin(loaded):
            return NEEDS_READER
        loaded.values(inputs)
        loaded.egress_port(inputs)
        loaded.argv(inputs, {"target": target})
    except profile.ProfileError as exc:
        return str(exc)
    return None


def calls(jobs: list[dict[str, Any]], engagement: str, run_id: str) -> list[dict[str, Any]]:
    """Each job as a call under the verified scope's engagement and the run id, its focus left with knight ci."""
    return [{**{k: v for k, v in job.items() if k != FOCUS}, "engagement": engagement, "run_id": run_id} for job in jobs]


def read_diff(path: Path) -> list[str]:
    """The changed paths of the pull request diff file; CiError when it cannot be read.

    A file that holds a NUL byte is read as `git diff --name-only -z --no-renames` writes it: paths ended by NUL, as
    they are, none quoted, empty ones skipped. Any other file is read one path per line, blank lines skipped, and a
    line git wrote in C quotes (core.quotePath, for a path with a byte outside printable ASCII, a quote or a
    backslash) is unquoted first (`_unquote`)."""
    try:
        text = Path(path).read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CiError(f"the diff file {path} cannot be read ({type(exc).__name__})") from exc
    if "\0" in text:
        return [entry for entry in text.split("\0") if entry]
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            out.append(_unquote(line, path))
    return out


# The one-letter escapes git's C quoting writes (quote.c sq_lookup), and the bytes they stand for.
C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _unquote(line: str, path: Path) -> str:
    """`line` with git's C quoting taken off when it starts and ends with a double quote; `line` as it is otherwise.

    Inside the quotes a backslash starts a one-letter escape (C_ESCAPES) or three octal digits, one byte each, and the
    bytes are UTF-8. CiError for a quoted line that does not decode."""
    if len(line) < 2 or not (line.startswith('"') and line.endswith('"')):
        return line
    body, raw, i = line[1:-1], bytearray(), 0
    try:
        while i < len(body):
            ch = body[i]
            if ch != "\\":
                raw += ch.encode("utf-8")
                i += 1
            elif body[i + 1] in C_ESCAPES:
                raw.append(C_ESCAPES[body[i + 1]])
                i += 2
            else:
                digits = body[i + 1:i + 4]
                if len(digits) != 3 or any(d not in "01234567" for d in digits):
                    raise ValueError(digits)
                raw.append(int(digits, 8))
                i += 4
        return raw.decode("utf-8")
    except (IndexError, ValueError) as exc:
        raise CiError(f"the diff file {path} holds a quoted path that is not in git's C quoting") from exc


def narrow(jobs: list[dict[str, Any]], changed: list[str]) -> Focus:
    """The jobs the diff's changed paths leave to run (module docstring, step 3); every job when `changed` is empty.

    Only jobs are left out: a changed path is matched against the focus patterns of jobs `check` passed, and never
    read as a target, so nothing in the diff can add a target or a call."""
    if not changed:
        return Focus(list(jobs), len(jobs), [], [])
    kept, left_out, used = [], [], set()
    for n, job in enumerate(jobs, 1):
        patterns = job.get(FOCUS)
        if patterns is None:
            kept.append(job)
            continue
        hits = {c for c in changed if any(fnmatch.fnmatchcase(c, p) for p in patterns)}
        if hits:
            kept.append(job)
            used |= hits
        else:
            left_out.append(n)
    return Focus(kept, len(jobs), left_out, [c for c in changed if c not in used])


def artifact_refusal(sarif_path: Path, what: str = "SARIF") -> str | None:
    """Why no file of kind `what` is written at `sarif_path`: it lies in the Knight home, beside the sealed store.

    Each folder from the file's own up to the root, as given and with links followed, is compared with the home as a
    file (anchor.same_path), so a link, a `..` or the home spelled in another case on a volume that ignores case all
    count as the home. The SARIF text names the job that uploads the file; any other kind is one a defender reads."""
    home = records.home()
    given = Path(os.path.abspath(sarif_path)).parent
    resolved = Path(sarif_path).resolve().parent
    leaves = "a job uploads the SARIF file" if what == "SARIF" else f"the {what} file leaves the home for a defender"
    for level in {given, *given.parents, resolved, *resolved.parents}:
        if anchor.same_path(level, home):
            return (f"the {what} file {sarif_path} is inside the Knight home {home}, which holds the sealed store and the "
                    f"audit chain; {leaves}, so write it to a folder outside the home")
    return None


def key_refusal(engagement: str) -> str | None:
    """Why knight ci cannot make the job's own evidence key in this Knight home; None when it can.

    A key encryption key at keystore.FileCustody.path, readable or not, and an evidence key or a close the engagement's
    chain names, each belong to someone else, and `shred` would delete the first or leave the second, so knight ci
    runs only in a home that holds neither: a new folder for KNIGHT_HOME in each job."""
    kek = keystore.FileCustody.path()
    if os.path.lexists(kek):
        return (f"a key encryption key is already at {kek}; knight ci makes a key of its own for each job and shreds it at "
                "job end, so it runs in a Knight home that holds none")
    try:
        entries = audit.entries(engagement)
    except audit.AuditError:
        return f"the audit chain of {engagement} in this Knight home does not verify"
    if any(e.get("kind") in (keystore.KEY, audit.CLOSED) for e in entries):
        return (f"engagement {engagement} already has an evidence key in this Knight home, or is closed; knight ci makes "
                "the engagement's key for the job and shreds it at job end, so it runs in a Knight home where the "
                "engagement has no key: a new folder for KNIGHT_HOME in each job")
    # A chain missing or zero bytes shows no KEY entry above, but either key file is still the engagement's own:
    # keystore.create would refuse over it and the job's shred would then destroy it, so refuse here, before the
    # try.
    keys = records.keys_dir(engagement)
    if os.path.lexists(keys / keystore.WRAPPED) or os.path.lexists(keys / keystore.CARD):
        return (f"engagement {engagement} already has key files in {keys}; knight ci makes the engagement's key for the "
                "job and shreds it at job end, so it runs in a Knight home where the engagement has no key files: a new "
                "folder for KNIGHT_HOME in each job")
    return None


def _remove(path: Path) -> None:
    path.unlink(missing_ok=True)
    if path.parent.is_dir():
        paths.fsync_dir(path.parent)


def shred(engagement: str, custody: keystore.FileCustody) -> None:
    """Delete the job's evidence key (module docstring, step 7), every step tried; CiError naming what is left.

    The key encryption key goes first, since no wrapped root opens without it, but only when this job's own create made
    it (`custody.made`): a home shared with another process can hold a kek that process made, and removing it would
    orphan everything it seals. The wrapped root and the writer card are this engagement's alone, so they go
    whatever happened on the disk; destroying the wrapped root makes the evidence unopenable even when a shared kek is
    left. Every key the process holds is dropped whatever happened."""
    steps: list[tuple[str, Callable[[], None]]] = []
    if custody.made:
        steps.append(("the key encryption key", lambda: _remove(keystore.FileCustody.path())))
    steps += [("the wrapped root", lambda: keystore.FileCustody().destroy(engagement)),
              ("the writer card", lambda: _remove(records.keys_dir(engagement) / keystore.CARD))]
    left = []
    try:
        for name, step in steps:
            try:
                step()
            except OSError as exc:
                left.append(f"{name} ({type(exc).__name__})")
    finally:
        records.forget()
    if left:
        raise CiError(f"the job's evidence key was not shredded: {'; '.join(left)} could not be deleted; delete "
                      f"{keystore.FileCustody.path()} and {records.keys_dir(engagement)} by hand")


def problems(results: list[runner.Result], paused: str | None) -> list[str]:
    """What in a run's results makes knight ci exit 1: a halt, a pause, every infrastructure failure, and every call
    stopped as a decoy, or as one Knight could not match against the decoys, while Knight's own gate was down
    (gate.down), which carries class decoy.

    Each line is fixed text with the failure class and a count: the calls' reasons stay in the audit chain and the
    sealed run records, since a job log is read by more people than the evidence."""
    out = []
    halted = sum(r.status == "halted" for r in results)
    if halted:
        out.append(f"{_calls(halted)} halted")
    infra = Counter((r.status, r.failure_class) for r in results if r.status != "halted" and r.failure_class in failure.INFRASTRUCTURE)
    for (status, cls), n in sorted(infra.items()):
        out.append(f"{_calls(n)} {status} for {cls}")
    downs = sum(r.status == "refused" and gate.down(r.gate_no_answer) for r in results)
    if downs:
        out.append(f"{_calls(downs)} stopped as a decoy, or as a call Knight could not match against the decoys, while Knight's own gate was down")
    if paused:
        out.append("the run paused, so no later call of it ran; the reason is in the audit chain")
    return out


def unfinished(results: list[runner.Result], replays: list[runner.Result]) -> list[str]:
    """What makes a run exit 1 as not whole, though Knight itself met no fault: a call that failed for a
    cause problems() does not count, such as a tool's own error or output its parser refused, which a hostile target can
    bring about; a call refused for something the target did, such as a name that answers with another address the
    second time (class target_caused or decoy; a decoy on a gate that was down has its line in problems()); a call that
    finished without doing all it was asked (failure.partial); and a run none of whose calls ended done. Exit 0 would read as a clean scan. The replays still run,
    since what the other calls found is worth its verdict. A run whose jobs the diff all left out has no call and no line."""
    out = []
    for what, made in (("", results), (" as a replay", replays)):
        failed = sum(r.status == "failed" and r.failure_class not in failure.INFRASTRUCTURE for r in made)
        if failed:
            out.append(f"{_calls(failed)} not finished{what}: the tool failed or its output was refused, so the scan is not whole")
        cut = sum(r.partial is not None for r in made)
        if cut:
            out.append(f"{_calls(cut)} partial{what}: it stopped halfway or did not say how far it got, so the scan is not whole")
        turned = sum(r.status == "refused" and r.failure_class in (failure.TARGET_CAUSED, failure.DECOY) and not gate.down(r.gate_no_answer) for r in made)
        if turned:
            out.append(f"{_calls(turned)} refused{what} for something the target did, so the scan is not whole")
    if results and not out and not any(r.status == "done" for r in results):
        out.append("no call of the run ended done, so nothing was scanned")
    return out


# Why a finished crawl did not ask for every page it found, by its record's word (parse.CRAWL_STOPPED). `page_budget` is none of them:
# that limit is the job's own input, max_pages, and a page past it was never asked for.
CRAWL_CUT = {"deadline": "the crawl ran out of time", "timeouts": "too many pages in a row gave the crawl no answer",
             "output_cap": "the crawl's output reached its limit"}


# The other tools' own words for a run that left something out, each as section 7 of the report reads it.
OTHERS_CUT: tuple[tuple[Callable[[dict[str, Any]], bool], str], ...] = (
    (asked.crawl_short, "the disguised crawl stopped early or had requests refused"),
    (asked.scan_cut, "the smuggling or cache scanner did not run its checks to the end"),
    (asked.map_short, "the API map was handed only the first scripts, or left part of one unread"),
    (asked.sweep_cut, "the port sweep ran out of time"),
    (asked.tokens_left, "the token check met answers that say nothing of a token"),
    (lambda body: "cut" in asked.nuclei_left(body), "nuclei did not run every check it picked"),
    (lambda body: isinstance(body.get("path_guess"), dict) and body["path_guess"].get("cut") != 0, "the path guess left words untested"),
)


def cut_short(engagement: str, run_id: str) -> list[str]:
    """What makes a run exit 1 though its calls ended done: a crawl that stopped before it had asked for every page, a ZAP scan that
    did not look at all it fetched or does not say so, another tool that stopped or left something out by its own word, and a call nothing
    answered, by what each call's own record says of it (run.note_summary, knight.asked). A slow or a hostile site can bring
    each about, and exit 0 would read as a clean scan. Only records the audit chain vouches for are read.

    One request without an answer, or a page that refuses, is no cut: the report counts those, and nearly every site has one."""
    found: Counter[str] = Counter()
    for _entry, _data, body in records.open(engagement).vouched_records(run_id=run_id)[1]:
        for stop in body.get("crawl_stopped") or []:
            if stop.get("reason") != "page_budget":
                found[CRAWL_CUT.get(str(stop.get("reason")), "the crawl stopped early")] += 1
        found.update(why for cut, why in OTHERS_CUT if cut(body))
        # A record with no sound count says nothing of this; the report says that of it.
        pair = asked.held(body)[1]
        if pair is not None and pair["unanswered"] >= pair["asked"] > 0:
            found["nothing it asked got an answer"] += 1
        # A ZAP report with no word of its own scan leaves no note in the record (run.note_summary), so the parser's name says whose it is.
        if "zap_scan" not in body and body.get("parser") != "zap_json_v1":
            continue
        note = body.get("zap_scan") or {}
        if note.get("spider_cut") is True:
            found["ZAP's spider ran out of time"] += 1
        if note.get("attack_cut") is True:
            found["ZAP's attack scan ran out of time"] += 1
        # An attack scan's report keeps no passive alert, so what its passive scanner left says nothing (report._zap_cut).
        # A report that says nothing of it is no whole one either.
        if note.get("passive_whole") is not True and "attack_cut" not in note:
            found["ZAP's passive scanner left fetched pages unexamined" if note.get("passive_whole") is False else "ZAP did not say whether it examined every page it fetched"] += 1
        if note.get("alerts_left"):
            found[f"ZAP raised more alerts than the {parse.MAX_ALERTS} Knight reads of one report"] += 1
    return [f"{_calls(n)} cut short: {why}, so the scan is not whole" for why, n in sorted(found.items())]


def _calls(n: int) -> str:
    return "1 call was" if n == 1 else f"{n} calls were"


def result_line(n: int, result: runner.Result, targets: tuple[str, ...]) -> str:
    """One call's line in the job log: its number `n` among the jobs run, from 1, its status, lane and tool, the scope
    target as signed, its failure class and its reason code. Never its reasons, which can quote what a lookup or the
    tool returned."""
    call = result.call
    target = call.get("target")
    names = [str(call.get(k)) if isinstance(call.get(k), str) else "?" for k in ("lane", "tool")]
    return (f"{n:>3}  {'partial' if result.partial is not None else result.status:<8} {'/'.join(names)} {target if target in targets else '?'}  "
            f"{result.failure_class or '-'} {result.reason_code or '-'}")


def highest(model: report.Model, verified_scope: dict[str, Any] | None = None) -> str | None:
    """The highest ZAP risk among the findings section 4 of the full model `model` lists (sarif.listed), read from the
    findings at its head: every finding verified there that no tester rejected, whether or not the SARIF document
    names a rule for it. A finding other work reported, ZAP's active scan among them, is left out of the document and
    counted in its coverage note (sarif.exported), and it sets the exit code all the same. Only a web finding has a ZAP
    risk, so a verified finding of any other lane is refused (sarif.WEB_LANE); the document counts such a finding in a
    fail result at error of the rule sarif.OTHER_LANE_RULE, which knight ci reads no risk from. knight ci scores the
    scan, so a record left not judged when its secrets capped at read makes the scan incomplete, and knight ci refuses
    to attest it rather than pass a job silently. A finding rejection that does not verify with the operator's
    public key the model was built with moves nothing, so knight ci refuses that scan too rather than score a finding
    a rejection names. It refuses, too, a scan in which a change of Knight's own rules took a verified finding away
    (findings.old_verified): a job must not end green for that; nor for a recording whose logins were set aside
    unjudged (findings.capture_set_aside). knight ci asks before it writes the file,
    so a refusal leaves none."""
    seq = model.head["seq"]
    capped: list[str] = []
    unverified: list[int] = []
    # The findings as the model's renderer read them: up to knight.report/5 with no ai finding (report.NO_AI).
    read = findings.collect(model.engagement, seq, capped=capped, ai=model.renderer not in report.NO_AI, races=model.renderer not in report.NO_RACES,
                            public_key=model.public_key, unverified=unverified, verified_scope=verified_scope, without=report.left_out(model.renderer))
    verified = [f for f in read if f["status"] == "verified"]
    if capped:
        # A web record whose secrets pass the cap when scrubbed at read is not judged (findings): its findings are
        # missing, so the scan is incomplete and knight ci refuses to attest it rather than pass a job silently.
        raise CiError(f"knight ci refuses an incomplete scan: {len(capped)} record(s) not judged (secrets capped); run knight findings to see which record")
    if unverified:
        past = "" if model.public_key is None else f"; {findings.unverified_past(model.engagement, model.public_key)}"
        raise CiError(f"knight ci refuses a scan whose finding rejections do not verify with the operator's public key, at audit chain "
                      f"entr{'y' if len(unverified) == 1 else 'ies'} {', '.join(map(str, unverified))}; run knight findings --pub to see each{past}")
    asked = [f for f in read if f["status"] == "candidate" and f.get("lane") in findings.TABLE_LANES]
    life = findings.lifecycle(model.engagement, seq, without=report.left_out(model.renderer)) if asked else {}
    lost = sum(findings.old_verified(f, life.get(f["id"], [])) for f in asked)
    if lost:
        raise CiError(f"knight ci refuses a scan in which {lost} finding{'' if lost == 1 else 's'} verified by another table of rules than today's "
                      f"{'is a candidate' if lost == 1 else 'are candidates'} again; run knight findings to see which, and knight verify to judge {'it' if lost == 1 else 'them'} anew")
    other = sorted({findings.lane_text(f.get("lane")) for f in verified if f.get("lane") != sarif.WEB_LANE})
    if other:
        raise CiError(f"knight ci reads a ZAP risk only from findings of lane {sarif.WEB_LANE!r}, and a verified finding is of lane {', '.join(other)}")
    # Nor has a web finding judged on its own call's record (findings.RECORD_JUDGED: two accounts, a WebSocket, a flow, a race). One a scan of
    # smugglex or the cache scanner filed holds none either, and is refused below as a finding with no known risk.
    unrated = sorted({findings.JUDGED_PARTS[kind.block].finding for f in verified if (kind := findings.judged_kind(f)) is not None})
    if unrated:
        raise CiError(f"knight ci reads a ZAP risk from each verified finding, and a verified {', '.join(unrated)} finding holds none; "
                      "read it in the report")
    # A recording whose logins or weak sessions were set aside, in whole or in part, was not judged: its candidates are missing, as a capped record's are.
    aside = findings.capture_set_aside(model.engagement, seq) if findings.CAPTURE_LANE not in report.left_out(model.renderer) else []
    if aside:
        raise CiError(f"knight ci refuses an incomplete scan: {len(aside)} recording{' of the capture lane was' if len(aside) == 1 else 's of the capture lane were'} "
                      "set aside, in whole or in part; run knight findings to see which record and why")
    risk = {f["id"]: f["severity"].get("risk") for f in verified}
    found = []
    for fid in sarif.listed(model):
        if risk.get(fid) not in RANK:
            raise CiError(f"section 4 lists a finding that is not verified with a known risk at audit chain entry {seq}")
        found.append(risk[fid])
    return max(found, key=RANK.__getitem__, default=None)


def write(path: Path, doc: dict[str, Any]) -> str:
    """Keep the SARIF document `doc` at `path` through `write_bytes`, and return the SHA-256 of its bytes."""
    return write_bytes(path, (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("utf-8"), "SARIF")


def write_bytes(path: Path, raw: bytes, what: str) -> str:
    """Keep `raw`, a file of the kind `what` names, at `path`, owner-only (paths.replace_private), and return the
    SHA-256 of its bytes.

    A path in the Knight home is refused (`artifact_refusal`), for knight ci, knight report sarif and knight joust
    navigator alike, before the folder is made and again once it is. The folder is made owner-only when missing; one
    another user owns, or one other users can write, is refused, as report.write refuses its copy folder, since that
    user could swap the file under it. Every refusal names the kind. Nothing is appended to the chain."""
    path = Path(path)
    try:
        if path.is_dir():
            raise CiError(f"{path} is a folder; name the {what} file")
        why = artifact_refusal(path, what)
        if why:
            raise CiError(why)
        paths.private_dir(path.parent)
        why = artifact_refusal(path, what)
        if why:
            raise CiError(why)
        info = path.parent.stat()
        if info.st_uid != os.getuid():
            raise CiError(f"another user owns the {what} file's folder {path.parent}; give a folder you own that only you can write")
        if paths.shared(path.parent):
            raise CiError(f"the {what} file's folder {path.parent} is one other users can write "
                          f"(mode {info.st_mode & 0o777:o}); give a folder only you can write")
        paths.replace_private(path, raw)
    except OSError as exc:
        raise CiError(f"cannot write the {what} file {path} ({type(exc).__name__})") from exc
    return hashlib.sha256(raw).hexdigest()


def new_run_id() -> str:
    return "ci-" + secrets.token_hex(6)


def _run_id(run_id: str | None) -> str:
    """The run id the calls are made under: `run_id`, or a new one when it is None; CiError for one that is not safe."""
    run_id = new_run_id() if run_id is None else run_id
    if not paths.safe_id(run_id) or not paths.safe_id(run_id + VERIFY_SUFFIX):
        raise CiError(f"run id {run_id!r} must be 1 to {128 - len(VERIFY_SUFFIX)} letters, digits, dots, dashes or underscores")
    return run_id


def _verified(scope_path: Path, public_key: Path, *, read_only: bool = False) -> tuple[dict[str, Any], str]:
    """The verified scope and its engagement; CiError when it does not verify, is in letter mode or names no
    engagement. With `read_only` the scope is verified as knightd verifies it (scope.verify), writing nothing."""
    try:
        verified = scope.verify(scope_path, public_key, read_only=read_only)
    except scope.Unrecorded as exc:
        # Knight's own text: what the engagement has not recorded, and the command that records it.
        raise CiError(str(exc)) from exc
    except (scope.ScopeError, anchor.AnchorError) as exc:
        raise CiError(f"the scope {scope_path} does not verify with the public key {public_key}, or the anchor does not "
                      "pin that key") from exc
    if authorize.Prover.required(verified):
        # Refused before anything is made: the job's key is kept under file custody, which a letter mode scope refuses.
        raise CiError("knight ci runs only a scope that is not in letter mode: a client's letter needs its evidence key "
                      "under passphrase custody, and the job's own key is kept under file custody")
    engagement = verified.get("engagement")
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise CiError("the verified scope names no engagement")
    return verified, engagement


@dataclass
class Dry:
    """What `dry_run` read: the verified scope, its engagement, the run id, the calls the diff leaves in, as `run`
    hands them to the dispatcher, and what the diff did."""

    verified: dict[str, Any]
    engagement: str
    run_id: str
    calls: list[dict[str, Any]]
    focus: Focus
    # The private keys this user can read (`readable_keys`), which knight ci refuses and the dry run only names.
    held: list[Path] = field(default_factory=list)


def dry_run(scope_path: Path, public_key: Path, calls_path: Path, *, run_id: str | None = None,
            diff_path: Path | None = None) -> Dry:
    """knight ci --dry-run: what `run` checks of the scope and the calls file, and the calls the diff leaves in, with
    no key made, no call run and no SARIF file, report model or record written. Raises CiError on any refusal.

    First, as `preflight` refuses, it refuses an anchor that is missing, cannot be trusted or has admin mode on, a
    public key file that cannot be read as a signer pair (`pair_refusal`), and a GitHub Actions event `event_refusal`
    refuses, in the words `run` gives, so a dry run in a job knight ci would not start in exits 1 as knight ci does.
    `readable_keys` is asked between the last two, as `preflight` asks it, and the
    keys it finds are returned (`Dry.held`) for one notice line, never a refusal, so the dry run also serves on an
    operator's own machine, which holds the key the scope is signed with, while a pipeline that runs it as its
    preflight is told where knight ci would refuse. A key file is read only to tell what it holds; the dry run signs
    nothing and makes no key. The scope is then verified read only, as knightd verifies it, and refused as `run`
    refuses it, and also where `run` would first record the engagement's passkey state (module docstring). A job
    `check` refuses refuses the dry run too, each line in Knight's own words (`check_words`), so nothing from the
    calls file reaches the terminal. `key_refusal` and `artifact_refusal` are not asked: they guard the key a run
    makes and the file it writes, and a dry run makes and writes neither. The command asks the gate about each call."""
    run_id = _run_id(run_id)
    try:
        found = _anchor()
    except anchor.AnchorError as exc:
        raise CiError(NO_ANCHOR) from exc
    why = pair_refusal(public_key)
    if why:
        raise CiError(why)
    held = readable_keys(scope_path, public_key, found.operator_keys if found is not None else ())
    why = event_refusal(os.environ)
    if why:
        raise CiError(why)
    verified, engagement = _verified(scope_path, public_key, read_only=True)
    jobs = load(calls_path)
    wrong = check_words(jobs, verified)
    if wrong:
        raise CiError("; ".join(wrong))
    focus = narrow(jobs, read_diff(diff_path) if diff_path is not None else [])
    return Dry(verified, engagement, run_id, calls(focus.jobs, engagement, run_id), focus, held)


def run(scope_path: Path, public_key: Path, calls_path: Path, sarif_path: Path, *, run_id: str | None = None,
        fail_on: str = DEFAULT_FAIL_ON, notes_path: Path | None = None, diff_path: Path | None = None) -> Outcome:
    """One knight ci run (module docstring). Raises on any refusal before a call, or any error after one."""
    if fail_on not in RANK:
        raise CiError(f"--fail-on {fail_on!r} is not one of {', '.join(FAIL_ON)}")
    run_id = _run_id(run_id)
    why = artifact_refusal(sarif_path)
    if why:
        raise CiError(why)
    try:
        preflight(scope_path, public_key)
    except anchor.AnchorError as exc:
        raise CiError(NO_ANCHOR) from exc
    verified, engagement = _verified(scope_path, public_key)
    note = notes(notes_path)
    jobs = load(calls_path)
    wrong = check(jobs, verified)
    if wrong:
        raise CiError("; ".join(wrong))
    focus = narrow(jobs, read_diff(diff_path) if diff_path is not None else [])
    why = key_refusal(engagement)
    if why:
        raise CiError(why)
    custody = keystore.FileCustody()
    try:
        keystore.create(engagement, custody, scope=verified)
    except keystore.KeystoreError as exc:
        # create named no evidence key in the chain, so there is nothing of the engagement's to shred. Remove only a
        # kek.file this job's own create wrote before it refused (custody.made; key_refusal already refused if any key
        # file was present), never one another process sharing the home made first, and keep running
        # records.forget even when that unlink fails.
        try:
            if custody.made:
                _remove(keystore.FileCustody.path())
        except OSError:
            pass  # a leftover kek refuses the next job (key_refusal), so this fails closed; forget still runs
        records.forget()
        # A fixed, cause-neutral word in the job log, not the exception type: a KeystoreError here covers both an
        # operator's mishome (a key already in it) and an infrastructure refusal (a full disk, a chain lock that ran
        # out), so the word claims no cause. cli prints only this CiError text; the specific reason is not surfaced
        # further.
        raise CiError("knight ci cannot make the job's evidence key (key refused)") from exc
    except BaseException as exit_cause:
        # create exited by an interrupt, a signal or an error (not a KeystoreError) after it had begun writing this
        # job's own key files; key_refusal ruled out any pre-existing ones, so shred what create made rather than leave
        # a usable key on disk (module docstring step 7). No statement stands between create returning and this.
        try:
            shred(engagement, custody)
        except CiError as leftover:
            # shred could not delete every key file and raised its leftover message. For an ordinary error let that
            # message surface as the _job finally already does; for an interrupt or a signal re-raise the original so the
            # exit is not masked, keeping the leftover CiError as its context so what is left on disk is not lost.
            if isinstance(exit_cause, Exception):
                raise
            exit_cause.__context__ = leftover
        raise
    try:
        out = _job(scope_path, public_key, sarif_path, verified, engagement, note, focus.jobs, run_id, fail_on)
    finally:
        shred(engagement, custody)
    out.focus, out.shredded = focus, True
    return out


def _job(scope_path: Path, public_key: Path, sarif_path: Path, verified: dict[str, Any], engagement: str,
         note: report.Notes, jobs: list[dict[str, Any]], run_id: str, fail_on: str) -> Outcome:
    """The run section of `run`, under the job's evidence key: the calls, the replays, the SARIF file and the exit code."""
    # One prover for the run and the replays, as knight run --calls and knight verify each keep one.
    prover = authorize.Prover(scope_path, public_key=public_key)

    def recheck() -> dict[str, Any]:
        # Each renewal re-reads and re-verifies the scope file from disk, and checks again any owner proof that is due.
        return prover.recheck(scope.verify(scope_path, public_key))

    # Every error from the first call on stands for its type alone (AfterCalls), and the job log points to the records;
    # knight ci's own refusals keep their fixed text.
    try:
        results = dispatch.execute_many(calls(jobs, engagement, run_id), verified, public_key, recheck=recheck, prover=prover,
                                        settle_by=dispatch.settle_deadline(verified))
        trouble = problems(results, results.paused)
        if results.unwritten:
            trouble.append(f"the audit chain did not take {', '.join(results.unwritten)} as the scan ended")
        checked = None
        if not trouble:
            checked = verifier.verify(engagement, run_id + VERIFY_SUFFIX, verified, public_key, recheck=recheck, prover=prover)
            trouble += problems(checked.results, checked.paused)
            if checked.unwritten:
                trouble.append(f"the audit chain did not take {', '.join(checked.unwritten)} as the verify ended")
            unrecorded = sum(o.result == "unrecorded" for o in checked.outcomes)
            if unrecorded:
                trouble.append(f"{unrecorded} finding verdict{'s' if unrecorded != 1 else ''} could not be recorded")
        trouble += unfinished(results, checked.results if checked is not None else [])
        if any(r.status == "done" for r in results):
            trouble += cut_short(engagement, run_id)
        if audit.halted(engagement):
            trouble.append(f"engagement {engagement} is halted")
        model = report.build(engagement, verified, None, note, public_key=public_key)
        doc = sarif.document(model, verified)
        # highest refuses before the file is written, so a refused run leaves no SARIF file that looks like a result.
        top = highest(model, verified)
        sha256 = write(sarif_path, doc)
        if trouble:
            code = ERROR
        elif top is not None and RANK[top] >= RANK[fail_on]:
            code = REACHED
        else:
            code = CLEAN
        targets = tuple(t for t in verified.get("targets") or [] if isinstance(t, str))
        return Outcome(code, engagement, run_id, list(results), checked, trouble, top, dict(model.head), sha256, targets=targets)
    except CiError:
        raise
    except Exception as exc:
        raise AfterCalls(type(exc).__name__) from exc
