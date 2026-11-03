"""`knight ci`: one unattended run of recon and scan jobs under the offline-signed scope, the candidates it finds
replayed by `knight verify`, the report model written as a Static Analysis Results Interchange Format (SARIF) file,
and an exit code a continuous integration (CI) job can read.

`run` takes the scope file, the public key the anchor pins, a calls file of jobs, and the SARIF path. In order:

1. `preflight` refuses to start, before the scope is read and so before any call, in this order: when no anchor is
   installed or its admin mode is on (`Anchor.admin`, read from the root-owned anchor alone, never the environment);
   when this user can read a private key Knight signs with or opens evidence with (`readable_keys`); and inside a
   GitHub Actions job, when the event is `pull_request_target` or its payload shows a fork (`event_refusal`).
2. `scope.verify` checks the scope's signature with the public key; it refuses a key the anchor does not pin.
3. `check` reads every job before any call. A job names a lane, a tool, its catalog profile, a target and inputs
   (`JOB_KEYS`), nothing else: no approval, no plan rank or hash, no engagement or run id, which `run` fills from the
   verified scope and its options. Its target is one of the scope's `targets` entries, as written there. Its class is
   recon or scan (`CLASSES`) with no never-auto effect, outside the osint lane. One job that fails any of these
   refuses the whole run: no call is made and no file is written.
4. `dispatch.execute_many` runs the calls with no approval, no batch and no ledger, the path `knight run --calls`
   takes. The gate passes a recon or scan call with no approval when it carries no never-auto effect, so the run
   holds no approval path.
5. `verifier.verify` replays the candidates under the run id with `.verify` appended, the path `knight verify` takes.
   It is skipped when the run halted, paused or met an infrastructure failure.
6. `report.build` makes the model at the chain's head and `sarif.document` the SARIF document, which `write` keeps
   owner-only. No chain entry is appended after the head the document names; `knight report sarif` writes through
   `write` too.

The exit code: `ERROR` (1) on any problem, `REACHED` (2) when a verified finding's ZAP risk is at or above
`--fail-on`, else `CLEAN` (0). A problem is an error before the run, a halted call, a paused run, a call refused or
failed for an infrastructure failure class (failure.INFRASTRUCTURE), or a finding whose verdict could not be recorded;
1 wins over 2. A call the gate refuses or a tool that fails is coverage the SARIF file reports, and no problem. Only
the findings the SARIF file holds as `fail` results count, at the risk ZAP gave them; a candidate, an inconclusive
finding and the tester's own severity do not.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from knight import anchor, audit, authorize, binding, dispatch, failure, findings, keystore, paths, records, report, run as runner, sarif, schema, scope, tools, verifier

# The levels --fail-on takes, highest first, and their rank. ZAP's risk tops out at high, so critical is never reached.
FAIL_ON = ("critical", "high", "medium", "low", "informational")
RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_FAIL_ON = "high"
CLEAN, ERROR, REACHED = 0, 1, 2
# The classes a job may have; verify calls run only through the verifier, which builds them from the chain.
CLASSES = ("recon", "scan")
JOB_KEYS = frozenset({"lane", "tool", "profile", "target", "inputs"})
VERIFY_SUFFIX = ".verify"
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


# The header of the unencrypted PKCS #8 PEM private key that scope.generate_key writes and scope._private_key loads,
# which is the only form in which Knight keeps an operator signing key. A public key's header differs.
PRIVATE_PEM = b"-----BEGIN PRIVATE KEY-----"
# How much of each file in a folder `readable_keys` reads to find that header. An operator key file is a few hundred bytes.
KEY_HEAD_BYTES = 64 * 1024
# The events a GitHub Actions job names in GITHUB_EVENT_NAME that knight ci never runs under, whatever the payload:
# pull_request_target runs a fork's pull request with the base repository's secrets.
REFUSED_EVENTS = frozenset({"pull_request_target"})


def preflight(scope_path: Path, public_key: Path) -> anchor.Anchor | None:
    """The installed anchor once every refusal to start has passed (module docstring); AnchorError or CiError otherwise.

    It reads the anchor, the key files and the event, before the scope is read, so a refusal makes no call and writes
    nothing to the audit chain."""
    found = anchor.require("scan")
    if found is not None and found.admin:
        raise CiError(f"the anchor at {found.path} has admin mode on; knight ci runs only under an anchor with admin mode off, "
                      "since admin mode waives the passkey every approval and plan batch needs; install the anchor without --admin")
    held = readable_keys(scope_path, public_key)
    if held:
        raise CiError(f"a private key this user can read: {', '.join(str(p) for p in held)}; the runner holds the public "
                      "key only, the scope is signed offline, and evidence is sealed under a key the job makes for itself")
    why = event_refusal(os.environ)
    if why:
        raise CiError(why)
    return found


def _private_pem(path: Path) -> bool:
    """Whether `path` is a regular file this user can open whose first KEY_HEAD_BYTES hold PRIVATE_PEM.

    A file this user cannot open is no key it holds. A link is followed; anything but a regular file at its end, a
    named pipe among them, is never read, and the file opened must still be a regular file."""
    try:
        if not stat.S_ISREG(path.stat().st_mode) or not os.access(path, os.R_OK):
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return False
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            return False
        return PRIVATE_PEM in handle.read(KEY_HEAD_BYTES)


def _readable(path: Path) -> bool:
    """Whether `path` is a regular file this user can read, a link followed."""
    try:
        return stat.S_ISREG(path.stat().st_mode) and os.access(path, os.R_OK)
    except OSError:
        return False


def readable_keys(scope_path: Path, public_key: Path) -> list[Path]:
    """The key files on this runner that Knight signs with or opens evidence with and this user can read, sorted.

    Checked: every file directly in the scope file's folder, the public key's folder and the Knight home that holds an
    operator private key (PRIVATE_PEM), which finds the private half `knight scope keygen` writes beside the public key
    under any name; the home's file custody key encryption key (keystore.FileCustody.path), which unwraps every
    engagement root kept under file custody and so opens its evidence; and each `raw.key` of the plaintext layout
    before sealing (records.plaintext_raw_keys), which opens that layout's raw replies. A public key, a wrapped root
    and a writer card are no refusal: none signs, and none opens evidence without another key."""
    home = paths.home()
    found: set[Path] = set()
    for folder in {Path(scope_path).parent, Path(public_key).parent, home}:
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        found.update(p for p in entries if _private_pem(p))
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
    and nothing is read. Refused: an event in REFUSED_EVENTS; a payload that is missing, unreadable or not a JSON
    object; a pull request event whose payload holds no pull request; and a fork, a pull request whose head repository
    is not its base repository (`_fork`), or a workflow_run whose head repository is not the repository it runs in.
    Each value read here can only refuse; none adds a target or lets a call through."""
    name = environ.get("GITHUB_EVENT_NAME")
    if name is None:
        return None
    if name in REFUSED_EVENTS:
        return f"the GitHub Actions event is {name}, which runs a fork's code with the base repository's secrets; knight ci never runs under it"
    if not name:
        return "the GitHub Actions event name GITHUB_EVENT_NAME is empty, so knight ci cannot tell where the change came from"
    where = environ.get("GITHUB_EVENT_PATH")
    if not where:
        return f"the GitHub Actions event {name} names no payload file in GITHUB_EVENT_PATH, so knight ci cannot tell a fork from the base repository"
    try:
        payload = json.loads(Path(where).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return f"the GitHub Actions event payload {where} cannot be read as JSON ({exc}), so knight ci cannot tell a fork from the base repository"
    if not isinstance(payload, dict):
        return f"the GitHub Actions event payload {where} is not a JSON object, so knight ci cannot tell a fork from the base repository"
    pr = payload.get("pull_request")
    if pr is None and name.startswith("pull_request"):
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


def notes(path: Path | None) -> report.Notes:
    """The notes file when given, else `NOTES`, checked against the notes schema either way."""
    if path is not None:
        return report.load_notes(path)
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
        raise CiError(f"the calls file {path} cannot be read: {exc}") from exc
    try:
        doc = json.loads(text)
        jobs = doc if isinstance(doc, list) else [doc]
    except ValueError:
        try:
            jobs = [json.loads(line) for line in text.splitlines() if line.strip()]
        except ValueError as exc:
            raise CiError(f"the calls file {path} is neither JSON nor JSON Lines: {exc}") from exc
    if not jobs or not all(isinstance(j, dict) for j in jobs):
        raise CiError(f"the calls file {path} holds no jobs, or an entry that is not an object")
    return jobs


def check(jobs: list[dict[str, Any]], verified_scope: dict[str, Any]) -> list[str]:
    """Why each job may not run under knight ci, one line per job refused; empty when every job may."""
    targets = [t for t in verified_scope.get("targets") or [] if isinstance(t, str)]
    catalog = tools.catalog()
    wrong: list[str] = []
    for n, job in enumerate(jobs, 1):
        extra = sorted(str(k) for k in set(job) - JOB_KEYS)
        if extra:
            wrong.append(f"job {n} carries {', '.join(repr(k) for k in extra)}; a job names only {', '.join(sorted(JOB_KEYS))}, "
                         "and knight ci takes no approval or plan and fills the engagement and run id itself")
            continue
        target = job.get("target")
        if not isinstance(target, str) or target not in targets:
            wrong.append(f"job {n} names target {target!r}; knight ci runs only against the signed scope's targets, as written there")
            continue
        tool, prof, lane = job.get("tool"), job.get("profile"), job.get("lane")
        if not isinstance(tool, str) or tool not in catalog:
            wrong.append(f"job {n} names tool {tool!r}, which the catalog does not list")
            continue
        entry = catalog[tool]
        if prof is not None and not isinstance(prof, str):
            wrong.append(f"job {n} names profile {prof!r}, which is not a catalog profile name")
            continue
        try:
            proj = binding.projection(tool, entry, prof)
        except binding.BindingError as exc:
            wrong.append(f"job {n}: {exc}")
            continue
        if proj["class"] not in CLASSES:
            wrong.append(f"job {n} ({tool}{' ' + prof if prof else ''}) has class {proj['class']}; knight ci runs recon and scan calls, and verify calls only through knight verify")
        elif lane == "osint" or "osint" in proj["lanes"]:
            wrong.append(f"job {n} is an osint lane call; knight ci runs only calls against the scope's targets")
        elif proj["never_auto"] or proj["profile_never_auto"]:
            wrong.append(f"job {n} carries a never-auto effect ({', '.join(proj['never_auto'] + proj['profile_never_auto'])}), which needs a signed approval")
    return wrong


def calls(jobs: list[dict[str, Any]], engagement: str, run_id: str) -> list[dict[str, Any]]:
    """Each job as a call under the verified scope's engagement and the run id."""
    return [{**job, "engagement": engagement, "run_id": run_id} for job in jobs]


def problems(results: list[runner.Result], paused: str | None) -> list[str]:
    """What in a run's results makes knight ci exit 1: a halt, a pause, and every infrastructure failure."""
    out = []
    for r in results:
        what = f"{r.call.get('tool', '?')} {r.call.get('target', '?')}"
        if r.status == "halted":
            out.append(f"{what} was halted")
        elif r.failure_class in failure.INFRASTRUCTURE:
            out.append(f"{what} was {r.status} for {r.failure_class}: {'; '.join(r.reasons)}")
    if paused:
        out.append(f"the run paused: {paused}")
    return out


def highest(doc: dict[str, Any], engagement: str, seq: int) -> str | None:
    """The highest ZAP risk among the document's `fail` results, read from the findings at the head it names."""
    risk = {sarif.fingerprints(f)["primary"]: f["severity"]["risk"] for f in findings.collect(engagement, seq) if f["status"] == "verified"}
    found = []
    for result in doc["runs"][0]["results"]:
        if result.get("kind") != "fail":
            continue
        primary = result["partialFingerprints"][sarif.PRIMARY]
        if risk.get(primary) not in RANK:
            raise CiError(f"a fail result names no verified finding with a known risk at audit chain entry {seq}")
        found.append(risk[primary])
    return max(found, key=RANK.__getitem__, default=None)


def write(path: Path, doc: dict[str, Any]) -> str:
    """Keep the SARIF document `doc` at `path`, owner-only (paths.replace_private), and return the SHA-256 of its bytes.

    The folder is made owner-only when missing; one other users can write is refused, as report.write refuses its copy
    folder, since one of them could swap the file under it. Nothing is appended to the chain."""
    path = Path(path)
    raw = (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    try:
        if path.is_dir():
            raise CiError(f"{path} is a folder; name the SARIF file")
        paths.private_dir(path.parent)
        if paths.shared(path.parent):
            raise CiError(f"the SARIF file's folder {path.parent} is one other users can write "
                          f"(mode {path.parent.stat().st_mode & 0o777:o}); give a folder only you can write")
        paths.replace_private(path, raw)
    except OSError as exc:
        raise CiError(f"cannot write the SARIF file {path}: {exc}") from exc
    return hashlib.sha256(raw).hexdigest()


def new_run_id() -> str:
    return "ci-" + secrets.token_hex(6)


def run(scope_path: Path, public_key: Path, calls_path: Path, sarif_path: Path, *, run_id: str | None = None,
        fail_on: str = DEFAULT_FAIL_ON, notes_path: Path | None = None) -> Outcome:
    """One knight ci run (module docstring). Raises on any refusal before a call, or any error after one."""
    if fail_on not in RANK:
        raise CiError(f"--fail-on {fail_on!r} is not one of {', '.join(FAIL_ON)}")
    run_id = new_run_id() if run_id is None else run_id
    if not paths.safe_id(run_id) or not paths.safe_id(run_id + VERIFY_SUFFIX):
        raise CiError(f"run id {run_id!r} must be 1 to {128 - len(VERIFY_SUFFIX)} letters, digits, dots, dashes or underscores")
    preflight(scope_path, public_key)
    verified = scope.verify(scope_path, public_key)
    engagement = verified.get("engagement")
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise CiError("the verified scope names no engagement")
    note = notes(notes_path)
    jobs = load(calls_path)
    wrong = check(jobs, verified)
    if wrong:
        raise CiError("; ".join(wrong))
    # One prover for the run and the replays, as knight run --calls and knight verify each keep one.
    prover = authorize.Prover(scope_path, public_key=public_key)

    def recheck() -> dict[str, Any]:
        # Each renewal re-reads and re-verifies the scope file from disk, and checks again any owner proof that is due.
        return prover.recheck(scope.verify(scope_path, public_key))

    results = dispatch.execute_many(calls(jobs, engagement, run_id), verified, public_key, recheck=recheck, prover=prover)
    trouble = problems(results, results.paused)
    checked = None
    if not trouble:
        checked = verifier.verify(engagement, run_id + VERIFY_SUFFIX, verified, public_key, recheck=recheck, prover=prover)
        trouble += problems(checked.results, checked.paused)
        trouble += [f"no verdict could be recorded for {o.finding}: {o.reason}" for o in checked.outcomes if o.result == "unrecorded"]
    if audit.halted(engagement):
        trouble.append(f"engagement {engagement} is halted")
    model = report.build(engagement, verified, None, note)
    doc = sarif.document(model, verified)
    sha256 = write(sarif_path, doc)
    top = highest(doc, engagement, model.head["seq"])
    if trouble:
        code = ERROR
    elif top is not None and RANK[top] >= RANK[fail_on]:
        code = REACHED
    else:
        code = CLEAN
    return Outcome(code, engagement, run_id, list(results), checked, trouble, top, dict(model.head), sha256)
