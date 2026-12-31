"""The binaries, firmware images and samples a reverse engineering call reads: how one enters the engagement.

The signed scope lists each artifact by its SHA-256 (docs/scope.md, Artifacts). `knight artifact add` brings the bytes:
`add` reads the file once, hashes those bytes, refuses a hash the signed scope does not list once, seals those same
bytes into the engagement's evidence store, and only then writes one `artifact_added` entry into the audit chain. A
seal that fails writes no entry. A sealed file of that name already there is kept and not looked at, since `add` holds no
key that opens one: `Added.found` says so, and a reader refuses a file that does not open to the entry's hash
(evidence.open_), so an entry alone never proves what the store holds.

The entry holds the hash, the size, who wrote the artifact as the signed scope says it (`author`), and the hash of that
scope. It holds no file name, no path and none of the scope's own words about the artifact, since the chain stays
readable after the engagement's evidence is destroyed.

`proofs` reads the other way, for `authorize.Prover.attach`: from the verified chain it builds the proof of the artifact
a call names and of every artifact that one was derived from, which is all the gate knows of where the bytes came from.

The bytes are an outsider's. Nothing here parses them, prints them or runs them.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from knight import audit, decision, keystore, profile, records

# The chain entry `add` writes.
ADDED = "artifact_added"
# The chain entry for an artifact a call made from another: its `sha256`, its `author`, and in `parent` the SHA-256 of
# the one it came from. No code writes one yet; the pull request that adds the first writer names it (plan-r3, section 9).
DERIVED = "artifact_derived"
SHA256 = re.compile(r"[0-9a-f]{64}")
# The author whose artifact no standing basis covers (policy/gate.rego artifact_by_model).
MODEL = "model"
# The three words an artifact's author may be, the scope schema's and the gate's (policy/gate.rego artifact_authors).
AUTHORS = ("tester", "tool", MODEL)
# The most bytes of an artifact Knight takes: 64 MiB (mebibytes), the cap of any input member (plan-r3, Q5).
MAX_BYTES = profile.MAX_INPUT_BYTES
# How the file is opened: never through a link, never waiting on a first-in, first-out pipe, never taking a terminal.
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC


class ArtifactError(Exception):
    """An artifact that was not added; its text is the refusal."""


@dataclass(frozen=True)
class Added:
    """What `add` did: the artifact's hash and size, the chain entry that names it, whether that entry was already
    there, in which case nothing was written to the chain, and whether a sealed file of its name was (`found`), in which
    case nothing was sealed and the file there was not looked at."""

    sha256: str
    size: int
    entry: dict[str, Any]
    already: bool
    found: bool


def read_file(path: Path) -> bytes:
    """The bytes of `path`, read once. ArtifactError for a link, a folder, a pipe or any other file that is not a
    regular one, for one over MAX_BYTES, and for one that changed while it was read.

    The type and the size come from the open descriptor, so a file swapped in after the open is never the one judged.
    The size and two timestamps are compared after the read: a writer can put the modification time back, and no caller
    can set the change time.
    """
    try:
        fd = os.open(path, OPEN_FLAGS)
    except OSError as exc:
        # O_NOFOLLOW refuses a symbolic link with ELOOP.
        why = "is not a regular file" if exc.errno == errno.ELOOP else f"cannot be read: {exc.strerror}"
        raise ArtifactError(f"{path} {why}; nothing was kept") from None
    handle = None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ArtifactError(f"{path} is not a regular file; nothing was kept")
        if before.st_size > MAX_BYTES:
            raise ArtifactError(f"{path} is {before.st_size} bytes, larger than the {MAX_BYTES} byte cap; nothing was kept")
        handle = os.fdopen(fd, "rb")
    finally:
        # Until the file object owns the descriptor, every way out closes it here.
        if handle is None:
            os.close(fd)
    with handle:
        try:
            data = handle.read(before.st_size + 1)
            after = os.fstat(handle.fileno())
        except OSError as exc:
            raise ArtifactError(f"{path} cannot be read: {exc.strerror}; nothing was kept") from None
    if len(data) != before.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (before.st_size, before.st_mtime_ns, before.st_ctime_ns):
        raise ArtifactError(f"{path} changed while it was read; nothing was kept")
    return data


def _listed(scope: dict[str, Any], sha256: str) -> dict[str, Any]:
    """The one entry of the signed scope's artifacts block for `sha256`, or ArtifactError."""
    block = scope.get("artifacts")
    rows = [row for row in (block if isinstance(block, list) else []) if isinstance(row, dict) and row.get("sha256") == sha256]
    if len(rows) != 1:
        raise ArtifactError(f"the signed scope lists {'no artifact' if not rows else 'more than one artifact'} with SHA-256 {sha256}, so no call "
                            "could read it; list it once under artifacts, sign the scope again, then add it; nothing was kept")
    return rows[0]


def _same(entry: dict[str, Any], sha256: str, author: Any) -> bool:
    """Whether `entry` already says `author`'s artifact `sha256` was added."""
    data = entry.get("data")
    return entry.get("kind") == ADDED and isinstance(data, dict) and data.get("sha256") == sha256 and data.get("author") == author


def add(path: Path, verified_scope: dict[str, Any]) -> Added:
    """Seal the file at `path` into the evidence store of the engagement `verified_scope` is for, then record it.

    In order: the file is read and hashed; its hash must be one the signed scope lists once; the engagement must be
    open; the engagement's evidence key is asked for (keystore.ensure), as a run asks for it; the bytes are sealed; the
    entry is written, refused under the chain's lock when a close landed in between. An artifact the chain already names
    with the same author is sealed again when its file is gone and gets no second entry, so adding it twice makes no
    plan stale.
    """
    engagement = str(verified_scope.get("engagement"))
    data = read_file(path)
    sha256 = hashlib.sha256(data).hexdigest()
    author = _listed(verified_scope, sha256).get("author")
    try:
        chain = audit.entries(engagement)
        shut = audit.closed_entry(chain)
        if shut is not None:
            raise ArtifactError(f"{audit.closed_refusal(engagement, shut)}; nothing was kept")
        card = keystore.ensure(engagement, scope=verified_scope)
        # A link counts too, whatever it points at: the store writes over no name it finds.
        found = os.path.lexists(records.evidence_path(engagement, card.name_key, sha256))
        # The very bytes hashed above are the ones sealed, unless a file of that name is there already.
        records.store_evidence(engagement, data)
    except (audit.AuditError, UnicodeDecodeError, keystore.KeystoreError, records.RecordError, OSError) as exc:
        raise ArtifactError(f"the artifact could not be sealed, so nothing was recorded: {exc}") from exc
    earlier = next((entry for entry in chain if _same(entry, sha256, author)), None)
    if earlier is not None:
        return Added(sha256, len(data), earlier, already=True, found=found)
    said = {"sha256": sha256, "bytes": len(data), "author": author, "scope_sha256": decision.scope_sha256(verified_scope)}
    try:
        entry = audit.append(engagement, ADDED, said, check=audit.not_closed(engagement))
    except (audit.AuditError, UnicodeDecodeError, OSError) as exc:
        raise ArtifactError(f"the artifact was sealed and could not be recorded, so no call can read it: {exc}") from exc
    return Added(sha256, len(data), entry, already=False, found=found)


SEAL_AGAIN = "if its sealed file is damaged or gone, remove that one file and run knight artifact add on the binary again"


def sealed_bytes(reader: records.Reader, sha256: str, limit: int) -> bytes:
    """The bytes of the artifact `sha256` as `add` sealed them, for the one call the gate allowed on it: opened in memory
    for the engagement `reader` holds, at most `limit` of them, and hashed once more here. ArtifactError otherwise, with
    the way out: `add` leaves a sealed file that is there as it is, so a damaged one is removed first."""
    try:
        data = reader.evidence_bytes({"evidence_sha256": sha256}, "of the call's artifact", limit)
    except records.RecordError as exc:
        raise ArtifactError(f"artifact {sha256} cannot be read from the engagement's evidence, so no tool was started: {exc}; {SEAL_AGAIN}") from exc
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ArtifactError(f"the evidence store gave other bytes than artifact {sha256}, the one the gate judged, so no tool was started; {SEAL_AGAIN}")
    return data


def _joined(earlier: dict[str, Any] | None, proof: dict[str, Any]) -> dict[str, Any]:
    """One artifact's proof from its `earlier` entries and the next, the stricter reading wherever they differ.

    A derived entry wins over an added one, so adding a derived artifact by hand never drops the parent whose limits it
    is held to. Two derived entries that name different parents give a proof with no parent, which
    the gate refuses, since one lineage cannot hold both. An artifact any entry says a model wrote stays a model's.
    """
    if earlier is None:
        return proof
    wins = earlier if earlier["kind"] == "derived" and proof["kind"] == "added" else proof
    joined = {**wins, "author": MODEL if MODEL in (earlier["author"], proof["author"]) else wins["author"]}
    if earlier["kind"] == proof["kind"] == "derived" and earlier["parent"] != proof["parent"]:
        joined["parent"] = None
    return joined


def proofs(engagement: str, sha256: Any) -> dict[str, dict[str, Any]]:
    """The proof of the artifact `sha256` and of each artifact it was derived from, by SHA-256, from the engagement's
    verified chain: `{"kind": "added", "seq": n, "author": a}`, or `{"kind": "derived", "parent": h, "seq": n,
    "author": a}`. Empty when no entry names the artifact.

    An entry's author and parent are handed on as written, a missing one as None, and the gate refuses what it does not
    know. A chain that cannot be read and verified raises what audit.entries raises.
    """
    found: dict[str, dict[str, Any]] = {}
    for entry in audit.entries(engagement):
        kind, data = entry.get("kind"), entry.get("data")
        if kind not in (ADDED, DERIVED) or not isinstance(data, dict):
            continue
        name = data.get("sha256")
        if not isinstance(name, str) or not SHA256.fullmatch(name):
            continue
        proof = {"kind": "added", "seq": entry.get("seq"), "author": data.get("author")}
        if kind == DERIVED:
            proof |= {"kind": "derived", "parent": data.get("parent")}
        found[name] = _joined(found.get(name), proof)
    lineage: dict[str, dict[str, Any]] = {}
    at = sha256
    # Each proof names one parent at most, so the lineage is one line; a loop ends at the first artifact seen before.
    while isinstance(at, str) and at in found and at not in lineage:
        lineage[at] = found[at]
        at = found[at].get("parent")
    return lineage
