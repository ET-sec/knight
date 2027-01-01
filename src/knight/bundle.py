"""The engagement bundle (decision 0047): one folder a client checks with checker/knight_check.py, with no Knight, no
network and no trust in the operator's machine.

`contents` gathers the bundle in memory and writes nothing. It verifies the scope, reads the audit chain once through
`audit.read_text` and verifies it, refuses a closed engagement, lints the full tier as signed, and holds every file
it keeps to what was checked: the chain bytes are the bytes that verified, the canonical scope is made from the YAML
it keeps, and the report, its signature file and the notes are the ones the chain's own entries name. It returns
each path's bytes and the manifest (`knight.bundle/1`), and refuses any path the format does not hold.

The bundle carries the full tier and the whole chain: every target, address and refusal reason. It is for the client
alone. An export appends nothing to the chain in this version, as the other exports do.
"""
from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from knight import anchor, audit, gate, passkey, paths, ranges, report, scope, signer

SCHEMA = "knight.bundle/1"
MANIFEST = "manifest.json"
MANIFEST_SIG = "manifest.sig.json"
CHECKER = "knight_check.py"
README = "README.txt"
NOTES = "notes.yaml"
OPERATOR_KEY = "public/operator.pub.pem"
SCOPE = "scope/scope.yaml"
SCOPE_SIG = SCOPE + scope.SIGNATURE_SUFFIX
SCOPE_PASSKEY = SCOPE + scope.PASSKEY_SUFFIX
# authorize.COSIGN_SUFFIX; this module imports authorize only for a witness, since it pulls in the network code.
COSIG_SUFFIX = ".cosig"
SCOPE_COSIG = SCOPE + COSIG_SUFFIX
SCOPE_BYTES = "scope/scope.canonical.json"
SIG_SUFFIX = ".sig.json"
# The purpose the operator's statement over a manifest names, so it is never read as another kind (decision 0047, item 4).
STATEMENT_KIND = "knight.bundle.v1"
# The signer kind the statement is signed under (signer.KINDS): its label is what the checker verifies both halves over.
SIGNER_KIND = "bundle"
# The caps the checker holds a bundle to (checker/knight_check.py): a bundle over one is refused here, so the
# exporter never writes a folder the checker cannot read.
MAX_CHAIN = 64 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_FILES = 64
MAX_WITNESS = 64 * 1024
# The client's witness (decision 0047, item 5): its two files, and the namespace it is signed under, which is never
# the scope co-signature's (authorize.COSIGN_NAMESPACE, knight-scope).
WITNESS = "witness"
REQUIRE_WITNESS = "--require-witness"
WITNESS_SIG = "witness/manifest.json.sig"
WITNESS_KEY = "witness/client.pub"
NAMESPACE = "knight-bundle"
SSH_SECONDS = 30
# The one key type the checker verifies a witness of itself (decision 0047, item 9).
ED25519_KEY = "ssh-ed25519"
# How long Knight waits for its own checker: a chain at the checker's cap takes it minutes.
CHECK_SECONDS = 3600
# A report's file name, as the checker reads `report/<name>.md`.
REPORT_NAME = re.compile(r"[A-Za-z0-9_.-]{1,240}\.md")

# The one page a bundle's reader gets. The owner owns its words; this is the draft.
README_TEXT = """\
This folder is an engagement bundle: the record of a security test, as the tester's tool Knight kept it.

Copy this folder to a disk of your own before you check it: a check made straight from a shared or network folder can
be misled by whoever can still change that folder while the check runs.

The checker to run is the one you fetched yourself from the Knight project, not the copy in this folder; the copy is
there for the record. Save your own copy as knight_check.py beside this folder, and from the folder that holds both,
with BUNDLE the name of this folder, run:

    python3 -I knight_check.py BUNDLE

Type the command as it is: the -I keeps the files in this folder from changing how the checker runs. The checker
needs Python 3.8 or later and nothing else: no network, no other program and no package. A check of a very large
record may need about 2 GiB of memory.

The checker says what it checked and what it could not check, and ends with one of two sentences:
"every check this tool can make held", or "N checks did not hold".

What a pass means: the files are the ones the tester's key signed, the audit chain is whole and ends where the
signed manifest says, and the report was signed by the same key and is pinned to that chain. The checker calls the
tester's key the operator key. A pass does not say that the key is the tester's: compare the line under "operator
key fingerprint" that the checker prints with the operator key fingerprint in your engagement letter.

It does not say when the chain was written. With no witness signature of your own in the folder, every signature
in it is the tester's, and whoever holds the tester's key could have written the whole chain again before the
export. A witness is your own signature over this folder's manifest.json: you send it to the tester, and the tester
adds it to their copy and sends that copy back to you. In that copy, run the checker with --require-witness added
before BUNDLE, so a copy whose witness was taken out fails. A witness bounds a rewrite only from the moment you
signed. If the checker cannot check your witness key itself, it says so and prints a command to run by hand; until
that command passes, it ends in "N checks did not hold".

The folder holds every target, address and refusal reason of the engagement. Keep it as you keep the report.
"""


class BundleError(Exception):
    """A bundle cannot be made: the refusal says why, in words a person acts on."""


@dataclass(frozen=True)
class Contents:
    """A bundle in memory: every path but the manifest, its signature and the witness, and the manifest's bytes.

    `verified_scope` and `operator` are what the operator's statement over the manifest is signed under."""

    engagement: str
    files: dict[str, bytes]
    manifest: bytes
    report: str
    entries: int
    head: dict[str, Any]
    operator_key: str
    operator: str
    verified_scope: dict[str, Any]


def layout(engagement: str, report_path: str) -> dict[str, bool]:
    """Every path a manifest may list, and whether every bundle holds it (decision 0047, item 2)."""
    return {
        f"chain/{engagement}.jsonl": True,
        SCOPE: True,
        SCOPE_SIG: True,
        SCOPE_PASSKEY: False,
        SCOPE_COSIG: False,
        SCOPE_BYTES: True,
        report_path: True,
        report_path + SIG_SUFFIX: True,
        NOTES: True,
        OPERATOR_KEY: True,
        CHECKER: True,
        README: True,
    }


def checker_path() -> Path:
    """The repository's own stand-alone checker: the file every bundle gets a copy of, and the only checker Knight runs."""
    return gate.repo_root() / "checker" / CHECKER


def checker_bytes() -> bytes:
    """The stand-alone checker a copy of which goes into every bundle."""
    return _read(checker_path(), "the stand-alone checker", MAX_FILE)


def _read(path: Path, what: str, cap: int) -> bytes:
    """The bytes of a regular file, read once, or BundleError when it is missing, is a link, is no regular file or is
    over `cap`. The file is opened with no link followed and without waiting, so a link planted at a path the bundle
    reads is refused and a pipe or a device never holds the export."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BundleError(f"{what} {path} is a link; give the file itself") from exc
        raise BundleError(f"{what} {path} cannot be read: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise BundleError(f"{what} {path} is not a regular file")
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise BundleError(f"{what} {path} is over {_size(cap)}, which the bundle's checker refuses")
    return data


def _size(cap: int) -> str:
    return f"{cap // (1024 * 1024)} MiB" if cap >= 1024 * 1024 else f"{cap // 1024} KiB"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ssh_fields(blob: bytes, count: int) -> list[bytes] | None:
    """The first `count` strings of an SSH wire blob, each a 4-byte length and its bytes, or None when it holds fewer."""
    fields, at = [], 0
    for _ in range(count):
        if at + 4 > len(blob):
            return None
        size = int.from_bytes(blob[at:at + 4], "big")
        at += 4
        if at + size > len(blob):
            return None
        fields.append(blob[at:at + size])
        at += size
    return fields


def _cosignature(path: Path) -> bytes | None:
    """The scope's co-signature file when there is one, held to the whole layout of an OpenSSH signature made under
    the co-signature's namespace: the magic, version 1, a public key, the namespace knight-scope, an empty reserved
    field, the hash name sha256 or sha512, the signature, and nothing after it. Nothing here can verify it: the
    client's key is published in the DNS. The layout is what keeps any other file put at that path from leaving the
    machine in the bundle; the public key and the signature are the only fields it leaves free."""
    if not os.path.lexists(path):
        return None
    raw = _read(path, "the scope's co-signature", MAX_WITNESS)
    if not _sshsig_shape(raw, b"knight-scope"):
        raise BundleError(f"the scope's co-signature {path} is not an OpenSSH signature under the namespace knight-scope; "
                          "move it away or put the client's signature there")
    return raw


def _sshsig_shape(raw: bytes, namespace: bytes) -> bool:
    """Whether `raw` has the whole layout of an armored OpenSSH signature under `namespace`: the armor lines with only
    base64 between them, the magic, version 1, a public key, the namespace, an empty reserved field, the hash name
    sha256 or sha512, the signature, and nothing after it. The checker refuses a witness of any other layout."""
    try:
        rows = [row.strip() for row in raw.decode("ascii").splitlines() if row.strip()]
        if len(rows) < 3 or rows[0] != "-----BEGIN SSH SIGNATURE-----" or rows[-1] != "-----END SSH SIGNATURE-----":
            return False
        blob = base64.b64decode("".join(rows[1:-1]), validate=True)
    except (UnicodeDecodeError, binascii.Error, ValueError):
        return False
    fields = _ssh_fields(blob[10:], 5) if blob[:6] == b"SSHSIG" and blob[6:10] == (1).to_bytes(4, "big") else None
    return not (fields is None or 10 + sum(4 + len(f) for f in fields) != len(blob) or fields[1] != namespace or fields[2] != b""
                or fields[3] not in (b"sha256", b"sha512"))


def _passkey_file(path: Path, verified: dict[str, Any], canonical: bytes) -> bytes | None:
    """The scope's passkey signature file when the scope's passkey half checked it: the bytes kept are verified again
    here, over the canonical bytes the bundle keeps. A file beside a scope that takes no passkey is left out, since
    nothing verified it."""
    if not os.path.lexists(path):
        return None
    raw = _read(path, "the scope's passkey signature", MAX_FILE)
    try:
        checked = passkey.check_scope(scope.unverified(verified), canonical, json.loads(raw.decode("utf-8")), passkey.settings())
    except (UnicodeDecodeError, ValueError, RecursionError, passkey.PasskeyError) as exc:
        raise BundleError(f"the scope's passkey signature {path} does not verify over the scope the bundle keeps: {exc}") from exc
    return None if checked is None else raw


def _operator_key(pub: Path) -> tuple[signer.PublicPair, bytes, str]:
    """The operator's signer pair, loaded once through scope.py so the root-owned anchor is asked, then the public key
    file the bundle keeps and the pair's fingerprint. The file is the Ed25519 public key's PEM block then the module lattice
    digital signature algorithm (ML-DSA) public key's, ML-DSA-65, as `knight scope keygen` writes it, and the fingerprint
    is the one the anchor pins (`pair-sha256:`)."""
    try:
        pair = scope.public_pair(pub)
    except (OSError, ValueError, scope.ScopeError, anchor.AnchorError) as exc:
        raise BundleError(f"the operator's public key {pub} cannot be used: {exc}") from exc
    pem = b"".join(half.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo) for half in (pair.ed25519, pair.mldsa65))
    return pair, pem, anchor.fingerprint(pair)


def _scope(engagement: str, scope_path: Path, pub: Path, key: signer.PublicPair) -> tuple[dict[str, Any], bytes, bytes, bytes]:
    """The verified scope, the YAML bytes kept, the signature file's bytes and the canonical bytes made from that YAML.

    The scope is verified read only, so the export writes nothing, and a scope whose passkey pin or settings are not
    yet recorded is refused with the command that records them. The canonical bytes are made from the YAML the bundle
    keeps and held to the scope that verified, and the kept signature, the pair's format 2 document, must verify over
    them under the pair `key`."""
    raw = _read(scope_path, "the scope", MAX_FILE)
    signature_file = _read(scope.signature_path(scope_path), "the scope's signature", MAX_FILE)
    try:
        verified = scope.verify(scope_path, pub, read_only=True)
    except (OSError, ValueError, scope.ScopeError, anchor.AnchorError) as exc:
        raise BundleError(f"the scope does not verify, so no bundle is made: {exc}") from exc
    if verified.get("engagement") != engagement:
        raise BundleError(f"the scope is for engagement {verified.get('engagement')!r}, not {engagement!r}")
    try:
        doc = yaml.safe_load(raw.decode("utf-8"))
        kept = scope.canonical_bytes(doc["scope"])
    except (UnicodeDecodeError, yaml.YAMLError, TypeError, KeyError, scope.ScopeError) as exc:
        raise BundleError("the scope file changed while the bundle was made; export again") from exc
    if kept != scope.canonical_bytes(verified):
        raise BundleError("the scope file changed while the bundle was made; export again")
    if len(kept) > MAX_FILE:
        raise BundleError(f"the scope's canonical bytes are over {_size(MAX_FILE)}, which the bundle's checker refuses")
    try:
        document = signer.parse_document(signature_file)
    except signer.SignerError as exc:
        raise BundleError("the scope's signature file changed while the bundle was made; export again") from exc
    try:
        signer.verify("scope", kept, document, key)
    except signer.SignerError as exc:
        raise BundleError("the scope's signature does not verify over the bytes the bundle keeps; export again") from exc
    return verified, raw, signature_file, kept


def _chain(engagement: str) -> tuple[bytes, list[dict[str, Any]]]:
    """The chain's bytes and its entries, read once through audit.read_text and verified, so the bytes kept are the
    bytes that verified. A closed engagement is refused, by its entry or by its marker."""
    try:
        text = audit.read_text(engagement)
    except (OSError, UnicodeDecodeError, audit.AuditError) as exc:
        raise BundleError(f"the audit chain of {engagement} cannot be read: {exc}") from exc
    if text is None:
        raise BundleError(f"engagement {engagement} has no audit chain")
    try:
        entries = audit.verified_entries(text, engagement)
    except audit.AuditError as exc:
        raise BundleError(f"the audit chain of {engagement} does not verify, so no bundle is made: {exc}") from exc
    if not entries:
        raise BundleError(f"the audit chain of {engagement} holds no entry")
    why = "a bundle is exported before close only: it proves the report against the engagement's key, which close destroys"
    shut = audit.closed_entry(entries)
    if shut is not None:
        raise BundleError(f"{audit.closed_refusal(engagement, shut)}; {why}")
    try:
        marked = audit.marker_refusal(engagement)
    except OSError as exc:
        # The marker's folder that cannot be listed is the caller's to handle (audit._there): a refusal, never a traceback.
        raise BundleError(f"the closed marker of {engagement} cannot be looked at, so no bundle is made: {exc}") from exc
    if marked is not None:
        raise BundleError(f"{marked}; {why}")
    data = text.encode("utf-8")
    if len(data) > MAX_CHAIN:
        raise BundleError(f"the audit chain of {engagement} is over {_size(MAX_CHAIN)}, which the bundle's checker refuses")
    return data, entries


def _halt_shown(engagement: str, entries: list[dict[str, Any]], pub: Path, verified: dict[str, Any]) -> None:
    """BundleError when the halt file stands and the chain holds no halt that stands with it (audit.standing).

    A halted engagement exports, and the reader sees the halt by its chain entry. audit.halt writes the halt file first
    and the entry last, so a chain that did not take the entry leaves the file standing with no halt the bundle could
    show: refused until the halt is recorded or lifted. A look that fails reads as a halt."""
    try:
        halt_file = audit.halt_there(engagement)
    except OSError as exc:
        raise BundleError(f"the halt file of {engagement} cannot be looked at, so no bundle is made: {exc}") from exc
    if halt_file and audit.standing(entries, pub, verified_scope=verified) is None:
        raise BundleError(f"the halt file of engagement {engagement} stands, but its audit chain records no halt that a resume has not lifted, "
                          f"so a bundle would not show the halt; run knight halt {engagement} again to record it, then export again")


def _history_covered(engagement: str, entries: list[dict[str, Any]], key: signer.PublicPair) -> None:
    """BundleError naming the first entry signed by the Ed25519 half of the operator's pair alone that no signer_pair
    entry saying history true stands after, and so the bundle's checker fails: such history counts
    for nothing in Knight, and the entry stays in the chain, so a bundle written with it could never
    pass. Refused here, before any file is written. A signer_pair entry that does not hold is refused too: no
    signature in the chain counts then, for the checker as for Knight."""
    try:
        place = audit.pair_place(entries, key, engagement)
    except audit.AuditError as exc:
        raise BundleError(f"no signature in the audit chain of {engagement} counts, since {exc}, so the bundle's checker would refuse it; "
                          "no bundle is made") from exc
    for entry in entries:
        data: dict[str, Any] = entry["data"] if isinstance(entry.get("data"), dict) else {}
        signature = data.get("signature")
        alone = isinstance(signature, str) or isinstance(signature, dict) and type(signature.get("format")) is int and signature.get("format") == 1
        if entry["seq"] >= place and isinstance(data.get("statement"), str) and alone:
            raise BundleError(f"the {entry.get('kind')} entry at audit chain entry {entry['seq']} of engagement {engagement} is signed by the "
                              "Ed25519 half of the operator's pair alone, and no signer_pair entry that says history true stands after it, so "
                              "Knight counts that signature for nothing and the bundle's checker would refuse it; the entry stays in the chain, "
                              "so no bundle of this engagement can pass, and none is made")


# The way out when the notes file holds what no bundle may hand over.
NOTES_AGAIN = "Take it out, then render and sign the report again: the report signs the notes file's hash"


def _report(engagement: str, full: Path, notes: Path, scope_path: Path, pub: Path, entries: list[dict[str, Any]],
            canonical: bytes) -> tuple[bytes, bytes, bytes]:
    """The full tier's bytes, its signature file's and the notes file's, once the report lints as signed and the chain
    the bundle keeps names those same bytes: a report_rendered entry for the full tier, pinned at an entry of this chain,
    with this notes file and this scope, and a report_signed entry whose statement, signature and signer are the signature file's.

    The lint verifies the scope read only, so it writes nothing either, and the report is read again after it: a file
    changed while it was linted is refused."""
    raw = _read(full, "the report", MAX_FILE)
    notes_raw = _read(notes, "the notes file", MAX_FILE)
    try:
        # Asked before the lint, which reads the notes by onekey and would refuse them with no word on the report signed over them.
        if report.repeated_keys(notes_raw):
            raise BundleError(f"{report.hidden_warning(notes_raw, 'the notes file')}. {NOTES_AGAIN}")
        problems = report.lint(full, engagement, pub=pub, scope=scope_path, notes=notes, signed=True, read_only=True)
    except (OSError, ValueError, report.ReportError, scope.ScopeError, anchor.AnchorError) as exc:
        raise BundleError(f"the report {full} cannot be linted, so no bundle is made: {exc}") from exc
    if problems:
        raise BundleError(f"the report {full} does not lint as signed: {problems[0]}; knight report lint --signed lists every problem")
    if _read(full, "the report", MAX_FILE) != raw:
        raise BundleError(f"the report {full} changed while it was linted; export again")
    sig_raw = _read(full.with_name(full.name + SIG_SUFFIX), "the report's signature file", MAX_FILE)
    sha = _sha(raw)
    rendered = [e["data"] for e in entries if e.get("kind") == report.RENDERED and isinstance(e.get("data"), dict) and e["data"].get("sha256") == sha]
    if not rendered:
        raise BundleError(f"the audit chain read for the bundle holds no {report.RENDERED} entry that names {full}; export again")
    if any(d.get("tier") != "full" for d in rendered):
        raise BundleError(f"{full} is the {rendered[0].get('tier')} tier; a bundle carries the full tier")
    pinned = {(e.get("seq"), e.get("hash")) for e in entries}
    for d in rendered:
        at = d.get("at") if isinstance(d.get("at"), dict) else {}
        if (at.get("seq"), at.get("hash")) not in pinned or d.get("notes_sha256") != _sha(notes_raw) or d.get("scope_sha256") != _sha(canonical):
            raise BundleError(f"the files changed while the bundle was made: {full} is not pinned to this chain with this notes file and scope; export again")
    try:
        sig = json.loads(sig_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BundleError("the report's signature file changed while the bundle was made; export again") from exc
    signed = [e["data"] for e in entries if e.get("kind") == report.SIGNED and isinstance(e.get("data"), dict)
              and isinstance(e["data"].get("tiers"), dict) and e["data"]["tiers"].get("full") == sha]
    if not signed:
        raise BundleError(f"the audit chain read for the bundle holds no {report.SIGNED} entry that names {full}; export again")
    # All three keys, the signer too, and the very bytes report.sign writes for them: a signer nothing holds, a key
    # given twice or padding between the keys would leave in a file the operator signs over.
    if not any(isinstance(sig, dict) and sig_raw == _sig_file_bytes(d) for d in signed):
        raise BundleError(f"the report's signature file is not the statement a {report.SIGNED} entry holds; export again")
    return raw, sig_raw, notes_raw


def _sig_file_bytes(entry: dict[str, Any]) -> bytes:
    """The bytes report.sign writes as a tier's signature file for a report_signed entry's data."""
    kept = {"statement": entry.get("statement"), "signature": entry.get("signature"), "signer": entry.get("signer")}
    return (json.dumps(kept, indent=2, sort_keys=True) + "\n").encode()


def _gather(engagement: str, report_path: str, parts: dict[str, bytes | None]) -> dict[str, bytes]:
    """The files of the bundle, by path, leaving out the optional ones that do not exist."""
    return {p: data for p, data in parts.items() if data is not None}


def contents(engagement: str, *, full: Path, notes: Path, scope_path: Path, pub: Path, notice: str = "") -> Contents:
    """The bundle of one engagement in memory, from the full tier at `full`, the notes it was rendered with and the
    signed scope; BundleError when any of it does not hold. Writes nothing. `notice`, when given, is the first
    paragraph of README.txt: `knight demo` says there that its bundle is a demo whose key protects nothing.

    The chain is read and a closed engagement refused first, so no other refusal hides the close; then the operator's
    key is loaded once, the scope verified, the chain's signatures of the Ed25519 half alone held to its signer_pair
    entry (`_history_covered`) and the report linted."""
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise BundleError(f"engagement id {engagement!r} cannot name a file")
    full, notes, scope_path, pub = Path(full), Path(notes), Path(scope_path), Path(pub)
    if REPORT_NAME.fullmatch(full.name) is None:
        raise BundleError(f"the report's file name {full.name!r} is not one a bundle can hold: letters, digits, '_', '.' and '-', ending in .md")
    report_path = f"report/{full.name}"
    chain_raw, entries = _chain(engagement)
    key, pem, fingerprint = _operator_key(pub)
    verified, scope_raw, scope_sig, canonical = _scope(engagement, scope_path, pub, key)
    _halt_shown(engagement, entries, pub, verified)
    _history_covered(engagement, entries, key)
    operator = verified.get("operator")
    if not isinstance(operator, str) or not operator:
        raise BundleError("the scope names no operator to sign the bundle")
    report_raw, report_sig, notes_raw = _report(engagement, full, notes, scope_path, pub, entries, canonical)
    files = _gather(engagement, report_path, {
        f"chain/{engagement}.jsonl": chain_raw,
        SCOPE: scope_raw,
        SCOPE_SIG: scope_sig,
        SCOPE_PASSKEY: _passkey_file(scope.passkey_path(scope_path), verified, canonical),
        SCOPE_COSIG: _cosignature(scope_path.with_name(scope_path.name + COSIG_SUFFIX)),
        SCOPE_BYTES: canonical,
        report_path: report_raw,
        report_path + SIG_SUFFIX: report_sig,
        NOTES: notes_raw,
        OPERATOR_KEY: pem,
        CHECKER: checker_bytes(),
        README: ((notice.strip() + "\n\n" if notice.strip() else "") + README_TEXT).encode("utf-8"),
    })
    allowed = layout(engagement, report_path)
    for path in sorted(files):
        if path not in allowed:
            raise BundleError(f"the bundle format does not hold {path}; nothing is exported")
    for path, needed in allowed.items():
        if needed and path not in files:
            raise BundleError(f"the bundle holds no {path}, which every bundle holds")
    if len(files) > MAX_FILES:
        raise BundleError(f"the bundle holds more than {MAX_FILES} files, which its checker refuses")
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]}
    doc = {"schema": SCHEMA, "engagement": engagement, "entries": len(entries), "head": head, "operator_key": fingerprint,
           "report": report_path, "files": {p: _sha(data) for p, data in sorted(files.items())}}
    manifest = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(manifest) > MAX_MANIFEST:
        raise BundleError(f"the bundle's manifest is over {_size(MAX_MANIFEST)}, which its checker refuses")
    return Contents(engagement, files, manifest, report_path, len(entries), head, fingerprint, operator, verified)


def sign(got: Contents, *, key: Path, pub: Path,
         passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None) -> bytes:
    """The bytes of `manifest.sig.json`: the operator's statement over the manifest, its signature and its signer.

    The statement, canonical JSON, names its purpose (STATEMENT_KIND), the engagement, the head, the manifest's
    SHA-256, the operator and the time. It is signed as a report is (report.sign): the operator's key file, loaded
    through scope.py so the root-owned anchor is asked, and when the scope lists passkey approvers a passkey over the
    same statement, held to the scope's approval_signers by passkey.check_document. Unlike a report's, nothing is
    appended to the chain: the passkey settings are not recorded here, and the scope's read only verify in `contents`
    refused a bundle whose settings were not yet recorded.

    The signature is the pair's format 2 document of kind SIGNER_KIND (signer.sign), checked against the public pair
    before it is kept, as audit.sign_statement checks a chain entry's, and the public pair must be the one the
    manifest names by its fingerprint."""
    said = {
        "kind": STATEMENT_KIND,
        "engagement": got.engagement,
        "head": got.head,
        "manifest_sha256": _sha(got.manifest),
        "operator": got.operator,
        "time": audit._now(),
    }
    statement = json.dumps(said, sort_keys=True, separators=(",", ":")).encode()
    try:
        private = scope.private_pair(Path(key))
        public = scope.public_pair(Path(pub))
    except (OSError, ValueError, TypeError, scope.ScopeError, anchor.AnchorError, signer.SignerError) as exc:
        raise BundleError(f"the operator's key cannot sign the bundle: {exc}") from exc
    if anchor.fingerprint(public) != got.operator_key:
        raise BundleError(f"the public key {pub} is not the operator key the manifest names, {got.operator_key}")
    document = signer.sign(SIGNER_KIND, statement, private)
    try:
        signer.verify(SIGNER_KIND, statement, document, public)
    except signer.SignerError as exc:
        raise BundleError("the private key does not match the operator's public key") from exc
    listed = passkey.approvers(got.verified_scope)
    doc: dict[str, Any] = {"signature": document}
    if listed and passkey_signer is not None:
        try:
            doc["passkey"] = passkey_signer(statement, listed, f"sign the bundle of engagement {got.engagement} at audit chain entry "
                                            f"{got.head['seq']}: the whole chain and the full tier, for the client, as {got.operator}")
        except passkey.PasskeyError as exc:
            raise BundleError(str(exc)) from exc
        except (OSError, ValueError) as exc:
            # The authenticator turns its own errors into PasskeyError; a relay port or a device can still fail otherwise.
            raise BundleError(f"the passkey could not sign the bundle: {exc}") from exc
    try:
        signed_by = passkey.check_document(doc, statement, got.verified_scope, what="to sign a bundle")
    except passkey.PasskeyError as exc:
        raise BundleError(str(exc)) from exc
    # The pair signs the bundle, so check_document's record is the true one as it stands: kind pair with the
    # whole document keyed pair, or a passkey's beside it. It replaces the Ed25519 records.
    try:
        warning = passkey.note_counter(signed_by)
    except OSError as exc:
        raise BundleError(f"the passkey's counter cannot be noted in the Knight home: {exc}") from exc
    if warning:
        signed_by["counter_warning"] = warning
    kept = {"statement": statement.decode(), "signature": document, "signer": signed_by}
    return (json.dumps(kept, indent=2, sort_keys=True) + "\n").encode()


# What the export says on standard error once the folder is written (the bundle plan's pick 5).
DISCLOSURE = ("the bundle in {out} holds the whole audit chain of engagement {engagement}: every target, address and refusal "
              "reason, the reason given for each halt and each hold lifted, the notes and scope files as you wrote them, and the full tier "
              "of the report; a chain begun under an older Knight can also hold the user name of who halted it and address ranges of "
              "others (LIMITATIONS.md); it is for the client alone")
# What export says of the audit chain it carries (a bundle holds no run record): an entry keeps
# the words it was written with, a newer Knight writes a place on the machine as fixed words, but never in a signed
# entry, and every call's start names its Docker daemon's socket, which the halt dials and
# which can sit in a home folder (paths.unplaced, audit.REASON_KEYS).
CHAIN_PLACES = ("the audit chain in the bundle may hold paths of this machine, such as a home folder with its user name: in "
                "reasons written before Knight wrote such places as fixed words, in signed entries, in each call's Docker "
                "daemon socket, and in the evidence key's entry where Time Machine refused to leave a folder out of backups; "
                "read it before the bundle leaves you")
# What export says on standard error, before anything is signed or written, of a bundle that names other engagements.
# With an older Knight a chain could list every other pinned engagement of the home (passkey.note_fresh).
OTHERS = ("warning: this bundle holds the ids of other engagements: {count}, in {places}. The client who gets it can read them, and a "
          "chain cannot be edited and still verify; read those places before the bundle leaves you")
# How many chain entries that warning names, so a chain that names an engagement on every line does not fill the screen.
OTHERS_SHOWN = 5
# The same, of an engagement begun or halted under an older Knight: its chain can hold the administrator's whole list of internal
# ranges, other clients' networks among them, and the user name of who halted it.
OLDER = ("warning: this bundle's audit chain holds what an older Knight wrote: {held}. The client who gets it can read them, and a chain "
         "cannot be edited and still verify; read those entries before the bundle leaves you")


def not_for_the_client(got: Contents) -> str | None:
    """Why the notes file or the scope file of a bundle holds words the tester did not mean to hand over, or None: a
    comment, a key written twice or a merge key, which no report prints, a key of the scope file no signature covers, or a note on a finding the report
    does not list. The operator signed the notes file's hash with the report, so the export cannot take the words out itself. BundleError when
    either file cannot be read for them."""
    try:
        said = report.hidden_warning(got.files[SCOPE], "the scope file")
        said = said or unsigned_warning(got.files[SCOPE])
        if said is not None:
            return f"{said}. Take it out and export again: the signature does not cover it, so it still holds"
        said = (report.hidden_warning(got.files[NOTES], "the notes file")
                or report.unlisted_warning(got.files[got.report], report.notes_of(got.files[NOTES], "the notes file")))
    except report.ReportError as exc:
        raise BundleError(str(exc)) from exc
    return None if said is None else f"{said}. {NOTES_AGAIN}"


def unsigned_warning(raw: bytes) -> str | None:
    """What to say of a scope file that holds a key nobody signed, by the key's name, or None: one beside `scope`, which nothing reads, or
    one under `authorization` that only the harness writes, which scope.unverified drops before it signs or checks."""
    doc = yaml.safe_load(raw)
    held = doc.get("scope") if isinstance(doc, dict) else None
    auth = held.get("authorization") if isinstance(held, dict) else None
    keys = [*(str(key) for key in doc or {} if key != "scope"), *(key for key in scope.HARNESS_FIELDS if isinstance(auth, dict) and key in auth)]
    return (f"the scope file holds words its signature does not cover, under {', '.join(keys)}: a bundle hands the file to the client whole, "
            "so knight bundle export refuses it") if keys else None


def _entries_said(entries: list[str]) -> str:
    """Audit chain entries by their numbers, OTHERS_SHOWN of them at most."""
    more = f" and {len(entries) - OTHERS_SHOWN} more" if len(entries) > OTHERS_SHOWN else ""
    return f"audit chain {'entry' if len(entries) == 1 else 'entries'} {', '.join(entries[:OTHERS_SHOWN])}{more}"


def older_words(got: Contents) -> str | None:
    """OLDER filled in when the bundle's chain holds a list of internal ranges as an older Knight wrote it, with a range
    the scope's own address targets do not meet or the reason such a list was refused for, which quoted it, or a halt that
    names a user of the machine; else None. How many of each and
    in which entries, and never the words themselves. An `internal_ranges` entry of today holds `count` and no range but the
    scope's own (ranges.record); a halt of today names audit.HALTED_BY, and an older one with no name to give says "unknown"."""
    others: set[str] = set()
    users: set[str] = set()
    ranged: list[str] = []
    refused: list[str] = []
    halted: list[str] = []
    for line in got.files[f"chain/{got.engagement}.jsonl"].decode("utf-8").split("\n"):
        entry = json.loads(line) if line.strip() else {}
        data = entry.get("data")
        if not isinstance(data, dict):
            continue
        if entry.get("kind") == ranges.KIND and "count" not in data:
            listed = [text for text in data.get("ranges") or [] if isinstance(text, str)]
            foreign = set(listed) - set(ranges.own(got.verified_scope.get("targets"), listed))
            if foreign:
                others |= foreign
                ranged.append(str(entry["seq"]))
            if data.get("refused"):
                refused.append(str(entry["seq"]))
        elif entry.get("kind") == "halt" and isinstance(data.get("by"), str) and data["by"] not in (audit.HALTED_BY, "unknown"):
            users.add(data["by"])
            halted.append(str(entry["seq"]))
    held = []
    if others:
        held.append(f"{len(others)} internal address range{'' if len(others) == 1 else 's'} this scope's own targets do not meet, in {_entries_said(ranged)}")
    if refused:
        held.append(f"{len(refused)} reason{'' if len(refused) == 1 else 's'} a list was refused for, which can quote its ranges, in {_entries_said(refused)}")
    if users:
        held.append(f"{len(users)} user name{'' if len(users) == 1 else 's'} of who halted it, in {_entries_said(halted)}")
    return OLDER.format(held="; ".join(held)) if held else None


def others_named(got: Contents) -> str | None:
    """OTHERS filled in when the chain, the scope file, the report or the notes of a bundle hold another engagement's id,
    or None. BundleError when the home's other engagements cannot be listed.

    The ids looked for are those of this Knight home, by its audit chains and its passkey pins, and those a
    `passkey_fresh_engagement` entry of an older Knight lists. One is found where it stands as a word of its own, in
    any case, as passkey.pin_key compares ids: `acme` is found in `acme.example` and `acme.jsonl`, never in `acme-2` or in
    this engagement's own `acme.2`, and an id that is an everyday word is found wherever that word stands. The report's
    file name is read too, since it goes out with the bundle."""
    lines = got.files[f"chain/{got.engagement}.jsonl"].decode("utf-8").split("\n")
    try:
        names = {path.name.removesuffix(".jsonl") for path in audit.chain_path(got.engagement).parent.glob("*.jsonl")}
        names |= {str(pin["engagement"]) for pin in passkey.read_pins().values()}
    except (OSError, audit.AuditError, passkey.PasskeyError) as exc:
        raise BundleError(f"the other engagements of this Knight home cannot be listed, so no bundle is held clear of their ids: {exc}") from exc
    for line in lines:
        if '"pinned_elsewhere": [' in line:
            names.update(str(name) for name in json.loads(line)["data"].get("pinned_elsewhere") or [])
    own = passkey.pin_key(got.engagement)
    words = {passkey.pin_key(name): re.compile(rf"(?<![a-z0-9_-]){re.escape(name)}(?![a-z0-9_-])", re.IGNORECASE)
             for name in names if name and passkey.pin_key(name) != own}
    itself = re.compile(rf"(?<![a-z0-9_-])(?<![a-z0-9]\.){re.escape(got.engagement)}(?![a-z0-9_-]|\.[a-z0-9])", re.IGNORECASE)
    found: set[str] = set()

    def named(text: str) -> bool:
        text = itself.sub(" ", text)
        here = {name for name, word in words.items() if word.search(text)}
        found.update(here)
        return bool(here)

    # A chain line is JSON text, so a line break or a curly quote before an id stands there as an escape that ends in a letter
    # or a digit. Each escape is read as a space.
    entries = [str(json.loads(line)["seq"]) for line in lines if named(re.sub(r"\\(?:u[0-9a-fA-F]{4}|.)", " ", line))]
    places = [path for path in (SCOPE, got.report, NOTES) if named(f"{path}\n{got.files[path].decode('utf-8', 'replace')}")]
    if entries:
        places.insert(0, _entries_said(entries))
    return OTHERS.format(count=len(found), places="; ".join(places)) if found else None


def _home_refusal(folder: Path, what: str) -> str | None:
    """Why `folder` cannot take a bundle's files: it lies in the Knight home. Each folder from it up to the root, as
    given and with links followed, is compared with the home as a file (anchor.same_path), as ci.artifact_refusal
    compares a SARIF file's, so a link or a `..` to the home counts as the home."""
    try:
        home = paths.home()
    except anchor.AnchorError as exc:
        return f"the Knight home cannot be found, so {what} {folder} cannot be held apart from it: {exc}"
    given = Path(os.path.abspath(folder))
    try:
        resolved = Path(folder).resolve()
    except (OSError, RuntimeError) as exc:
        # A link loop raises RuntimeError before Python 3.13.
        return f"{what} {folder} cannot be looked at: {exc}"
    for level in {given, *given.parents, resolved, *resolved.parents}:
        if anchor.same_path(level, home):
            return (f"{what} {folder} is inside the Knight home {home}, which holds the sealed store and the audit chain; "
                    "a bundle leaves the machine, so write it to a folder outside the home")
    return None


def _not_mine(folder: Path, what: str) -> str | None:
    """Why an existing folder cannot take a bundle's files: another user owns it, or other users can write it, so one of
    them could swap a file or a folder under it."""
    looked = folder.stat()
    if looked.st_uid != os.geteuid():
        return f"{what} {folder} belongs to another user; give a folder of your own"
    if looked.st_mode & 0o022:
        return f"{what} {folder} is one other users can write (mode {looked.st_mode & 0o777:o}); give a folder only you can write"
    return None


def out_refusal(out: Path) -> str | None:
    """Why no bundle is written at `out`: it lies in the Knight home, it is a link or no folder, it holds a file, or it is
    a folder of another user or one other users can write. `knight bundle export` asks before the key signs anything."""
    out = Path(out)
    why = _home_refusal(out, "the output folder")
    if why is not None:
        return why
    try:
        if out.is_symlink():
            return f"the output path {out} is a link; name a new or empty folder"
        if out.exists() and not out.is_dir():
            return f"the output path {out} is there and is not a folder; name a new or empty folder"
        if out.is_dir():
            if any(out.iterdir()):
                return f"the output folder {out} is not empty; name a new or empty folder"
            return _not_mine(out, "the output folder")
    except OSError as exc:
        return f"the output folder {out} cannot be looked at: {exc.strerror or exc}"
    return None


def write(out: Path, got: Contents, signature_file: bytes) -> list[Path]:
    """Write the bundle into `out`, a new or empty folder outside the Knight home that only its owner can write: the
    folder made owner-only, every folder in it new and owner-only, and every file new and owner-only
    (paths.write_private), the manifest and its signature last. Appends nothing to the chain. The paths written, or
    BundleError before anything is written when `out` is refused."""
    out = Path(out)
    why = out_refusal(out)
    if why is not None:
        raise BundleError(why)
    written: list[Path] = []
    try:
        paths.private_dir(out)
        why = out_refusal(out)
        if why is not None:
            raise BundleError(why)
        out.chmod(0o700)
        for path, data in [*sorted(got.files.items()), (MANIFEST, got.manifest), (MANIFEST_SIG, signature_file)]:
            target = out / path
            if not target.parent.is_dir():
                target.parent.mkdir(mode=0o700)
            paths.write_private(target, data)
            written.append(target)
    except OSError as exc:
        # README.txt sorts first and the chain second: once the chain is written, every target is in the folder.
        held = (", and the folder already holds every target, address and refusal reason of the engagement"
                if out / f"chain/{got.engagement}.jsonl" in written else "")
        raise BundleError(f"cannot write the bundle into {out}: {exc}; {len(written)} files were written{held}: remove the folder "
                          "and export again") from exc
    return written


def _run_checker(out: Path, require_witness: bool) -> tuple[bool, str] | None:
    """None when the repository's own checker (checker_path) passes the folder at `out`; otherwise whether it ran and
    what did not hold, or why it could not run. The folder is named by its whole path, since the run starts in its
    parent folder.

    It runs as a client runs it: its own process, under -I and -S, with nothing but the standard library on its path.
    The copy of the checker in the folder is never started: a folder Knight is given may hold any file under that
    name, and a file started here runs as the operator, beside the operator's key and the Knight home. The checker
    run says when the folder's copy is not the file being run, and holds that copy to the manifest like any file."""
    out = Path(os.path.abspath(out))
    argv = [sys.executable, "-I", "-S", "-B", str(checker_path()), *([REQUIRE_WITNESS] if require_witness else []), str(out)]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=CHECK_SECONDS, check=False, cwd=out.parent, env={"PATH": os.defpath})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return None
    said = [row for row in proc.stdout.decode("ascii", "replace").split("\n") if row.startswith("not held: ")]
    return True, "; ".join(row.removeprefix("not held: ") for row in said[:3]) or f"it exited {proc.returncode}"


def check_written(out: Path) -> None:
    """Run Knight's own checker on the folder just written (`_run_checker`); BundleError, naming what did not hold,
    when it does not pass. The exporter checks the report and the scope, and the checker holds the whole chain besides
    (every signed entry, the longest number), so only its run says the client will see a pass. A chain at the
    checker's cap holds some 166,000 signatures and takes the checker minutes."""
    out = Path(out)
    result = _run_checker(out, False)
    if result is None:
        return
    ran, why = result
    if not ran:
        raise BundleError(f"the bundle in {out} was written, and Knight's checker could not be run on it ({why}): run "
                          f"python3 -I {checker_path()} {out} by hand before you send it")
    raise BundleError(f"the bundle in {out} was written and does not pass the checker: {why}; read what it prints with "
                      f"python3 -I {checker_path()} {out}, fix what it names, remove this folder, which holds every target, "
                      "and export again into a new one")


@dataclass(frozen=True)
class Witnessed:
    """The two witness files written, and the client key's fingerprint as `ssh-keygen -l` prints it."""

    written: list[Path]
    fingerprint: str


def _client_key_line(raw: bytes, path: Path) -> str:
    """The client's one OpenSSH public key line, as its type and its key with the comment left out, once the key
    type filter the scope co-signature uses (authorize.cosign_keys) takes it and it is an ssh-ed25519 key, the one
    type the checker verifies itself: a witness of any other type ends every run of the checker in the not-held
    sentence, so Knight never writes one."""
    # Imported here: authorize pulls in the network code, which nothing else of the bundle needs.
    from knight import authorize

    # A comment is never read, so a byte of it that is not ASCII is no reason to refuse the line.
    lines = [line for line in raw.decode("ascii", "replace").splitlines() if line.strip()]
    if len(lines) != 1:
        raise BundleError(f"the client key file {path} does not hold one OpenSSH public key line")
    usable, refused = authorize.cosign_keys(lines)
    if not usable:
        raise BundleError(f"the client key file {path}: {refused[0] if refused else 'no key Knight takes'}")
    if not usable[0].startswith(ED25519_KEY + " "):
        raise BundleError(f"the client key file {path} holds a {usable[0].split()[0]} key, and the bundle's checker verifies only "
                          f"{ED25519_KEY} witness keys: every run of it would end in the not-held sentence; the client signs with an "
                          f"{ED25519_KEY} key")
    return usable[0]


def _ssh_verify(line: str, signature: bytes, manifest: bytes) -> str | None:
    """None when `ssh-keygen -Y verify` takes `signature` over `manifest` by the key `line` under NAMESPACE, or why not.

    It runs ssh-keygen itself: authorize.ssh_verify fixes its namespace to the co-signature's, and a scope co-signature
    must never count as a witness. The signature is verified from a copy of the bytes that will be kept."""
    # Imported here, as in _client_key_line.
    from knight import authorize

    ssh_keygen = authorize.ssh_keygen_path()
    if ssh_keygen is None:
        return authorize.ssh_keygen_missing()
    try:
        holder = tempfile.TemporaryDirectory()
    except OSError as exc:
        return f"a temporary folder for ssh-keygen cannot be made: {exc}"
    with holder as tmp:
        try:
            allowed = Path(tmp) / "allowed_signers"
            allowed.write_text(f'client namespaces="{NAMESPACE}" {line}\n', encoding="ascii")
            copy = Path(tmp) / "manifest.json.sig"
            copy.write_bytes(signature)
        except OSError as exc:
            return f"a temporary folder for ssh-keygen cannot be made: {exc}"
        try:
            proc = subprocess.run([ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", "client", "-n", NAMESPACE, "-s", str(copy)],
                                  input=manifest, capture_output=True, timeout=SSH_SECONDS, check=False, env=authorize.SSH_KEYGEN_ENV)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"ssh-keygen could not be run: {exc}"
    return None if proc.returncode == 0 else (proc.stderr.decode("utf-8", "replace").strip() or f"ssh-keygen exited {proc.returncode}")


def _operator_ed25519(folder: Path, doc: dict[str, Any]) -> Ed25519PublicKey | None:
    """The Ed25519 half of the signer pair in the bundle's key file, when that file holds the pair the manifest names,
    and None otherwise: a client's OpenSSH key can only ever be that half, never the pair. A key file that does not
    hold the named pair fails the checker that runs before any witness is written."""
    path = folder / OPERATOR_KEY
    if path.is_symlink() or not path.is_file():
        return None
    try:
        pair = scope.read_public_pair(path)
    except (OSError, scope.ScopeError):
        return None
    return pair.ed25519 if anchor.fingerprint(pair) == doc.get("operator_key") else None


def _held_to_this_chain(folder: Path, doc: dict[str, Any]) -> None:
    """BundleError unless the manifest's head is an entry of this machine's verified chain of its engagement: a
    witness is kept beside a bundle this operator exported, never beside one rebuilt elsewhere and sent back."""
    engagement = doc.get("engagement")
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise BundleError(f"{folder} holds no bundle manifest: its {MANIFEST} names no engagement")
    named = doc.get("head")
    head: dict[str, Any] = named if isinstance(named, dict) else {}
    try:
        text = audit.read_text(engagement)
        entries = audit.verified_entries(text, engagement) if text is not None else []
    except (OSError, UnicodeDecodeError, audit.AuditError) as exc:
        raise BundleError(f"the audit chain of {engagement} cannot be read to hold {folder} to it: {exc}") from exc
    if not any(e.get("seq") == head.get("seq") and e.get("hash") == head.get("hash") for e in entries):
        raise BundleError(f"{folder} is not a bundle of this machine's chain of engagement {engagement}: its head, entry "
                          f"{head.get('seq')}, is not an entry of that chain; knight bundle witness is run on the operator's "
                          "own export folder")


def witness(folder: Path, sig: Path, client_key: Path) -> Witnessed:
    """Keep the client's signature over the bundle's `manifest.json` and the client's public key line under `witness/`,
    once ssh-keygen verifies the one over the other under the namespace knight-bundle and Knight's own checker passes
    the folder. A key that is the operator's own is refused, as the checker fails it. BundleError before anything is
    written when any of it does not hold; once the two files are written, the checker runs again with the witness
    required, and a failure then names the witness folder to remove."""
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise BundleError(f"{folder} is not a bundle folder")
    why = _home_refusal(folder, "the bundle folder") or _not_mine(folder, "the bundle folder")
    if why is not None:
        raise BundleError(why)
    manifest_path = folder / MANIFEST
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BundleError(f"{folder} holds no bundle manifest")
    manifest = _read(manifest_path, "the bundle's manifest", MAX_MANIFEST)
    try:
        doc = json.loads(manifest.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        doc = None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise BundleError(f"{folder} holds no bundle manifest: its {MANIFEST} is not a {SCHEMA} manifest")
    _held_to_this_chain(folder, doc)
    there = folder / WITNESS
    try:
        taken = there.is_symlink() or (there.exists() and (not there.is_dir() or any(there.iterdir())))
    except OSError as exc:
        raise BundleError(f"the witness folder of {folder} cannot be looked at: {exc}") from exc
    if taken:
        raise BundleError(f"the bundle {folder} already holds a witness, or a {WITNESS} that is no empty folder; a bundle holds one witness")
    signature = _read(Path(sig), "the client's signature", MAX_WITNESS)
    if not _sshsig_shape(signature, NAMESPACE.encode("ascii")):
        raise BundleError(f"the client's signature {sig} is not an OpenSSH signature under the namespace {NAMESPACE}; no witness was written")
    line = _client_key_line(_read(Path(client_key), "the client's public key", MAX_WITNESS), Path(client_key))
    blob = base64.b64decode(line.split()[1])
    key = serialization.load_ssh_public_key(line.encode("ascii"))
    own = _operator_ed25519(folder, doc)
    if isinstance(key, Ed25519PublicKey) and own is not None and key == own:
        raise BundleError("the witness key is the operator's own key; the client signs the manifest with a key of their own")
    why = _ssh_verify(line, signature, manifest)
    if why is not None:
        raise BundleError(f"the client's signature does not verify over this bundle's {MANIFEST} under the namespace {NAMESPACE}: {why}")
    # A client signature over a manifest proves nothing of a bundle that does not pass: it is checked before the write.
    result = _run_checker(folder, False)
    if result is not None:
        ran, why = result
        if not ran:
            raise BundleError(f"Knight's checker could not be run on the bundle in {folder} ({why}); no witness was written")
        raise BundleError(f"the bundle in {folder} does not pass the checker: {why}; no witness was written")
    written: list[Path] = []
    try:
        if not there.is_dir():
            there.mkdir(mode=0o700)
        for path, data in ((WITNESS_SIG, signature), (WITNESS_KEY, (line + "\n").encode("ascii"))):
            paths.write_private(folder / path, data)
            written.append(folder / path)
    except OSError as exc:
        left = f"; remove {there} before you try again" if written else ""
        raise BundleError(f"cannot write the witness into {folder}: {exc}{left}") from exc
    result = _run_checker(folder, True)
    if result is not None:
        ran, why = result
        if not ran:
            raise BundleError(f"the witness was written into {there}, and Knight's checker could not be run on the bundle with it "
                              f"({why}): run python3 -I {checker_path()} {REQUIRE_WITNESS} {folder} by hand, or remove {there} "
                              "before you try again")
        raise BundleError(f"the witness was written into {there} and the bundle with it does not pass the checker: {why}; "
                          f"remove {there} before you try again")
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return Witnessed(written, fingerprint)
