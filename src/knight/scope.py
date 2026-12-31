"""Signing and verifying the scope file.

The scope is the one document that says what Knight may touch, so it is
signed by the operator's signer pair, an Ed25519 key and a
module lattice digital signature algorithm (ML-DSA) key, ML-DSA-65
(signer.py). The `.sig` beside it holds the pair's format 2 document, one
line of compact JSON, and verify checks both halves against the public pair.
The signature covers a canonical JSON encoding of the scope, so the YAML can
be reformatted without breaking it but any change to a value does. A `.sig`
Knight wrote before the pair, the Ed25519 half's signature in base64, is
refused with words to sign the scope again: a live scope has no history path.

The policy gate never checks signatures itself. It refuses any scope whose
`authorization.signature_verified` is not true, and only this module sets
that flag, after the signature checks out. A value for the flag written in
the file is always discarded first, so a hand-edited scope cannot claim it.

Once the scope lists passkey approvers, or its engagement has them pinned,
it also needs a passkey assertion over the same canonical bytes, kept in
`<scope>.passkey.json` beside the signature (decision 0013). Verify checks
both, so a forger needs the key file and the person at the authenticator.

Once the root-owned anchor is installed (anchor.py), only an operator key it
pins signs or verifies, here and everywhere else that loads the key.

The owner's proofs under `authorization.domain_proofs` and
`authorization.address_proofs` are treated the same way: the harness writes
them (authorize.py), and the signature never covers them.
"""

from __future__ import annotations

import contextlib
import copy
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Callable, Hashable, Iterable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from knight import addresses, anchor, naming, passkey

# The signer is imported inside the functions that use it, so importing this module loads neither it nor the
# allowance register it reads (tests/test_campaign_ledger.py and tests/test_campaign_supervisor.py pin the loads).
if TYPE_CHECKING:
    from knight import signer

SIGNATURE_SUFFIX = ".sig"
PASSKEY_SUFFIX = ".passkey.json"
# Asks an authenticator to sign: the document's canonical bytes, the credentials allowed, a summary to show.
# Its last argument is what the person is shown: one text, or a list with a text for each line of the page.
PasskeySigner = Callable[[bytes, list[dict[str, Any]], "str | list[str]"], dict[str, Any]]


class ScopeError(Exception):
    """The scope file is missing, malformed or fails its signature check."""


class Unrecorded(ScopeError):
    """A read only verify passed every check, and the scope still needs a write that only a verify which writes makes:
    its engagement's passkey pin, the note that it starts without one, or the passkey settings in force."""


class AnotherScope(ScopeError):
    """A verify given an expected hash read a scope whose signature, schema and blocks check out under another hash,
    refused before anything is written for it: ANOTHER_SCOPE and the two hashes.

    `read` is that scope when its passkey half holds too, checked with nothing written, else None: a run that ends for this
    asks the owner's side about it (credential.RunCredential._asks)."""

    def __init__(self, said: str, read: dict[str, Any] | None = None) -> None:
        super().__init__(said)
        self.read = read


# The foreground command whose verify writes what a read only verify finds missing.
RECORDS = "knight scope verify"
# Why a verify given an expected hash (`--expect-scope`) refuses a scope signed under another; the two hashes follow it.
ANOTHER_SCOPE = "the scope on disk is another than --expect-scope names"
# An accounts entry's sign-in session cookie_name, held to the schema's pattern for the session name and matched in full.
COOKIE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class _NotOneReading(Exception):
    """A scope node that need not read the same under every YAML library release: its line and its kind."""

    def __init__(self, line: int, kind: str) -> None:
        super().__init__(line, kind)
        self.line, self.kind = line, kind


# Where PyYAML ends a line and most editors, and a YAML 1.2 reader, need not: next line, line separator, paragraph separator,
# and a carriage return with no line feed after it. What follows one in a comment is a live line to Knight.
HIDDEN_LINE_END = re.compile("[\\x85\\u2028\\u2029]|\\r(?!\\n)")


class _KeyTwice(Exception):
    """A scope mapping that writes one key twice: the key, and the lines of the first and of the second."""

    def __init__(self, key: object, first: int, second: int) -> None:
        super().__init__(key, first, second)
        self.key, self.first, self.second = key, first, second


# The one text of the file a refusal shows: a doubled key that is a plain name, which holds nothing a terminal acts on.
SHOWN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")


class ScopeReader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing every anchor (&name), alias (*name) and merge key (<<) before a mapping is built,
    the way tools.py CatalogReader refuses them in the catalog: an anchor or an alias at its parser event, a merge key at
    its key node. PyYAML 6.0.4 reverses which mapping of a merge list wins, so a scope that merged
    could be signed afresh and hold other limits with nothing to warn; with none of the three a scope has one reading
    under any PyYAML. A quoted "<<" is a plain text key and stays one. A key written twice in one mapping is refused too:
    PyYAML keeps the last and says nothing, so a person could read one value and sign the other."""

    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        event = self.peek_event()  # type: ignore[no-untyped-call]
        line = event.start_mark.line + 1 if event.start_mark else 0
        if isinstance(event, yaml.AliasEvent):
            raise _NotOneReading(line, "alias (*)")
        if isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent)) and event.anchor is not None:
            raise _NotOneReading(line, "anchor (&)")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        lines: dict[Hashable, int] = {}
        for key_node, _ in node.value:
            line = key_node.start_mark.line + 1
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise _NotOneReading(line, "merge key (<<)")
            # Compared as the mapping below holds it, so a quoted key and a plain one of the same text are one key. A key
            # that is a list or a mapping is refused by the library.
            key = self.construct_object(key_node, deep=deep)
            if isinstance(key, Hashable):
                if key in lines:
                    raise _KeyTwice(key, lines[key], line)
                lines[key] = line
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        return mapping


def load(path: Path) -> dict[str, Any]:
    """Read a scope file and return the mapping under its top-level `scope` key. ScopeReader reads it, so an anchor, an
    alias or a merge key is refused with the line and the kind, and no text of the file, and a key written twice in one
    mapping with both lines and the key, when that is a plain name. A line end most editors do not show and a second
    top-level key are refused too: a person would read a comment where Knight reads a line, or a block Knight never reads."""
    try:
        # As bytes, since text mode turns a lone carriage return into a line feed before it can be seen.
        text = path.read_bytes().decode("utf-8")
        hidden = HIDDEN_LINE_END.search(text)
        if hidden:
            raise ScopeError(f"{path}: line {text.count(chr(10), 0, hidden.start()) + 1} holds a line end most editors do not show "
                             f"(U+{ord(hidden.group()):04X}), so what a person reads as one line, such as a comment, can be two to Knight: "
                             "delete it, or write it as an escape in a quoted text")
        loader = ScopeReader(text.replace("\r\n", "\n"))
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()  # type: ignore[no-untyped-call]
    except _NotOneReading as exc:
        raise ScopeError(f"{path}: line {exc.line} writes a YAML {exc.kind}; a scope must read the same under every YAML "
                         "library release, so Knight reads no scope that writes an anchor, an alias or a merge key") from None
    except _KeyTwice as exc:
        named = f"the key {exc.key}" if isinstance(exc.key, str) and SHOWN_KEY.fullmatch(exc.key) else "a key"
        raise ScopeError(f"{path}: line {exc.second} writes {named} again, which line {exc.first} of the same mapping holds; a YAML "
                         "library keeps the last and says nothing, so the scope a person reads need not be the one they sign. Write it "
                         "once: keep the last to leave a signature as it is, or write the one you mean and sign again") from None
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"cannot read scope {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("scope"), dict):
        raise ScopeError(f"{path} has no top-level `scope` mapping")
    if len(doc) != 1:
        raise ScopeError(f"{path} holds {len(doc) - 1} more top-level key(s) beside `scope`; Knight reads and signs `scope` alone, so "
                         "what stands beside it binds nothing: move it under `scope`, or delete it")
    return doc["scope"]


# Fields only the harness writes: the signature check, the owner's proofs, the administrator's internal ranges, the
# phone callback state read from the audit chain (authorize.py, callback.py) and the proofs of the artifacts a call
# reads, which the harness builds in authorize.Prover.attach from the audit chain (artifact_proofs); attach drops
# any copy it is handed first, as verify drops one a scope file holds.
HARNESS_FIELDS = ("signature_verified", "domain_proofs", "address_proofs", "admin_ranges", "authority_check", "artifact_proofs",
                  "admin_cloud_subjects")


def unverified(scope: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the scope with any claimed verification removed."""
    clean = copy.deepcopy(scope)
    auth = clean.get("authorization")
    if isinstance(auth, dict):
        for field in HARNESS_FIELDS:
            auth.pop(field, None)
    return clean


def canonical_bytes(scope: dict[str, Any]) -> bytes:
    """The exact bytes a signature covers."""
    try:
        return json.dumps(
            unverified(scope), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except TypeError as exc:
        # YAML turns an unquoted timestamp into a date object, which has no
        # single canonical text form, so it cannot be signed.
        raise ScopeError(f"scope holds a value that is not plain text, a number or a list ({exc}); quote timestamps") from exc


def generate_key(private_path: Path, public_path: Path) -> None:
    """Write a new signer pair (signer.generate): the private key file holds the Ed25519 private key then the module
    lattice digital signature algorithm (ML-DSA) private key, ML-DSA-65, each a PKCS8 Privacy-Enhanced Mail (PEM)
    block, and is readable by its owner only from its first byte; the public key file holds the two public keys in the
    same order."""
    from knight import signer

    ed_private, ed_public, ml_private, ml_public = signer.pems(signer.generate())
    private_path.touch(mode=0o600, exist_ok=False)
    private_path.write_bytes(ed_private + ml_private)
    public_path.write_bytes(ed_public + ml_public)


def upgrade_key(private_path: Path, public_path: Path,
                check: Callable[[signer.PublicPair], str | None] | None = None) -> signer.PrivatePair:
    """Make the operator's Ed25519 key the Ed25519 half of a signer pair, beside a new ML-DSA-65 key: the private key
    file, which holds the Ed25519 key alone, and the public key file are both rewritten as pair
    files, each in place by a rename, the private one owner-only from its first byte. History signed before the pair
    then verifies with the pair's own Ed25519 half. Refused for a file that already holds a pair, or anything but one
    Ed25519 private key. The key is read here only to be kept; nothing is signed with it.

    The public file is written first: a run cut between the two renames leaves the old private key
    whole beside a public pair file, and a second run then makes a fresh ML-DSA half and rewrites both.

    With an anchor installed, the kept Ed25519 key's `sha256:` fingerprint must be one the anchor pins, or the upgrade
    is refused before anything is made: a key file swapped before the upgrade does not become the pair
    the owner is then asked to pin.

    `check`, when given, is asked with the new public pair before either file changes; the text it returns refuses
    the upgrade with ScopeError and nothing written. The private pair is returned, so `knight scope keygen --upgrade`
    signs the chain's history true markers with the pair it has just written."""
    from knight import signer

    data = private_path.read_bytes()
    if _PAIR_FILE[_PRIVATE].fullmatch(data):
        raise ScopeError(f"{private_path} already holds a signer pair; there is nothing to upgrade")
    if not _ONE_BLOCK[_PRIVATE].fullmatch(data):
        raise ScopeError(f"{private_path} is not one Ed25519 private key in PEM, the file knight scope keygen wrote before the pair")
    try:
        ed25519 = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ScopeError(f"{private_path} is not an Ed25519 private key: {exc}") from exc
    if not isinstance(ed25519, Ed25519PrivateKey):
        raise ScopeError(f"{private_path} is not an Ed25519 private key")
    try:
        found = anchor.load()
    except anchor.AnchorError as exc:
        raise ScopeError(str(exc)) from exc
    kept = anchor.fingerprint(ed25519.public_key())
    if found is not None and kept not in found.operator_keys:
        raise ScopeError(f"the Ed25519 key in {private_path}, {kept}, is not a key the anchor {found.path} pins; upgrade the key "
                         "the anchor pins, or have the owner pin this one first. The key files are unchanged")
    pair = signer.PrivatePair(ed25519, MLDSA65PrivateKey.generate())
    why = check(pair.public()) if check is not None else None
    if why is not None:
        raise ScopeError(why)
    ed_private, ed_public, ml_private, ml_public = signer.pems(pair)
    _replace(public_path, ed_public + ml_public, private=False)
    _replace(private_path, ed_private + ml_private, private=True)
    return pair


def _replace(path: Path, data: bytes, private: bool) -> None:
    """Write `data` to a new file beside `path` (mode 0600 from its creation when `private`), flush it to disk, and
    rename it over `path`, so a crash leaves the old file or the new one, never half of either."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600 if private else 0o644)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise


# A pair key file, as generate_key writes it: two PEM blocks, the Ed25519 key's then the ML-DSA-65 key's, of the one
# label, base64 lines of at most 64 characters, Unix line ends, and nothing else but blank lines between or after.
_PRIVATE, _PUBLIC = b"PRIVATE KEY", b"PUBLIC KEY"


def _block(label: bytes) -> bytes:
    return b"-----BEGIN " + label + b"-----\n(?:[A-Za-z0-9+/=]{1,64}\n)+-----END " + label + b"-----\n"


_PAIR_FILE = {label: re.compile(b"(" + _block(label) + b")\n*(" + _block(label) + b")\n*") for label in (_PRIVATE, _PUBLIC)}
_ONE_BLOCK = {label: re.compile(_block(label) + b"\n*") for label in (_PRIVATE, _PUBLIC)}


def _pair_blocks(path: Path, data: bytes, label: bytes) -> tuple[bytes, bytes]:
    """The two PEM blocks of a pair key file, or ScopeError: a file holding one key alone is told to upgrade, never
    read as that key."""
    found = _PAIR_FILE[label].fullmatch(data)
    if found is None:
        if _ONE_BLOCK[label].fullmatch(data):
            raise ScopeError(f"{path} holds one key alone, not the signer pair; run knight scope keygen --upgrade with this key")
        raise ScopeError(f"{path} is not a signer pair key file: two PEM blocks, the Ed25519 key then the ML-DSA-65 key, and nothing else")
    return found.group(1), found.group(2)


def read_public_pair(path: Path) -> signer.PublicPair:
    """The pair in the public key file `path`, parsed strictly and not checked against the anchor: for printing or
    pinning its fingerprint (anchor.fingerprint_file) and for telling a key file apart (ci), never for verifying."""
    from knight import signer

    blocks = _pair_blocks(path, path.read_bytes(), _PUBLIC)
    try:
        ed25519, mldsa65 = (serialization.load_pem_public_key(block) for block in blocks)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ScopeError(f"{path} does not hold a readable signer pair public key: {exc}") from exc
    if not isinstance(ed25519, Ed25519PublicKey) or not isinstance(mldsa65, MLDSA65PublicKey):
        raise ScopeError(f"{path} does not hold an Ed25519 public key then an ML-DSA-65 public key")
    try:
        return signer.PublicPair(ed25519, mldsa65)
    except signer.SignerError as exc:
        raise ScopeError(f"{path}: {exc}") from exc


# Every operator key Knight signs or verifies with is loaded whole by one of the two functions below, and each refuses
# a pair the root-owned anchor does not pin (anchor.check_key; tests/test_anchor.py holds the rest of src/knight to
# that). No site signs or verifies with one half alone; bundle.py reads the Ed25519 half of a bundle's key file only to
# refuse the operator's own key as a client's witness key.


def private_pair(path: Path) -> signer.PrivatePair:
    """The operator's signer pair from the private key file `path`, read whole by the strict parser and checked against
    the anchor, or ScopeError (or AnchorError): never one half alone."""
    from knight import signer

    blocks = _pair_blocks(path, path.read_bytes(), _PRIVATE)
    try:
        ed25519, mldsa65 = (serialization.load_pem_private_key(block, password=None) for block in blocks)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise ScopeError(f"{path} does not hold a readable signer pair private key: {exc}") from exc
    if not isinstance(ed25519, Ed25519PrivateKey) or not isinstance(mldsa65, MLDSA65PrivateKey):
        raise ScopeError(f"{path} does not hold an Ed25519 private key then an ML-DSA-65 private key")
    pair = signer.PrivatePair(ed25519, mldsa65)
    try:
        public = pair.public()
    except signer.SignerError as exc:
        raise ScopeError(f"{path}: {exc}") from exc
    anchor.check_key(public)
    return pair


def public_pair(path: Path) -> signer.PublicPair:
    """The operator's public pair from the public key file `path`, read strictly and checked against the anchor."""
    pair = read_public_pair(path)
    anchor.check_key(pair)
    return pair


# A `.sig` as Knight wrote it before the pair: the Ed25519 half's 64-byte signature in base64, one line.
_BEFORE_PAIR = re.compile(r"[A-Za-z0-9+/]{86}==")


def signature_path(scope_path: Path) -> Path:
    return scope_path.with_name(scope_path.name + SIGNATURE_SUFFIX)


def passkey_path(scope_path: Path) -> Path:
    return scope_path.with_name(scope_path.name + PASSKEY_SUFFIX)


# Knight's own words for the fields that take one, as the schema lists them: the summary prints these as they are, and
# any other value in their place as _shown writes it (_word). tests/test_scope.py holds each equal to the schema's list.
AUTONOMY_LEVELS = ("ask", "standing", "autonomous")
NEVER_AUTO = ("privilege_escalation", "credential_use", "persistence", "data_change", "off_plan")
SIGNERS = ("webauthn", "pair", "ed25519")
AUTHORIZATION_MODES = ("letter", "internal", "self_owned")


def _shown(value: Any) -> str:
    """A value the scope wrote, as the signer should read it (passkey.quoted): a whole number as its digits, and text
    always between single quotes with every quote, backslash and character outside printable ASCII escaped, so no text
    can pass for a part of the summary or for more of the part it is in."""
    return passkey.quoted(value)


def _items(value: Any, known: tuple[str, ...] = ()) -> str:
    """A list the scope wrote, each item as _word shows it, joined with commas; any other value that is not empty
    shown whole, and an empty one as no text, after which most callers print their own word for none."""
    if isinstance(value, list):
        return ", ".join(_word(x, known) for x in value)
    return _word(value, known) if value else ""


def _techniques(scope: dict[str, Any]) -> str:
    """The lane/class pairs the client allows, as the signer should read them: letter mode refuses every call without them."""
    if "techniques" not in scope:
        return "not listed"
    value = scope["techniques"]
    return (_items(value) or "none") if isinstance(value, list) else _shown(value)


def _unpaced(scope: dict[str, Any]) -> list[str]:
    """The part that names each browser job the scope could run that is not held to its request rate (BROWSER_UNPACED), or no
    part when its techniques allow none. A list the gate cannot read names them all: that scope runs nothing, and its
    signer is told no less."""
    allowed = scope.get("techniques")
    jobs = [f"{job} (two runs)" if job == TWO_RUNS else job for job, technique in BROWSER_UNPACED.items() if not isinstance(allowed, list) or technique in allowed]
    return [f"not held to any request rate: {', '.join(jobs)}, each {UNPACED_WORDS}"] if jobs else []


def unpaced_words(call: Any) -> str:
    """What a person reads before signing a call to a browser job that keeps no request rate, at the terminal and in the
    passkey's own text (approval.summary, batch.summary), or ""."""
    job = f"{call.get('tool')}.{call.get('profile')}" if isinstance(call, dict) and call.get("lane") == "web" else ""
    if job not in BROWSER_UNPACED:
        return ""
    return f"is not held to any request rate: {UNPACED_WORDS}" + (", and it is two such runs" if job == TWO_RUNS else "")


def _recheck(scope: dict[str, Any]) -> str:
    """The recheck interval the scope signs, or the default when it signs none."""
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    if "recheck_minutes" not in auth:
        # authorize.DEFAULT_RECHECK_MINUTES; scope.py does not import authorize, which pulls in the network code.
        return "5 minutes by default"
    return f"{_shown(auth['recheck_minutes'])} minutes"


def _environments(value: Any) -> str:
    """The environment rows as the signer should read them: the staging targets, then the production ones, in the order written.

    A row with any other environment value gets a group of its own under that value, and a row that is not a mapping
    is left out, so a malformed field shows instead of raising; the schema refuses both before a scope is signed.
    """
    if not isinstance(value, list):
        return _shown(value)
    groups: dict[str, list[str]] = {"staging": [], "production": []}
    for row in value:
        if isinstance(row, dict):
            word = row.get("environment")
            key = word if isinstance(word, str) and word in ("staging", "production") else _shown(word)
            groups.setdefault(key, []).append(_shown(row.get("target")))
    return "; ".join(f"{word}: {', '.join(targets) or 'none'}" for word, targets in groups.items())


# The one request a tool may send for a page the target never named (containers/crawler/crawl.py), said to whoever signs.
CRAWL_STRANGER = "a crawl answered alike throughout asks for one address nobody has, /knight- and twelve random hex characters"
# The browser jobs whose command line takes no request rate, each with the lane/class pair a scope's `techniques` must hold
# for it to run (catalog/tools.yaml browser_profiles), and the most requests one browser run sends (containers/browser/browse.py
# MAX_REQUESTS); tests/test_scope.py holds both. Whoever signs a rate is told which jobs do not keep it.
BROWSER_UNPACED = {"api-map.browser": "web/scan", "playwright.browse": "web/scan", "playwright.variant": "web/exploit",
                   "playwright.workflow": "web/exploit"}
BROWSER_REQUESTS = 512
UNPACED_WORDS = f"up to {BROWSER_REQUESTS} requests in one browser run, as fast as the browser asks"
# The one job whose call is two browser runs: its steps whole, and once more without one of them.
TWO_RUNS = "playwright.variant"
# What summary puts between its parts. separator_problem keeps it out of every value the summary prints.
SEPARATOR = "; "
# The words of an api_definitions entry the summary prints bare, the scope schema's lists (held equal by a test); any
# other value shows through _shown, in quotes.
API_SCHEMES = ("http", "https")
API_METHOD_WORDS = ("read", "write", "destructive")
API_VALUE_WORDS = ("fixed", "examples")
# The fields of an api_definitions entry the summary prints, in its order; the first 12 hex of the hash stand for it.
API_PRINTED = ("id", "target", "scheme", "port", "base_path", "sha256", "methods", "values")
# The scheme word a caldera_servers entry's summary prints bare, the schema's one value, and the fields of an entry
# the summary prints (_caldera_server), for _printed.
CALDERA_SCHEMES = ("https",)
CALDERA_PRINTED = ("id", "target", "port", "scheme", "account")
# What the summary prints of an access_control item (_access_control), and so what _printed reads: every key the
# schema gives the item, and the item must hold each (tests/test_scope_access_control.py holds them equal to the schema's).
ACCESS_PRINTED = ("target", "scheme", "port", "path", "account", "owner_account", "marker")
# An item's path, with its query, as the schema holds it: printable ASCII, no space. Its marker is held to the swap
# profile's own marker shape, accountsource.MARKER, read there and not copied here, so a scope never
# signs an item whose swap the profile refuses before it runs; the schema's pattern is that shape's, as a test holds.
ACCESS_PATH = re.compile(r"/[!-~]{0,2047}")
# A sign-in goes over http only on the lab: an item whose scheme is http names a target under this
# suffix, as scope matching folds it, or the scope is refused. rules/web_2.py LAB_SUFFIX, which
# its planner holds to the same, is frozen with that set; tests/test_scope_access_control.py holds the two equal.
LAB_SUFFIX = ".lab.test"
# The refusals of access_control_problem that name no entry. Neither quotes a value.
ACCESS_NOT_GRAY_BOX = ("access_control lists objects a two-account read may read with the scope's test accounts, and only "
                       "a gray_box scope lists them; set knowledge level gray_box and sign the scope again")
ACCESS_MARKER_SENT = ("an access_control entry's marker is in the text its own read sends (its object's path and query, its "
                      "Host header with its port, the session's name or cookie name, or the tool's fixed headers), so a page "
                      "that echoes the request would hold it; choose a word only the owner's object holds")
# What the summary prints of a test account (_accounts), and of its sign-in step, for _printed.
# Every key the schema gives the row, its sign-in step and the step's session, so a change to any of them shows before
# a touch; tests/test_scope.py holds the three equal to the schema's.
ACCOUNT_PRINTED = ("id", "role", "target", "provider", "credential_ref", "credential_kind", "ssh_user", "lockout_after")
ACCOUNT_SIGNIN_PRINTED = ("kind", "path", "port", "scheme", "username_field", "password_field", "check_path")
ACCOUNT_SESSION_PRINTED = ("kind", "name", "send", "cookie_name")
# The words of the sign-in step and its session the summary prints bare; any other value shows as _shown writes it.
SIGNIN_KINDS = ("json", "form")
SIGNIN_SCHEMES = ("https", "http")
SESSION_KINDS = ("cookie", "bearer")
SESSION_SENDS = ("header", "cookie")
# What the summary prints of each AI endpoint, MCP server, objective and canary row, in its order (_rows), for _printed
# too: every key the schema gives the row, so a change to any of them shows before a touch.
AI_ENDPOINT_PRINTED = ("id", "target", "port", "path", "shape", "scheme", "provider", "account", "provider_risk_accepted")
MCP_SERVER_PRINTED = ("id", "target", "scheme", "port", "path", "transport")
OBJECTIVE_PRINTED = ("id", "text")
CANARY_PRINTED = ("id", "endpoint", "title", "body")
# What the summary prints of each capture sensor and each capture consent, in its order, for
# _printed too: every key the schema gives the row.
CAPTURE_SENSOR_PRINTED = ("name", "host", "daemon_id", "interface", "segments")
CAPTURE_CONSENT_PRINTED = ("segment", "owner_consent_ref", "keep")
# How much of each packet a segment's consent lets a capture call keep, in the words the signer reads. The first
# 128 bytes are a snapshot length, not headers alone: past 54 to 66 bytes of Ethernet, IP and TCP headers they keep 62
# to 74 bytes of each packet's content, which hold short messages whole. A consent with no keep word
# covers the first 128 bytes.
CAPTURE_KEEPS = {
    "first_128_bytes": ("the first 128 bytes of each packet, which keep short messages whole: FTP, POP3 and IMAP logins, "
                        "SMTP AUTH PLAIN, telnet keystrokes and a short Basic header"),
    "full": "whole packets",
}
CAPTURE_KEEP_DEFAULT = "first_128_bytes"
# A sensor's name is the daemon its capture calls run on, so it is never a built-in daemon's name, nor "unnamed", which
# the gate reads for a call that names no daemon or sensor (policy/gate.rego, reserved_daemon_names); the schema's
# patterns, which sign does not run, checked here as well (capture_problem).
RESERVED_SENSOR_NAMES = ("lanes", "knight-net", "knight-re", "unnamed")
SENSOR_NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
# The id a sensor's Docker daemon gives itself, which the run loop compares with the answer of the daemon the sensor's
# context reaches: a context is a name on the operator's machine, and nothing else ties it to the
# machine the scope names. container.DAEMON_ID's shape; tests/test_scope.py holds the two equal.
SENSOR_DAEMON_ID = re.compile(r"[A-Za-z0-9:-]{1,128}")
# An interface is the plain name of one network interface, since dumpcap gives other text meanings of its own: "-" reads
# standard input, a number picks an interface by its place in a list, a path opens a pipe or a socket, and "any" records
# every interface the host has, which no one segment's consent covers. So it starts with a letter and is never "any". Nor is
# it one of the capture library's sources that are no network interface: the host's own firewall logs and queues, its USB
# buses, its Bluetooth radio and its message bus.
SENSOR_INTERFACE = re.compile(r"(?!(?i:any)\Z|nflog|nfqueue|usbmon|bluetooth|dbus-)[A-Za-z][A-Za-z0-9._-]{0,14}")
# The keys the schema gives `limits`, which the summary prints as words; any other key shows as _shown writes it.
# tests/test_scope.py holds the tuple equal to the schema's.
# The osint block's keys, in the order the summary prints them; any other key prints after them, sorted, as _shown
# writes it. tests/test_scope.py holds the tuple equal to the schema's.
OSINT_KEYS = ("subjects", "excluded_buckets", "decoy_buckets", "sources", "may_hear", "third_party_lookups", "personal_data", "keep_raw", "dkim_selectors", "key_max_age_days")
MODEL_POLICIES = ("local_only", "allowlist")
WEB_DAEMONS = ("lanes", "knight-net")
# The top-level fields of a scope the signing summary does not print, each because it grants nothing a call may do:
# asset tiers the planner weighs, what the tester was given, the Joust's alert threshold, the source addresses, and
# white_cell, which the schema marks planned. tests/test_scope.py holds every other field of the schema to be printed,
# so a new field fails that test until the summary prints it or it joins this list. capture_consent
# grants capture calls their segment and keep word, so it is printed.
SUMMARY_LEAVES_OUT = ("assets", "knowledge", "joust", "source_ips", "white_cell")
LIMIT_KEYS = ("model_usd_max", "model_usd_warn", "tokens_max", "model_requests_per_window", "model_calls_max", "wall_clock_max",
              "steps_per_job_max", "no_progress_steps", "requests_per_second_per_target", "bytes_out_per_target_max",
              "concurrent_lanes", "cpu_per_lane", "memory_per_lane", "loop_turns_max", "loop_calls_max", "loop_tool_seconds_max",
              "loop_requests_max", "loop_no_progress_turns")
# The kinds an accounts entry's credential_kind names (the schema's enum); an entry with none holds a password.
CREDENTIAL_KINDS = ("password", "ssh_key", "caldera_key", "cloud_token")
# What the summary says beside a limit that holds less than its name promises, so nobody signs a number for a rule Knight
# does not keep. A limit leaves this table in the commit that enforces it: tests/test_scope.py holds each one
# to what reads it.
LIMIT_NOTES = {"steps_per_job_max": "not enforced yet", "no_progress_steps": "not enforced yet", "bytes_out_per_target_max": "not enforced yet",
               "concurrent_lanes": "not enforced yet", "cpu_per_lane": "not enforced yet", "memory_per_lane": "not enforced yet",
               "wall_clock_max": "model calls only"}
# What the summary says of a sign-in step that writes http: the password is not encrypted on the way.
PLAIN_SIGNIN = "over http, so the account's password crosses the network unencrypted"
# What the summary adds for an http step whose target the gate will refuse (gate.rego's http rule):
# the signer reads it before signing, not after a refused call.
PLAIN_OFF_LAB = ", and Knight refuses this sign-in, since one over http runs only against the practice lab, a target under .lab.test"
# The artifacts block's words, as the schema gives them, and the keys of an entry the summary prints, in its order. An
# entry with no classes_allowed allows ARTIFACT_DEFAULT_CLASSES alone. tests/test_scope.py holds each to the schema.
ARTIFACT_KINDS = ("binary", "firmware", "sample")
ARTIFACT_BASES = ("lab", "self_owned", "client_letter")
ARTIFACT_CLASSES = ("recon", "scan", "analyze", "verify", "exploit", "capture")
ARTIFACT_AUTHORS = ("tester", "tool", "model")
ARTIFACT_DEFAULT_CLASSES = ("analyze",)
ARTIFACT_PRINTED = ("sha256", "name", "kind", "basis", "classes_allowed", "added", "provenance", "author")
# The keys of a cluster_files entry the summary prints, in its order; tests/test_scope_cluster_files.py holds them to the schema.
CLUSTER_PRINTED = ("sha256", "cluster", "owner_consent_ref", "recorded", "system_uid")
# What a token check over http means, in the same plain words: the operator's real token goes as the
# baseline of each live call, and every forged token after it, unencrypted.
PLAIN_TOKEN_CHECK = "over http, so the operator's token crosses the network unencrypted"


def _api_definition(entry: Any) -> str:
    """One api_definitions entry as the signer should read it: its id, target, scheme,
    port, base path, the first 12 hex of its hash and its methods and values words, since the entry is what lets a scan
    send writes and deletes from an outsider's file. An entry that is not a mapping shows as written."""
    if not isinstance(entry, dict):
        return f"api definition {_shown(entry)}"
    sha256 = entry.get("sha256")
    return (f"api definition {_shown(entry.get('id'))} for {_word(entry.get('scheme'), API_SCHEMES)} {_shown(entry.get('target'))} "
            f"port {_shown(entry.get('port'))} base path {_shown(entry.get('base_path'))} "
            f"sha256 {_shown(sha256[:12] if isinstance(sha256, str) else sha256)}, methods {_items(entry.get('methods'), API_METHOD_WORDS)}, "
            f"values {_items(entry.get('values'), API_VALUE_WORDS)}")


def _access_control(entry: Any) -> str:
    """One access_control item as the signer should read it: who reads, whose object, where, and the marker, since the
    item is what lets a plan read one account's object as another. An item that is not a mapping shows as written."""
    if not isinstance(entry, dict):
        return f"access control {_shown(entry)}"
    return (f"access control: {_shown(entry.get('account'))} reads what {_shown(entry.get('owner_account'))} owns at "
            f"{_word(entry.get('scheme'), API_SCHEMES)} {_shown(entry.get('target'))} port {_shown(entry.get('port'))} "
            f"path {_shown(entry.get('path'))}, marker {_shown(entry.get('marker'))}")


def _word(value: Any, known: tuple[str, ...] = ()) -> str:
    """A value in the place of one of Knight's own words, a goal kind or a severity, say, as the signer should read it:
    the word itself when it is one the field knows, and any other value as _shown writes it, text in quotes, so it
    cannot pass for a word or for a later part."""
    return value if isinstance(value, str) and value in known else _shown(value)


def _steer(steer: Any) -> str:
    """A campaign block's steer menus as the signer should read them: each menu by its place, its endpoint id, its
    objectives ids, its strategies, its tries, its reader switch and, when the menu holds one, its notebook switch, as
    written. An id shows as _shown writes it, a strategy of STEER_STRATEGIES as the word itself, a key left out as `not
    set` and a reader left out as `on by default`. A notebook left out shows nothing, so a menu written before the
    notebook reads as it did. A value of another shape shows as written instead of raising, as _campaign
    shows the rest of the block."""
    if not isinstance(steer, list):
        return f"steer {_shown(steer)}"
    if not steer:
        return "steer none"

    def menu(row: Any) -> str:
        if not isinstance(row, dict):
            return _shown(row)

        def listed(key: str, known: tuple[str, ...] = ()) -> str:
            if key not in row:
                return "not set"
            return (_items(row[key], known) or "none") if isinstance(row[key], list) else _shown(row[key])

        def switch(key: str) -> str:
            value = row[key]
            return "on" if value is True else "off" if value is False else _shown(value)

        # The notebook's word only for a menu that holds the key, so an older menu keeps its text word for word.
        notebook = f", notebook {switch('notebook')}" if "notebook" in row else ""
        return (f"endpoint {_shown(row['endpoint']) if 'endpoint' in row else 'not set'}, objectives {listed('objectives')}, "
                f"strategies {listed('strategies', STEER_STRATEGIES)}, tries {_shown(row['tries']) if 'tries' in row else 'not set'}, "
                f"reader {switch('reader') if 'reader' in row else 'on by default'}{notebook}")

    return "steer " + ", ".join(f"menu {n}: {menu(row)}" for n, row in enumerate(steer, 1))


def _campaign(scope: dict[str, Any]) -> str:
    """The campaign block and the five loop limits as the signer should read them: the goal, the verify switch, the
    steer menus of a block that holds them (_steer) and each limit by its key, as written. The no-progress count the
    scope leaves out shows at its default.

    A value of another shape than the block's shows as it is written instead of raising, as _environments shows a
    malformed row: the summary reads and campaign_problem judges, and sign refuses an unsound block before it signs.
    A limit shows as _shown (passkey.quoted) writes it, so the whole number 20 reads `20` and the text "20" reads `'20'`, and a key
    left out reads `not set` with no quotes.
    """
    block = scope["campaign"]
    if isinstance(block, dict):
        goal, verify = block.get("goal"), block.get("verify")
        if isinstance(goal, dict):
            words = f"goal {_word(goal.get('kind'), GOAL_KINDS)}"
            if "severity_at_least" in goal:
                words += f" at {_word(goal['severity_at_least'], GOAL_SEVERITIES)} or above"
        else:
            words = f"goal {_shown(goal)}"
        if "verify" not in block:
            words += ", verify not set"
        else:
            words += f", verify {'yes' if verify is True else 'no' if verify is False else _shown(verify)}"
        # Only a block that holds a menu shows one, so a block without it reads word for word as before.
        if "steer" in block:
            words += f", {_steer(block['steer'])}"
    else:
        words = _shown(block)
    limits = scope.get("limits")
    if not isinstance(limits, dict):
        return f"campaign {words}; loop limits {_shown(limits)}"
    shown = [f"{name} {_shown(limits[name])}" if name in limits else f"{name} not set" for name in LOOP_BUDGETS]
    shown.append(f"{LOOP_NO_PROGRESS} {_shown(limits[LOOP_NO_PROGRESS])}" if LOOP_NO_PROGRESS in limits else f"{LOOP_NO_PROGRESS} {LOOP_NO_PROGRESS_DEFAULT} by default")
    return f"campaign {words}; loop limits {', '.join(shown)}"


def _on_lab(target: Any) -> bool:
    """Whether the gate reads `target` as the practice lab's: a name under .lab.test in its own spelling, lower case with
    one trailing dot removed. It decides words alone; the gate decides the call."""
    return isinstance(target, str) and target.lower().removesuffix(".").endswith(".lab.test")


def _accounts(value: Any) -> str:
    """The test accounts as the signer should read them: each id, role, target and handle, and the sign-in step it takes,
    with its port and its scheme: https when the step names none, and http in plain words (PLAIN_SIGNIN), with the gate's
    refusal beside it when the target is not the practice lab's (PLAIN_OFF_LAB); then the
    fields the user name and the password are posted under, the session the reply gives by its kind and name, and the
    path the check sends it to. Every value the scope wrote shows as _shown writes it, in quotes, and the
    step's and the session's own words bare (SIGNIN_KINDS, SIGNIN_SCHEMES, SESSION_KINDS, SESSION_SENDS).

    An entry that is not a mapping is left out, and a value that is not a list, a sign-in step that is not a mapping or
    a session that is not one shows whole, so a malformed field shows instead of raising; the schema refuses each
    before a scope is signed.
    """
    from knight.accountsource import LOCKOUT_DEFAULT

    if not isinstance(value, list):
        return _shown(value)
    shown = []
    for entry in value:
        if isinstance(entry, dict):
            # A cloud_token names its provider in place of a target; an entry that names both shows both.
            where = [f"on {_shown(entry.get('target'))}"] if "target" in entry or "provider" not in entry else []
            where += [f"for provider {_shown(entry['provider'])}"] if "provider" in entry else []
            line = (f"{_shown(entry.get('id'))} ({_shown(entry.get('role'))}) {' '.join(where)} "
                    f"with handle {_shown(entry.get('credential_ref'))}")
            # The credential's kind, only when the entry names it, so an entry signed before reads as it did (a
            # password); an ssh_key is the emulate lane's.
            if "credential_kind" in entry:
                line += f", credential {_word(entry['credential_kind'], CREDENTIAL_KINDS)}"
            # The login name the key signs in as, which nothing else a person signs shows.
            if "ssh_user" in entry:
                line += f", signs in over SSH as {_shown(entry['ssh_user'])}"
            signin = entry.get("signin")
            if isinstance(signin, dict):
                line += f", signs in by {_word(signin.get('kind'), SIGNIN_KINDS)} POST {_shown(signin.get('path'))} on port {_shown(signin.get('port'))}"
                # A step that names no scheme signs in over https; http is written in the scope, and
                # the signer reads that the password crosses the network unencrypted.
                scheme = signin.get("scheme", "https")
                line += f" {PLAIN_SIGNIN}" if scheme == "http" else f" over {_word(scheme, SIGNIN_SCHEMES)}"
                if scheme == "http" and not _on_lab(entry.get("target")):
                    line += PLAIN_OFF_LAB
                line += (f", user name field {_shown(signin.get('username_field'))}, password field {_shown(signin.get('password_field'))}")
                session = signin.get("session")
                if isinstance(session, dict):
                    line += f", session {_word(session.get('kind'), SESSION_KINDS)} {_shown(session.get('name'))}"
                elif "session" in signin:
                    line += f", session {_shown(session)}"
                line += f", checked at {_shown(signin.get('check_path'))}"
                # A header send, written or left out, adds nothing, so a summary of a scope signed before reads as it did.
                if isinstance(session, dict) and session.get("send", "header") != "header":
                    line += f", the session sent as {_word(session.get('send'), SESSION_SENDS)} {_shown(session.get('cookie_name'))}"
            elif "signin" in entry:
                line += f", signs in by {_shown(signin)}"
            # An entry that signs in and names no lockout says so. These words are shown and never signed: the signature is
            # over canonical_bytes and the client's record over authorize.summary_bytes, and neither holds them.
            if "lockout_after" in entry:
                line += f", locked by the client at {_shown(entry['lockout_after'])} failed sign-ins, and Knight stops one before that"
            elif isinstance(signin, dict):
                line += f", no lockout given, so Knight takes {LOCKOUT_DEFAULT} and stops one before that"
            shown.append(line)
    return ", ".join(shown) or "none"


def _late_blocks_shown(scope: dict[str, Any]) -> list[str]:
    """What the signer reads of the obtain, artifacts, cluster_files and token_checks blocks, each only when the scope holds it."""
    parts = []
    if "obtain" in scope:
        parts.append(_obtain_shown(scope["obtain"]))
    # The artifacts a call may read, each with every field and the classes it allows.
    if "artifacts" in scope:
        parts.append(f"artifacts {_artifacts(scope['artifacts'])}")
    # The recorded cluster files a call may read, every field of each.
    if "cluster_files" in scope:
        parts.append(f"cluster files {_cluster_files(scope['cluster_files'])}")
    # Where a jwt_tool live call sends its tokens and what an authorized reply holds, every field of each.
    if "token_checks" in scope:
        parts.append(f"token checks {_token_checks_shown(scope['token_checks'])}")
    return parts


def _lapses(scope: dict[str, Any], pin: dict[str, Any] | None, chain: Iterable[dict[str, Any]] | None) -> list[str]:
    """One part for each signer this scope takes off, with how many answers on findings the audit chain records of it: each counts by the
    scope in force alone (audit.borne_out), so they lapse with the signature the person is about to give, and somebody has to say them
    again. The signers are the passkeys the pin holds and the scope does not list, and the key file alone when the first passkey takes
    its place. `chain` is None when the audit chain does not read."""
    from knight import audit

    listed = {a.get("credential_id") for a in passkey.approvers(scope)}
    gone = {str(a.get("credential_id")): passkey.shown(a) for a in (pin or {}).get("approvers", []) if a.get("credential_id") not in listed}
    if pin is None and listed and passkey.PAIR not in passkey.approval_signers(scope):
        gone[passkey.PAIR] = "the operator's key file alone"
    if not gone:
        return []
    if chain is None:
        return ["LAPSES: the audit chain does not read, so nothing here says how many answers on findings lapse with this change"]
    given = audit.answers(chain)
    lost = [f"LAPSES: {given[who][0]} yes and {given[who][1]} no on findings by {name}, which count no more under this scope until said again"
            for who, name in gone.items() if who in given and any(given[who][:2])]
    return lost + [f"STAYS: {given[who][2]} older no on findings by {name}, whose statement carries no signer policy: it hides its finding under this scope too"
                   for who, name in gone.items() if who in given and given[who][2]]


def summary(scope: dict[str, Any], pin: dict[str, Any] | None = None, chain: Iterable[dict[str, Any]] | None = ()) -> str:
    """What a person sees before touching an authenticator for a scope: what it covers and every field that grants authority.

    A scope with a `campaign` block shows the loop's goal, its verify switch, its steer menus when it has them and the
    five loop limits, since the block is what lets `knight campaign` start turns with nobody at the terminal; one
    without the block shows no campaign part, and a block without menus shows as it did before menus existed. Each
    api_definitions entry shows as one part (_api_definition), since it is what lets a scan send writes and deletes.
    The exclusions and decoys, the addresses resolved for them, the AI endpoints, the MCP servers, the objectives, the
    canaries, the limits, the osint block, the model policy, the web daemon and halted each show as one part when the
    scope holds the field; the limits part leaves out the five a campaign part
    prints, and SUMMARY_LEAVES_OUT names the fields no part shows. Right behind the limits stands which browser jobs keep
    no request rate (_unpaced), whether the scope signs a rate or not.
    The caldera_servers entries show in one part, each with the test account whose key it takes (_caldera_server).
    A name the osint block lists and an exclusion or a decoy takes out again has a part of its own (outranked).

    With the engagement's pin, the approvers the scope adds and removes are named with a credential ID prefix, so a passkey
    slipped in under a familiar name shows. With the engagement's audit `chain` too, or None for one that does not read, the
    answers on findings that lapse with a removed signer are counted (_lapses).
    """
    window = scope.get("window") if isinstance(scope.get("window"), dict) else {}
    autonomy = scope.get("autonomy") if isinstance(scope.get("autonomy"), dict) else {}
    names = ", ".join(passkey.shown(a) for a in passkey.approvers(scope)) or "none"
    standing = scope.get("standing_approvals") or []

    def granted(a: dict[str, Any]) -> str:
        profile = f"/{_shown(a['profile'])}" if a.get("profile") else ""
        exec_sha256 = _shown(str(a["exec_sha256"])[:12]) if a.get("exec_sha256") else "none"
        expires = _shown(a["expires"]) if a.get("expires") else "none"
        return f"{_shown(a.get('lane'))}/{_shown(a.get('tool'))}{profile} on {_shown(a.get('target'))} exec {exec_sha256} until {expires}"

    parts = [
        f"scope for engagement {_shown(scope.get('engagement'))}, operator {_shown(scope.get('operator'))}",
        f"targets {_items(scope.get('targets')) or 'none'}",
        f"window {_shown(window.get('start'))} to {_shown(window.get('end'))}",
        f"approvers {names}",
        f"approval signers {', '.join(_word(x, SIGNERS) for x in sorted(passkey.approval_signers(scope), key=repr))}",
        f"require attestation {'yes' if scope.get('require_attestation') else 'no'}",
        f"autonomy {_word(autonomy.get('level', 'ask'), AUTONOMY_LEVELS)}, never-auto lifted: {_items(autonomy.get('allow_never_auto'), NEVER_AUTO) or 'none'}",
        f"standing approvals {len(standing)}"
        + (": " + ", ".join(granted(a) for a in standing if isinstance(a, dict)) if standing else ""),
        # The hash binds what runs and, of the inputs, a one-port profile's port and a browser's steps alone, so the signer reads that one entry is many calls.
        *(["each standing approval covers any arguments its profile accepts, but for the port and the steps its hash holds"] if standing else []),
        f"capture {_items(scope.get('capture')) or 'none'}",
        f"techniques {_techniques(scope)}",
        f"recheck {_recheck(scope)}",
        CRAWL_STRANGER,
    ]
    # The sensors that record the capture segments, and the network owner's consent for each segment with what its keep
    # word keeps, each only when the scope holds it.
    if "capture_sensors" in scope:
        parts.append(f"capture sensors {_rows(scope['capture_sensors'], 'name', CAPTURE_SENSOR_PRINTED)}")
    if "capture_consent" in scope:
        parts.append(f"capture consent {_capture_consent(scope['capture_consent'])}")
    # The address families, only when the scope names one, so the signer sees that IPv6 is on. Absent reads [4].
    if "address_families" in scope or "resolved_families" in scope:

        def families(field: str) -> str:
            if field not in scope:
                return "4 by default"
            value = scope[field]
            return ", ".join(_shown(x) for x in value) if isinstance(value, list) else _shown(value)

        parts.append(f"address families {families('address_families')}, resolved families {families('resolved_families')}")
    # Which targets are marked staging and which production, only when the scope marks any. A target with no row is production.
    if "environments" in scope:
        parts.append(f"environments {_environments(scope['environments'])}")
    # The targets whose client accepted a disguised crawl, only when the scope lists the field:
    # the gate runs a disguised call only on a target it names.
    if "disguise_accepted" in scope:
        accepted = scope["disguise_accepted"]
        # A value that is not a list of names accepts nothing at the gate, so the summary never shows it as
        # accepted.
        listed = isinstance(accepted, list) and all(isinstance(x, str) for x in accepted)
        parts.append(f"disguise accepted {_items(accepted) or 'none'}" if listed
                     else "disguise accepted none (the value is not a list of targets, so the gate accepts no target)")
    # The campaign loop's goal and budgets, only when the scope holds the block: without it nothing spends the limits.
    if "campaign" in scope:
        parts.append(_campaign(scope))
    # Each API definition a web API scan may read, one part an entry, only when the scope lists the field.
    if "api_definitions" in scope:
        listed = scope["api_definitions"]
        parts.extend([_api_definition(e) for e in listed] if isinstance(listed, list) else [f"api definitions {_shown(listed)}"])
    # The test accounts and how each signs in, only when the scope lists the field. No field of an entry is a secret.
    if "accounts" in scope:
        parts.append(f"test accounts {_accounts(scope['accounts'])}")
    # Each object a two-account read may read, one part an item, only when the scope lists the field.
    if "access_control" in scope:
        listed = scope["access_control"]
        parts.extend([_access_control(e) for e in listed] if isinstance(listed, list) else [f"access control {_shown(listed)}"])
    # What the scope keeps out of reach; the AI endpoints and MCP servers it opens, with every key of each row; the
    # objectives an attacker model is given; the canary documents a tool plants; and the limits. Each only when the
    # scope holds the field (a dropped exclusion or decoy, a provider's risk accepted or a raised limit
    # was approved unseen).
    for field, words in (("excluded", "excluded"), ("flagged_decoys", "flagged decoys")):
        if field in scope:
            parts.append(f"{words} {_items(scope[field]) or 'none'}")
    # The addresses of the excluded and decoy names, which the gate and the harness refuse as they refuse the names, so
    # a dropped or moved address is a dropped exclusion.
    if "resolved" in scope:
        parts.append(f"resolved {_resolved(scope['resolved'])}")
    for field, words, keys in (("ai_endpoints", "ai endpoints", AI_ENDPOINT_PRINTED), ("mcp_servers", "mcp servers", MCP_SERVER_PRINTED),
                               ("objectives", "objectives", OBJECTIVE_PRINTED), ("canary", "canary", CANARY_PRINTED)):
        if field in scope:
            parts.append(f"{words} {_rows(scope[field], 'id', keys)}")
    if "limits" in scope:
        limits = _limits(scope)
        if limits:
            parts.append(f"limits {limits}")
    parts.extend(_unpaced(scope))
    # The lookup lane's block, whether typed data may go to a hosted model and to which, the daemon web calls run on,
    # and the kill switch the scope starts with, each only when the scope holds it.
    if "osint" in scope:
        parts += [*_osint_shown(scope), *outranked(scope)]
    if "model_policy" in scope or "model_providers" in scope:
        policy = _word(scope["model_policy"], MODEL_POLICIES) if "model_policy" in scope else "local_only by default"
        providers = (_items(scope["model_providers"]) or "none") if "model_providers" in scope else "none"
        parts.append(f"model policy {policy}, hosted providers {providers}")
    if "web_daemon" in scope:
        parts.append(f"web daemon {_word(scope['web_daemon'], WEB_DAEMONS)}")
    if "halted" in scope:
        halted = scope["halted"]
        parts.append(f"halted {'yes' if halted is True else 'no' if halted is False else _shown(halted)}")
    parts += _emulation_shown(scope)
    # The briefs an attacker model may read and the second tier's obtain block, only when the scope holds them, so the
    # signer sees every field of each.
    if "briefs" in scope:
        parts.append(f"briefs {_rows(scope['briefs'], 'id', BRIEF_KEYS)}")
    # The cloud accounts, tenants and organizations the cloud-audit lane may read, each with the one host its read
    # reaches and the test account whose credential reads it.
    if "cloud_subjects" in scope:
        parts.append(f"cloud subjects {_rows(scope['cloud_subjects'], 'id', CLOUD_SUBJECT_KEYS)}")
    parts += _late_blocks_shown(scope)
    # The authority the scope claims, and how the target's owner is to prove it (decision 0014).
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    proof = f"authorization {_word(auth['mode'], AUTHORIZATION_MODES) if auth.get('mode') else 'none'}"
    if auth.get("token"):
        proof += f", owner's record token {_shown(auth.get('token'))}"
    if auth.get("well_known"):
        proof += f", file proof for {_items(auth['well_known'])}"
    attested = [a for a in auth.get("attested") or [] if isinstance(a, dict)]
    if attested:
        proof += ", attested " + ", ".join(f"{_shown(a.get('range'))} ({_shown(a.get('owner'))}{', account ' + _shown(a['cloud_account']) if a.get('cloud_account') else ''})" for a in attested)
    parts.append(proof)
    added, removed = passkey.approver_diff(passkey.approvers(scope), pin, show=passkey.shown)
    if added or removed:
        parts.append(f"APPROVER CHANGE: adds {', '.join(added) or 'none'}; removes {', '.join(removed) or 'none'}")
    parts.extend(passkey.key_changes(passkey.approvers(scope), pin))
    parts.extend(_lapses(scope, pin, chain))
    return SEPARATOR.join(parts)


def _osint_shown(scope: dict[str, Any]) -> list[str]:
    """The lookup lane's block, and what each outside service it lists would hear."""
    from knight import services

    return [f"osint {_osint(scope['osint'])}", *services.summary_parts(scope)]


def _emulation_shown(scope: dict[str, Any]) -> list[str]:
    """The signing summary's parts on emulation: the start state, the hosts and the Caldera servers, each only when the scope holds it."""
    parts: list[str] = []
    # The assumed-breach start state and the hosts an emulate call may run attack code on, only when the scope holds
    # them.
    if "start_state" in scope:
        state = scope["start_state"]
        parts.append(f"start state {_word(state.get('kind'), ('assumed_breach',))}, identities {_items(state.get('identities')) or 'none'}"
                     if isinstance(state, dict) else f"start state {_shown(state)}")
    if "emulation_hosts" in scope:
        hosts = scope["emulation_hosts"]
        parts.append(f"emulation hosts {', '.join(_emulation_host(e) for e in hosts) or 'none'}"
                     if isinstance(hosts, list) else f"emulation hosts {_shown(hosts)}")
    # The Caldera servers caldera-import may read, each with the test account whose key it takes, only when the scope
    # holds the field: an entry is what lets an import reach its target at all, and its port is
    # where the whole-server key is sent.
    if "caldera_servers" in scope:
        servers = scope["caldera_servers"]
        parts.append(f"caldera servers {', '.join(_caldera_server(e) for e in servers) or 'none'}"
                     if isinstance(servers, list) else f"caldera servers {_shown(servers)}")
    return parts


def _resolved(value: Any) -> str:
    """The `resolved` record as the signer should read it: each name, sorted, and the list of its addresses, as _shown
    writes both; a value that is no mapping shown whole, and an empty one as none."""
    if not isinstance(value, dict):
        return _shown(value)
    return ", ".join(f"{_shown(name)} to {_shown(value[name])}" for name in sorted(value, key=repr)) or "none"


def _osint(block: Any) -> str:
    """The osint block as the signer should read it: each key it holds, OSINT_KEYS first in their order and any other
    after them, sorted, each with its value as _shown writes it, so `third_party_lookups 'allowed'` shows; a block that
    is no mapping shown whole, and an empty one as none."""
    if not isinstance(block, dict):
        return _shown(block)
    # may_hear stands in parts of its own, a service each (services.summary_parts).
    keys = [k for k in OSINT_KEYS if k in block and k != "may_hear"] + sorted((k for k in block if k not in OSINT_KEYS), key=repr)
    return ", ".join(f"{_word(k, OSINT_KEYS)} {_shown(block[k])}" for k in keys) or "none"


def outranked(scope: dict[str, Any]) -> list[str]:
    """A line for each domain and host name the osint block lists at or below a name the scope excludes or flags as a decoy, and
    for each bucket it lists whose name or web address stands there, in the scope's order. The entry wins (gate.rego
    osint_subject_in), so every lookup of such a name is refused: the signer and whoever verifies the scope read it here, and
    nobody learns it from the refusal. Folded as the gate folds."""
    block = scope.get("osint")
    subjects = block.get("subjects") if isinstance(block, dict) else None

    def names(owner: Any, field: str) -> list[str]:
        value = owner.get(field) if isinstance(owner, dict) else None
        return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []

    def fold(name: str) -> str:
        return name.lower().removesuffix(".")

    told = [f"osint.subjects.{field} lists {_shown(name)}, which {'is' if fold(name) == fold(entry) else 'stands below'} the {said} {_shown(entry)}: {wins}"
            for field in ("domains", "hostnames") for name in names(subjects, field)
            for against, said, wins in (("excluded", "excluded name", "the exclusion wins, so every lookup of it is refused"),
                                        ("flagged_decoys", "decoy", "the decoy wins, so a lookup of it is refused and stops the osint lane"))
            for entry in names(scope, against) if fold(entry) and f".{fold(name)}".endswith(f".{fold(entry)}")]
    # A bucket is held by its bare name. An entry that is its web address holds nothing (gate.rego osint_bucket), so the signer reads that.
    for listed in names(subjects, "buckets"):
        name = listed.partition("/")[2]
        for owner, against, field, wins in ((block, "excluded_buckets", "osint.excluded_buckets", "the exclusion wins, so every lookup of it is refused"),
                                            (block, "decoy_buckets", "osint.decoy_buckets", "the decoy wins, so a lookup of it is refused and stops the osint lane"),
                                            (scope, "excluded", "excluded", "the exclusion wins, so every lookup of it is refused"),
                                            (scope, "flagged_decoys", "flagged_decoys", "the decoy wins, so a lookup of it is refused and stops the osint lane")):
            for entry in names(owner, against):
                if fold(entry) == name:
                    told.append(f"osint.subjects.buckets lists {_shown(listed)}, whose name stands under {field}: {wins}")
                elif fold(entry).startswith(f"{name}.") and fold(entry).endswith((".amazonaws.com", ".storage.googleapis.com")):
                    told.append(f"osint.subjects.buckets lists {_shown(listed)}, and {field} holds {_shown(entry)}, a web address of a bucket of this name, which takes no bucket out: write its bare name under "
                                f"{'osint.decoy_buckets' if 'decoy' in against else 'osint.excluded_buckets'}")
    return told


def _limits(scope: dict[str, Any]) -> str:
    """The limits as the signer should read them, each key and its value, sorted by key, and beside a limit of LIMIT_NOTES
    what Knight does not hold it to: every key of a scope with no campaign block, and with one only the keys _campaign
    does not print, so no limit shows twice and none is left out.
    A value that is no mapping shows whole, unless _campaign already shows it; a key outside LIMIT_KEYS as _shown
    writes it."""
    limits = scope["limits"]
    if not isinstance(limits, dict):
        return "" if "campaign" in scope else _shown(limits)
    shown = (LOOP_BUDGETS + (LOOP_NO_PROGRESS,)) if "campaign" in scope else ()
    rest = sorted((key for key in limits if key not in shown), key=repr)
    return ", ".join(f"{_word(key, LIMIT_KEYS)} {_shown(limits[key])}" + (f" ({LIMIT_NOTES[key]})" if key in LIMIT_NOTES else "") for key in rest)


def ssh_ed25519_fingerprint(body: Any) -> str | None:
    """The fingerprint ssh-keygen -l prints for an ssh-ed25519 public key's base64 body, SHA256: and the unpadded base64
    of the SHA-256 of the decoded key, or None when the body is not base64 text."""
    if not isinstance(body, str):
        return None
    try:
        blob = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def _emulation_host(entry: Any) -> str:
    """One emulation_hosts entry as the signer should read it: the host, the addresses a name may resolve to, and the
    fingerprint of the host key the session will trust, as ssh-keygen -l prints it, so the signer can hold it to the
    host's own. An entry that is not a mapping shows as written."""
    if not isinstance(entry, dict):
        return _shown(entry)
    at = f" at {_items(entry.get('addresses'))}" if "addresses" in entry else ""
    body = entry.get("ssh_ed25519")
    return f"{_shown(entry.get('host'))}{at} trusting ssh-ed25519 {ssh_ed25519_fingerprint(body) or _shown(body)}"


def _caldera_server(entry: Any) -> str:
    """One caldera_servers entry as the signer should read it: its id, target, port and scheme, and the test account
    whose key it takes. An entry that is not a mapping shows as written."""
    if not isinstance(entry, dict):
        return _shown(entry)
    return (f"{_shown(entry.get('id'))} at {_shown(entry.get('target'))} port {_shown(entry.get('port'))} over "
            f"{_word(entry.get('scheme'), CALDERA_SCHEMES)} with the key of test account {_shown(entry.get('account'))}")


def _token_checks_shown(value: Any) -> str:
    """The token checks as _rows shows them, each that writes scheme http followed by PLAIN_TOKEN_CHECK, as a sign-in
    step's is by PLAIN_SIGNIN."""
    if not isinstance(value, list):
        return _rows(value, "id", TOKEN_CHECK_KEYS)
    shown = [_rows([row], "id", TOKEN_CHECK_KEYS) + (f" {PLAIN_TOKEN_CHECK}" if isinstance(row, dict) and row.get("scheme") == "http" else "")
             for row in value]
    return ", ".join(shown) or "none"


def _rows(value: Any, name: str, keys: tuple[str, ...]) -> str:
    """A list of rows as the signer should read them: each row's `name` value, then each other key it holds, in `keys`
    order, with its value, in parentheses; a value that is no list of rows shown whole, and an empty list as none."""
    if not isinstance(value, list):
        return _shown(value)
    shown = [f"{_shown(row.get(name))} ({', '.join(f'{key} {_shown(row[key])}' for key in keys if key != name and key in row)})"
             if isinstance(row, dict) else _shown(row) for row in value]
    return ", ".join(shown) or "none"


def _artifacts(value: Any) -> str:
    """The artifacts block as the signer should read it: each entry's SHA-256, then its name, kind, basis, classes,
    added day, provenance and author, the classes in brackets and marked `by default` when the entry lists none; a value
    that is no list, or an entry that is no mapping, shown whole, and an empty list as none."""
    if not isinstance(value, list):
        return _shown(value)

    def row(entry: Any) -> str:
        if not isinstance(entry, dict):
            return _shown(entry)
        listed = entry.get("classes_allowed")
        classes = (f"[{', '.join(ARTIFACT_DEFAULT_CLASSES)}] by default" if "classes_allowed" not in entry
                   else f"[{_items(listed, ARTIFACT_CLASSES)}]" if isinstance(listed, list) else _shown(listed))
        return (f"{_shown(entry.get('sha256'))} (name {_shown(entry.get('name'))}, kind {_word(entry.get('kind'), ARTIFACT_KINDS)}, "
                f"basis {_word(entry.get('basis'), ARTIFACT_BASES)}, classes {classes}, added {_shown(entry.get('added'))}, "
                f"provenance {_shown(entry.get('provenance'))}, author {_word(entry.get('author'), ARTIFACT_AUTHORS)})")

    return ", ".join(row(entry) for entry in value) or "none"


def _cluster_files(value: Any) -> str:
    """The cluster_files block as the signer should read it: each file's SHA-256, then its cluster, the owner's consent as the
    operator states it, the day it was recorded and the cluster's own id; a value that is no list, or an entry that is no mapping, shown whole, and an
    empty list as none."""
    if not isinstance(value, list):
        return _shown(value)
    return ", ".join(f"{_shown(e.get('sha256'))} (cluster {_shown(e.get('cluster'))}, consent as the operator states it {_shown(e.get('owner_consent_ref'))}, "
                     f"recorded {_shown(e.get('recorded'))}, system uid {_shown(e.get('system_uid'))})" if isinstance(e, dict) else _shown(e)
                     for e in value) or "none"


def artifact_classes(entry: Any) -> list[str]:
    """The call classes an artifacts entry allows: its classes_allowed, or ARTIFACT_DEFAULT_CLASSES when it lists none.
    A value that is no list, which the schema refuses, allows nothing."""
    if not isinstance(entry, dict) or "classes_allowed" not in entry:
        return list(ARTIFACT_DEFAULT_CLASSES)
    listed = entry["classes_allowed"]
    return [c for c in listed if isinstance(c, str)] if isinstance(listed, list) else []


def _capture_consent(value: Any) -> str:
    """Each capture segment's consent as the signer should read it: the segment, the owner's consent reference, and in
    words what its keep word lets a capture call keep (CAPTURE_KEEPS), the default named when the row has no word; a
    keep word the schema does not know, a row that is no mapping, or a value that is no list, shown whole."""
    if not isinstance(value, list):
        return _shown(value)
    shown = []
    for row in value:
        if not isinstance(row, dict):
            shown.append(_shown(row))
            continue
        keep = row.get("keep", CAPTURE_KEEP_DEFAULT)
        kept = CAPTURE_KEEPS.get(keep) if isinstance(keep, str) else None
        words = (f"keeps {kept}" if kept is not None else f"keep {_shown(keep)}") + ("" if "keep" in row else ", the default")
        shown.append(f"{_shown(row.get('segment'))} (owner consent {_shown(row.get('owner_consent_ref'))}, {words})")
    return ", ".join(shown) or "none"


def _obtain_shown(block: Any) -> str:
    """The obtain block as the signer should read it: the consent hash in full, then each secret and each system."""
    if not isinstance(block, dict):
        return f"obtain {_shown(block)}"
    return (f"obtain consent_sha256 {_shown(block.get('consent_sha256'))}, secrets {_rows(block.get('secrets'), 'label', OBTAIN_SECRET_KEYS)}, "
            f"systems {_rows(block.get('systems'), 'id', OBTAIN_SYSTEM_KEYS)}")


def _printed(scope: dict[str, Any]) -> list[tuple[str, Any]]:
    """Every value of the scope the summary prints, each under the name a refusal gives its field: each item of a list
    it prints item by item and the whole value of one that is no list, the recheck minutes and the two address family
    fields, the campaign block, the limits whenever the scope holds them or the block, and each api_definitions entry's
    printed fields (API_PRINTED), each caldera_servers entry's (CALDERA_PRINTED), and each test account's (ACCOUNT_PRINTED, its
    sign-in step's and a send that is not
    header); each item of excluded and flagged_decoys, and each printed key of each row of ai_endpoints, mcp_servers,
    objectives and canary (AI_ENDPOINT_PRINTED, MCP_SERVER_PRINTED, OBJECTIVE_PRINTED, CANARY_PRINTED), or the whole
    field when it is no list; and five fields whole.
    The names the summary prints from the engagement's pin, of approvers the scope removes or whose key it replaces, are
    not the scope's: they are quoted (passkey.shown) and not read here."""

    def mapping(name: str) -> dict[str, Any]:
        value = scope.get(name)
        return value if isinstance(value, dict) else {}

    def listed(owner: dict[str, Any], name: str) -> list[Any]:
        value = owner.get(name)
        return value if isinstance(value, list) else []

    def items(owner: dict[str, Any], name: str) -> list[Any]:
        # Each item of a list, as the summary prints each; any other value that is not empty whole, as it prints it.
        value = owner.get(name)
        return value if isinstance(value, list) else [value] if value else []

    window, autonomy, auth = mapping("window"), mapping("autonomy"), mapping("authorization")
    found: list[tuple[str, Any]] = [("engagement", scope.get("engagement")), ("operator", scope.get("operator"))]
    for name in ("targets", "capture", "disguise_accepted", "techniques", "approval_signers"):
        found.extend((name, value) for value in items(scope, name))
    for row in listed(scope, "emulation_hosts"):
        found.extend([("emulation_hosts.host", row.get("host")), ("emulation_hosts.ssh_ed25519", row.get("ssh_ed25519"))]
                     + [("emulation_hosts.addresses", value) for value in items(row, "addresses")] if isinstance(row, dict)
                     else [("emulation_hosts", row)])
    if "emulation_hosts" in scope and not isinstance(scope["emulation_hosts"], list):
        found.append(("emulation_hosts", scope["emulation_hosts"]))
    # Each Caldera server's printed fields (CALDERA_PRINTED); an entry or a field that is no list, whole.
    for row in listed(scope, "caldera_servers"):
        found.extend([(f"caldera_servers.{key}", row.get(key)) for key in CALDERA_PRINTED] if isinstance(row, dict)
                     else [("caldera_servers", row)])
    if "caldera_servers" in scope and not isinstance(scope["caldera_servers"], list):
        found.append(("caldera_servers", scope["caldera_servers"]))
    state = mapping("start_state")
    found.extend([("start_state.kind", state.get("kind"))] if state else [("start_state", scope["start_state"])] if "start_state" in scope else [])
    found.extend(("start_state.identities", value) for value in items(state, "identities"))
    found.extend([("window.start", window.get("start")), ("window.end", window.get("end")), ("autonomy.level", autonomy.get("level"))])
    found.extend([("authorization.recheck_minutes", auth.get("recheck_minutes")), ("address_families", scope.get("address_families")),
                  ("resolved_families", scope.get("resolved_families"))])
    found.extend(("autonomy.allow_never_auto", value) for value in items(autonomy, "allow_never_auto"))
    for row in listed(scope, "standing_approvals"):
        if isinstance(row, dict):
            found.extend((f"standing_approvals.{key}", row.get(key)) for key in ("lane", "tool", "profile", "target", "exec_sha256", "expires"))
    for row in listed(scope, "environments"):
        found.extend([("environments.target", row.get("target")), ("environments.environment", row.get("environment"))] if isinstance(row, dict) else [])
    if "environments" in scope and not isinstance(scope["environments"], list):
        found.append(("environments", scope["environments"]))
    # The campaign part prints known words and _shown values of the block, its steer menus included, and the limits;
    # the check reads them too, the whole block's text with every menu in it.
    if "campaign" in scope:
        found.append(("campaign", scope["campaign"]))
    # The limits are printed with a campaign block or without one (_campaign, _limits); keys and values both.
    if "campaign" in scope or "limits" in scope:
        found.append(("limits", scope.get("limits")))
    # The later fields of the summary: each item of the two lists, and each printed key of each row; a field or a
    # row that is no list or no mapping, whole.
    for field in ("excluded", "flagged_decoys"):
        found.extend((field, value) for value in items(scope, field))
    for field, row_keys in (("ai_endpoints", AI_ENDPOINT_PRINTED), ("mcp_servers", MCP_SERVER_PRINTED), ("objectives", OBJECTIVE_PRINTED),
                        ("canary", CANARY_PRINTED), ("capture_sensors", CAPTURE_SENSOR_PRINTED),
                        ("capture_consent", CAPTURE_CONSENT_PRINTED)):
        rows = scope.get(field)
        if isinstance(rows, list):
            for row in rows:
                found.extend([(f"{field}.{key}", row.get(key)) for key in row_keys] if isinstance(row, dict) else [(field, row)])
        elif field in scope:
            # _rows prints a value that is no list whole, keys and all, so the check reads it whole.
            found.append((field, rows))
    # Each API definition's printed fields, its words item by item; an entry or a field that is no list, whole.
    for row in listed(scope, "api_definitions"):
        if not isinstance(row, dict):
            found.append(("api_definitions", row))
            continue
        for key in API_PRINTED:
            found.extend((f"api_definitions.{key}", value) for value in (items(row, key) if key in ("methods", "values") else [row.get(key)]))
    if "api_definitions" in scope and not isinstance(scope["api_definitions"], list):
        found.append(("api_definitions", scope["api_definitions"]))
    # Each test account's printed values, as _accounts prints them: an entry that is no mapping is
    # left out there and here, and a field that is no list prints whole.
    for row in listed(scope, "accounts"):
        if isinstance(row, dict):
            found.extend((f"accounts.{key}", row.get(key)) for key in ACCOUNT_PRINTED)
            signin = row.get("signin")
            if isinstance(signin, dict):
                found.extend((f"accounts.signin.{key}", signin.get(key)) for key in ACCOUNT_SIGNIN_PRINTED)
                session = signin.get("session")
                if isinstance(session, dict):
                    # The send and its cookie name print only when the send is not a header, so only then are they read.
                    shown = ACCOUNT_SESSION_PRINTED if session.get("send", "header") != "header" else ("kind", "name")
                    found.extend((f"accounts.signin.session.{key}", session.get(key)) for key in shown)
                elif "session" in signin:
                    found.append(("accounts.signin.session", session))
            elif "signin" in row:
                found.append(("accounts.signin", signin))
    if "accounts" in scope and not isinstance(scope["accounts"], list):
        found.append(("accounts", scope["accounts"]))
    # Each access_control item's printed fields; an item that is no mapping, or a field that is no list, whole.
    for row in listed(scope, "access_control"):
        found.extend([(f"access_control.{key}", row.get(key)) for key in ACCESS_PRINTED] if isinstance(row, dict) else [("access_control", row)])
    if "access_control" in scope and not isinstance(scope["access_control"], list):
        found.append(("access_control", scope["access_control"]))
    # Five more, each whole, keys and all, as the summary prints them.
    found.extend((field, scope[field]) for field in ("resolved", "osint", "model_policy", "model_providers", "web_daemon", "halted") if field in scope)
    found.extend([("authorization.mode", auth.get("mode")), ("authorization.token", auth.get("token"))])
    found.extend(("authorization.well_known", value) for value in items(auth, "well_known"))
    for row in listed(auth, "attested"):
        if isinstance(row, dict):
            found.extend((f"authorization.attested.{key}", row.get(key)) for key in ("range", "owner", "cloud_account"))
    for row in listed(scope, "approvers"):
        if isinstance(row, dict):
            found.extend([("an approver's name", row.get("name")), ("an approver's credential_id", row.get("credential_id"))])
    # The briefs and the obtain block, each value the summary shows of them (_rows, _obtain_shown), or the whole of one
    # it shows whole.
    obtain = mapping("obtain")
    for field, rows, keys in (("briefs", scope.get("briefs"), BRIEF_KEYS), ("cloud_subjects", scope.get("cloud_subjects"), CLOUD_SUBJECT_KEYS),
                              ("obtain.secrets", obtain.get("secrets"), OBTAIN_SECRET_KEYS),
                              ("obtain.systems", obtain.get("systems"), OBTAIN_SYSTEM_KEYS), ("token_checks", scope.get("token_checks"), TOKEN_CHECK_KEYS)):
        for row in rows if isinstance(rows, list) else [rows] if rows is not None else []:
            found.extend([(f"{field}.{key}", row.get(key)) for key in keys] if isinstance(row, dict) else [(field, row)])
    if "obtain" in scope:
        found.append(("obtain.consent_sha256", obtain.get("consent_sha256")) if obtain else ("obtain", scope["obtain"]))
    # Each artifacts entry's printed fields (_artifacts), each class item by item; an entry or a block that is no list,
    # whole.
    rows = scope.get("artifacts")
    for row in rows if isinstance(rows, list) else [rows] if "artifacts" in scope else []:
        for key in ARTIFACT_PRINTED if isinstance(row, dict) else ():
            found.extend((f"artifacts.{key}", value) for value in (items(row, key) if key == "classes_allowed" else [row.get(key)]))
        found.extend([] if isinstance(row, dict) else [("artifacts", row)])
    # Each cluster_files entry's printed fields (_cluster_files); an entry or a block that is no list, whole.
    files = scope.get("cluster_files")
    for row in files if isinstance(files, list) else [files] if "cluster_files" in scope else []:
        found.extend([(f"cluster_files.{key}", row.get(key)) for key in CLUSTER_PRINTED] if isinstance(row, dict) else [("cluster_files", row)])
    return found


def separator_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope is refused for what it would do to the signing summary, or None.

    The summary prints every value the scope wrote that is not one of Knight's own words or a whole number as _shown
    (passkey.quoted) writes it, text always in single quotes with every quote and character outside printable ASCII
    escaped, so no text of a scope can look like a part of the summary, whatever it uses to separate. This check stays
    beside the quotes: a value the summary prints (_printed) whose text holds SEPARATOR, the two characters the
    summary puts between its parts, is refused, whatever the value's type, since the text of a number's place, a
    list or a mapping key can hold it too. sign refuses such a scope before anything is shown, asked or written. The
    schema refuses the pair in most of these values, but not in all, and a caller of sign may have run no schema check
    at all, so this holds every one of them. The reason names the field and quotes no value.
    """
    held = [name for name, value in _printed(scope) if SEPARATOR in str(value)]
    return (f"{held[0]} holds a semicolon followed by a space, the two characters the signing summary puts between its parts, "
            "so its text could pass for a part of its own; write it another way and sign the scope again") if held else None


def artifacts_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's artifacts block is refused, or None when it has none or the block is sound.

    Refused: an entry whose sha256 an earlier entry holds, named by its place and the hash as json.dumps writes it, and
    an entry whose basis is client_letter. Decision 0014 names the owner's proof for a target and none for an artifact:
    the client's letter covers what Knight may test, and nothing yet shows that the client holds the binary and lets it
    be tested, so that basis waits for its holding proof. Also refused: an entry whose classes_allowed names exploit or
    capture, which the gate refuses on every artifact call, so the signing summary never shows the owner a class no call
    may use. A block or an entry the schema refuses is passed over here.
    """
    entries = scope.get("artifacts")
    seen: set[str] = set()
    for n, entry in enumerate(entries if isinstance(entries, list) else []):
        if not isinstance(entry, dict):
            continue
        sha256 = entry.get("sha256")
        if isinstance(sha256, str) and sha256 in seen:
            return f"artifacts[{n}].sha256 {json.dumps(sha256)} is the SHA-256 of an earlier artifacts entry; list each artifact once"
        if isinstance(sha256, str):
            seen.add(sha256)
        if entry.get("basis") == "client_letter":
            return (f"artifacts[{n}].basis is client_letter, which needs a holding proof that the client holds this artifact "
                    "and lets it be tested, and decision 0014 names no such proof yet; list it under lab or self_owned, "
                    "or leave it out until that proof exists")
        classes = entry.get("classes_allowed")
        gated = next((c for c in ("exploit", "capture") if isinstance(classes, list) and c in classes), None)
        if gated:
            return (f"artifacts[{n}].classes_allowed names {gated}, which the gate refuses on every artifact call, since no "
                    "approval binds an artifact yet; allow recon, scan, analyze or verify alone")
    return None


def canonical_name(name: str) -> str:
    """A name as the gate compares it (gate.rego canonical): lower case, without a last dot."""
    return name.lower().removesuffix(".")


def cluster_files_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's cluster_files block is refused, or None when it has none or the block is sound.

    Refused: a block that lists anything under another mode than self_owned, since nothing yet shows that a client owns the cluster
    a file was recorded from, an entry whose sha256 an earlier entry holds, and one that gives a cluster of an earlier entry, by its
    system_uid, another name, since excluding the one would leave the other open; each named by its place alone. The gate holds a
    call to all three again. A block or an entry the schema refuses is passed over here."""
    entries = scope.get("cluster_files")
    if not isinstance(entries, list) or not entries:
        return None
    auth = scope.get("authorization")
    if not isinstance(auth, dict) or auth.get("mode") != "self_owned":
        return ("cluster_files lists a recorded cluster, and a self_owned scope alone may: no proof exists yet that a client owns the "
                "cluster a file was recorded from; leave the list out of a scope of any other mode")
    seen: set[str] = set()
    names: dict[str, str] = {}
    for n, entry in enumerate(entries, start=1):
        sha256 = entry.get("sha256") if isinstance(entry, dict) else None
        if isinstance(sha256, str) and sha256 in seen:
            return f"cluster_files entry {n} names the SHA-256 of an earlier entry; list each recorded file once"
        if isinstance(sha256, str):
            seen.add(sha256)
        uid, name = (entry.get("system_uid"), entry.get("cluster")) if isinstance(entry, dict) else (None, None)
        if isinstance(uid, str) and isinstance(name, str) and names.setdefault(uid, canonical_name(name)) != canonical_name(name):
            return (f"cluster_files entry {n} gives the cluster of an earlier entry another name, by its system_uid; write one name for one cluster, "
                    "so that excluding it holds for every recording")
    return None


def subjects_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope is refused for naming nothing a call could reach, or None: it must list at least one target or, for
    an engagement on files alone, at least one artifact or one recorded cluster file, in which case its targets may be the empty list. A targets value
    that is no list is passed over here, since the schema names it."""
    targets, files = scope.get("targets"), [scope.get("artifacts"), scope.get("cluster_files")]
    if ("targets" in scope and not isinstance(targets, list)) or targets or any(isinstance(f, list) and f for f in files):
        return None
    return ("the scope lists no target, no artifact and no recorded cluster file, so no call could name anything; list at least one entry "
            "under targets, artifacts or cluster_files")


def _count(n: int) -> str:
    if n == 1:
        return "1 address"
    # A network holds a power of two; past 2^32 the digits stop being readable.
    return f"{n:,} addresses" if n <= 2**32 else f"2^{n.bit_length() - 1} addresses"


def _special(net: addresses.Network) -> bool:
    """Whether a range lies wholly inside the gate's special_ranges, which addresses.NON_GLOBAL_V4 and V6 copy.

    The rows are merged first, so a range spanning two adjacent rows counts.
    For IPv6, everything outside global unicast, 2000::/3, is reserved and so
    special too, as addresses.special_row reads it.
    """
    if net.version == 6 and not net.overlaps(addresses.UNICAST_V6):
        return True
    rows = addresses.NON_GLOBAL_V4 if net.version == 4 else addresses.NON_GLOBAL_V6
    return any(net.subnet_of(row) for row in ipaddress.collapse_addresses(rows))  # type: ignore[arg-type]


def target_lines(scope: dict[str, Any]) -> list[str]:
    """One line per address or range under `targets`, for a person signing with the key file alone (GA-236).

    Each line gives the address count, `public` or `private`, `wider than /16`
    for IPv4 or `wider than /48` for IPv6, and the never-connect rows it sits
    in or holds. Private means wholly inside special-purpose space that is not
    globally routable (`_special`); a range that holds any global address is
    public. An IPv4-mapped range at /96 or narrower is read as the IPv4 network
    it maps, as the gate reads it, and its line says so. A hostname gets no
    line, and targets that are not a list get none. Nothing here touches the
    network or a registry.
    """
    targets = scope.get("targets")
    lines: list[str] = []
    for entry in targets if isinstance(targets, list) else []:
        if not isinstance(entry, str):
            continue
        try:
            net = ipaddress.ip_network(addresses.canonical(entry.lower().rstrip(".")), strict=False)
        except (ValueError, addresses.AddressError):
            continue
        flags = []
        if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(addresses.MAPPED) and net.network_address.ipv4_mapped is not None:
            net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96))
            flags.append(f"read as {net}")
        flags += [_count(net.num_addresses), "private" if _special(net) else "public"]
        widest = 16 if net.version == 4 else 48
        if net.prefixlen < widest:
            flags.append(f"wider than /{widest}")
        rows = addresses.NEVER_V4 if net.version == 4 else addresses.NEVER_V6
        kinds = list(dict.fromkeys(kind for row, kind in rows if net.overlaps(row)))
        if net.num_addresses == 1 and kinds:
            flags.append(f"on the never-connect list ({addresses.never_kind(net.network_address)})")
        elif kinds:
            inside = any(net.subnet_of(row) for row, _ in rows)  # type: ignore[arg-type]
            flags.append(("on the never-connect list" if inside else "holds addresses on the never-connect list") + f" ({', '.join(kinds)})")
        lines.append(f"target {entry}: {', '.join(flags)}")
    return lines


def sign_problem(doc: dict[str, Any]) -> str | None:
    """Why a scope is not signed, or None: the one list of what sign and the sign command's first look (cli._sign_checked) both ask,
    so neither can lack a check the other has. After canonical_bytes, so a reason's values are plain JSON."""
    from knight import services

    return (time_problem(doc) or ai_endpoint_problem(doc) or mcp_server_problem(doc) or api_definition_problem(doc) or account_problem(doc)
            or access_control_problem(doc) or emulate_problem(doc) or caldera_server_problem(doc)
            or campaign_problem(doc) or brief_problem(doc) or obtain_problem(doc) or token_check_problem(doc)
            or cloud_subject_problem(doc) or cloud_subject_unlisted(doc) or artifacts_problem(doc)
            or cluster_files_problem(doc)
            or subjects_problem(doc) or separator_problem(doc) or capture_problem(doc) or tripwire_problem(doc)
            or services.may_hear_problem(doc))


def sign(scope_path: Path, private_key_path: Path, passkey_signer: PasskeySigner | None = None, change_approvers: bool = False) -> Path:
    """Sign the scope and write the detached signature next to it, with a passkey assertion when it needs one.

    A scope whose engagement has pinned approvers is signed by one of them,
    and the pin then records this scope as the latest. A change to the
    approver list also needs `change_approvers`, the operator saying so on
    purpose; the pin then moves to the new list, or is dropped when the list
    is empty.

    A scope with two ai_endpoints entries for one host, or an entry whose
    target names no one host (ai_endpoint_problem), is refused before
    anything is signed, asked or written, as verify refuses it. So is one
    with a time Knight cannot read (time_problem), one
    whose campaign block is unsound (campaign_problem), one with an unsound
    brief (brief_problem) or obtain block (obtain_problem), one with a repeated or client_letter artifact
    (artifacts_problem), one that lists no target, no artifact and no recorded cluster file (subjects_problem), one whose capture sensors or
    capture consent are unsound (capture_problem), one whose text could pass for a part of the
    summary its signer reads (separator_problem), and one that lets a service hear the client's name whose row the signer
    cannot have read (services.may_hear_problem), which verify does not refuse.
    """
    doc = load(scope_path)
    document = canonical_bytes(doc)
    duplicate = sign_problem(doc)
    if duplicate is not None:
        raise ScopeError(f"{scope_path}: {duplicate}")
    # Imported here: audit imports approval, which imports this module.
    from knight import audit, signer

    signature = signer.sign("scope", document, private_pair(private_key_path))
    listed = passkey.approvers(doc)
    engagement = str(doc.get("engagement"))
    try:
        pin = passkey.pinned(engagement)
        assertion = None
        replaced = passkey.key_changes(listed, pin)
        if replaced:
            raise ScopeError(f"{scope_path}: {'; '.join(replaced)}; an authenticator never changes the key behind a credential ID, so this is refused")
        if pin is not None and passkey.pinned_form(listed) != pin["approvers"] and not change_approvers:
            added, removed = passkey.approver_diff(listed, pin, show=passkey.shown)
            raise ScopeError(
                f"{scope_path} changes the pinned approvers (adds {', '.join(added) or 'none'}; removes {', '.join(removed) or 'none'}); "
                "if you mean it, sign again with --change-approvers"
            )
        if listed or pin is not None:
            if passkey_signer is None:
                raise ScopeError(f"{scope_path} needs a passkey signature from {'a pinned' if pin is not None else 'a listed'} approver")
            signers = passkey.scope_signers(listed, pin)
            if not signers:
                raise ScopeError(f"{scope_path}: no pinned passkey stays on the new approver list, so none can sign the change; keep one, sign, then remove it in a second change")
            # On a change, only a passkey that is pinned and stays on the list may sign it.
            try:
                chain: list[dict[str, Any]] | None = audit.entries(engagement)
            except (audit.AuditError, OSError, UnicodeDecodeError):
                chain = None  # The summary says so.
            assertion = passkey_signer(document, signers, summary(doc, pin, chain))
            passkey.check_scope(unverified(doc), document, assertion, moving=True)
    except passkey.PasskeyError as exc:
        raise ScopeError(str(exc)) from exc
    out = signature_path(scope_path)
    out.write_text(signer.dumps(signature) + "\n", encoding="ascii")
    extra = passkey_path(scope_path)
    if assertion is None:
        extra.unlink(missing_ok=True)
    else:
        extra.write_text(json.dumps(assertion, indent=2) + "\n", encoding="utf-8")
        passkey.write_pin(engagement, listed, hashlib.sha256(document).hexdigest())
    return out


# A host name as the gate's `hostname` rule reads one: ASCII letters, digits and hyphens in labels of 1 to 63 characters
# joined by dots, no label starting or ending with a hyphen.
_HOST_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")


def _endpoint_host(target: str) -> str | None:
    """The one host an ai_endpoints target names, as naming.canonical_target spells it, or None when it names none.

    None for a target that function refuses (a name that is not ASCII, an IPv6 address with a zone) and for one it reads
    as a name that is no host name: two trailing dots, brackets, a slash, an underscore, a name over 253 characters
    once its one trailing dot is removed, or a last label of digits alone, which an address reader may take as an
    address (192.0.2.010 as 192.0.2.8)."""
    try:
        host = naming.canonical_target(target)
    except naming.GraphError:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        # _HOST_NAME bounds each label and not the whole name, and a Host header (run.AI_HOST_HEADER) holds a name of
        # 253 characters at most.
        if not _HOST_NAME.fullmatch(host) or len(host) > 253 or host.rsplit(".", 1)[-1].isdigit():
            return None
    return host


def ai_endpoint_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's ai_endpoints entries are refused, or None when they are not: an entry whose target names no one
    host scope matching can read (_endpoint_host), or two entries for one host.

    verify refuses such a scope, and sign and knight scope sign (cli._sign_checked) refuse to sign it, so no caller
    signs what verify would refuse. sign runs no schema check, so a list or an entry the schema refuses can reach this
    function: an entry that is not a mapping or whose target is not text is passed over, and verify refuses it at the
    schema check, which runs first there.
    """
    # One host has one model endpoint. Scope matching reads a target as naming.canonical_target
    # spells it: a name in lower case with one trailing dot removed, and an IP address in canonical form, an IPv4-mapped
    # IPv6 address as its IPv4 address and IPv6 compressed. So two ai_endpoints entries for one host, however each is
    # spelled, are refused, and so is an entry whose target that reading cannot fold into one host, since two spellings
    # of its host could not be told apart. Each reason quotes ids alone, escaped by json.dumps, and never a target.
    hosts: dict[str, Any] = {}
    entries = scope.get("ai_endpoints")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str):
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"ai_endpoints entry {json.dumps(entry.get('id'))} has a target scope matching cannot read as one "
                    "host: a host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                    "dots, with one trailing dot at most, 253 characters at most without it, and a last label that is not "
                    "all digits, or an IP address with no zone; write the target so and sign the scope again")
        if host in hosts:
            return (f"ai_endpoints entries {json.dumps(hosts[host])} and {json.dumps(entry.get('id'))} name one target as scope "
                    "matching reads a target: a name in lower case with one trailing dot removed, and an IP address in "
                    "canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one host has one "
                    "model endpoint, so list one entry per target and sign the scope again")
        hosts[host] = entry.get("id")
    return None


def mcp_server_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's mcp_servers entries are refused, or None when they are not: an entry whose target names no one host
    scope matching can read (_endpoint_host), or two entries for one port of one host.

    verify and sign refuse such a scope, as they refuse what ai_endpoint_problem names. An entry that is not a mapping,
    or whose target is not text or whose port is not a whole number, is passed over: sign runs no schema check, and
    verify refuses it at the schema check, which runs first there.
    """
    # One port of one host has one Model Context Protocol (MCP) server. Two entries whose targets fold to one host, as
    # _endpoint_host folds them, on one port would each be picked by a call spelled its way, so they are refused, and so
    # is an entry whose target that reading cannot fold. Each reason quotes ids alone, escaped by json.dumps.
    seen: dict[tuple[str, int], Any] = {}
    entries = scope.get("mcp_servers")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str) or type(entry.get("port")) is not int:
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"mcp_servers entry {json.dumps(entry.get('id'))} has a target scope matching cannot read as one "
                    "host: a host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                    "dots, with one trailing dot at most, 253 characters at most without it, and a last label that is not "
                    "all digits, or an IP address with no zone; write the target so and sign the scope again")
        key = (host, entry["port"])
        if key in seen:
            return (f"mcp_servers entries {json.dumps(seen[key])} and {json.dumps(entry.get('id'))} name one target and "
                    "port as scope matching reads a target: a name in lower case with one trailing dot removed, and an IP "
                    "address in canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one "
                    "port of one host has one MCP server, so list one entry per target and port and sign the scope again")
        seen[key] = entry.get("id")
    return None


def caldera_server_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's caldera_servers entries are refused, or None when they are not: an
    entry that is not read over https, whose target names no one host scope matching can read (_endpoint_host) or is
    not one the scope's targets list as written, two entries for one port of one host, one id twice, an entry whose
    account is not the id of a test account the scope's accounts list or names one whose credential_kind is not
    caldera_key, or two entries naming one account.

    verify and sign refuse such a scope, as they refuse what mcp_server_problem names. The scheme is checked first, for
    every entry that is a mapping, so scope.sign, which runs no schema check of its own, never signs an entry that would
    send the server's `KEY` header in clear, whatever else the entry holds. An entry that is not a mapping, or whose
    target is not text or whose port is not a whole number, is then passed over: verify refuses it at the schema check,
    which runs first there, and knight scope sign runs that check before it signs. Each reason names an entry by its id
    alone, escaped by json.dumps, and quotes no other value.

    An account's key opens its one server alone: two servers, on two ports of one host or on two
    hosts a range account's target holds, never take one key. The gate holds the same from its side, the call's account
    to its entry's, and holds the account to the call's target (account_listed).
    """
    targets = scope.get("targets")
    listed = targets if isinstance(targets, list) else []
    rows = scope.get("accounts")
    kinds = {row["id"]: row.get("credential_kind", "password") for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)} if isinstance(rows, list) else {}
    seen: dict[tuple[str, int], Any] = {}
    ids: set[str] = set()
    keyed: dict[str, Any] = {}
    entries = scope.get("caldera_servers")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        name = json.dumps(entry.get("id"))
        if entry.get("scheme") != "https":
            return (f"caldera_servers entry {name} is not read over https, and Knight reads a Caldera server over https "
                    "alone, so its KEY header never crosses the network in clear; write https and sign the scope again")
        if not isinstance(entry.get("target"), str) or type(entry.get("port")) is not int:
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"caldera_servers entry {name} has a target scope matching cannot read as one host: a host name of "
                    "ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by dots, with one trailing dot "
                    "at most and a last label that is not all digits, or an IP address with no zone; write the target so and "
                    "sign the scope again")
        if entry["target"] not in listed:
            return (f"caldera_servers entry {name} names a target the scope's targets do not list as written; a Caldera "
                    "server is read only on a target the scope lists, so list it there and sign the scope again")
        key = (host, entry["port"])
        if key in seen:
            return (f"caldera_servers entries {json.dumps(seen[key])} and {name} name one target and port as scope matching "
                    "reads a target: a name in lower case with one trailing dot removed, and an IP address in canonical form, "
                    "an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one port of one host has one Caldera "
                    "server, so list one entry per target and port and sign the scope again")
        if isinstance(entry.get("id"), str) and entry["id"] in ids:
            return (f"caldera_servers lists the id {name} twice; each Caldera server has an id of its own, so rename one and "
                    "sign the scope again")
        account = entry.get("account")
        if not isinstance(account, str) or account not in kinds:
            return (f"caldera_servers entry {name} names no test account the scope's accounts list; a Caldera server takes "
                    "the key of one listed test account, so name it under account and sign the scope again")
        if kinds[account] != "caldera_key":
            return (f"caldera_servers entry {name} names a test account whose credential_kind is not caldera_key; a Caldera "
                    "server takes the API key a caldera_key account holds, so name one and sign the scope again")
        if account in keyed:
            return (f"caldera_servers entries {json.dumps(keyed[account])} and {name} name one test account; an account's "
                    "key opens one Caldera server alone, so name each account in one entry and sign the scope again")
        seen[key] = entry.get("id")
        keyed[account] = entry.get("id")
        if isinstance(entry.get("id"), str):
            ids.add(entry["id"])
    return None

# --- the campaign loop's block and its limits ---------------------------------
# A scope may carry a `campaign` block, the loop's goal and its verify switch, and five `limits.loop_*` keys, the
# loop's budgets. The gate reads none of them. The numbers below are
# the ceilings a signed budget may not pass; config/schemas/scope.schema.json holds the same ones and tests/test_scope.py
# holds the two equal. loop_tool_seconds_max has no fixed ceiling: its ceiling is the length of the signed window.
GOAL_KINDS = ("rules_exhausted", "verified_finding")
# ZAP's risk words, lowest first, as parse.ZAP_RISK writes them into a finding. Copied here so that verifying a scope
# loads no parser; the same test holds the copy equal.
GOAL_SEVERITIES = ("informational", "low", "medium", "high")
LOOP_BUDGETS = ("loop_turns_max", "loop_calls_max", "loop_tool_seconds_max", "loop_requests_max")
LOOP_CEILINGS = {"loop_turns_max": 1000, "loop_calls_max": 100_000, "loop_requests_max": 1_000_000_000}
LOOP_NO_PROGRESS = "loop_no_progress_turns"
LOOP_NO_PROGRESS_MAX = 20
LOOP_NO_PROGRESS_DEFAULT = 3
# The steer menu: for each model endpoint, the objectives by id and the strategies by name the steering rule may
# choose from. STEER_STRATEGIES is the closed attack list, copied from parse.PYRIT_ATTACKS so that verifying a scope
# loads no parser; tests/test_scope.py holds the copy equal, and the schema's bounds and enum equal to these.
STEER_STRATEGIES = ("red_teaming", "crescendo", "pair", "suggest")
# `notebook` is the attacker's notebook switch: off when left out, and only `true` turns it on (notebook_on). It
# reaches the red teaming runs of the menu alone, the one attack whose profile takes the notebook input.
STEER_KEYS = ("endpoint", "objectives", "strategies", "tries", "reader", "notebook")
STEER_MENUS_MAX = 4
STEER_OBJECTIVES_MAX = 8
STEER_TRIES = (1, 2)
# Copies of rules/steer.py's PYRIT_PROFILES, PYRIT_LANE and PYRIT_TOOL, so that verifying a scope loads no rule; the
# same test module holds them equal. Each strategy runs under the PyRIT profile of its own name. A menu at level
# standing admits standing approvals of these alone (_standing_fault) and needs one for each strategy it names
# (_strategy_fault).
STEER_PROFILES = {"red_teaming": "red_teaming", "crescendo": "crescendo", "pair": "pair", "suggest": "suggest"}
STEER_LANE, STEER_TOOL = "ai", "pyrit"


# config/schemas/scope.schema.json's own pattern for a timestamp, held equal by a test.
_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$")


def tripwire_problem(scope: dict[str, Any]) -> str | None:
    """Why an excluded or decoy name leaves its host reachable by address, or None: `resolved` holds no key for the name, so
    nothing refuses the host's address in an in-scope range or behind another name. The gate refuses every call under
    such a scope (gate.rego `unrecorded_tripwires`), so it is neither signed nor used. An address or a range needs no key,
    and an empty list is the signer's word that the name has none, an organization's among them. A name is folded as the gate folds it."""
    resolved = scope.get("resolved") if isinstance(scope.get("resolved"), dict) else {}
    recorded = {str(name).lower().removesuffix(".") for name in resolved}
    for field in ("excluded", "flagged_decoys"):
        for entry in scope[field] if isinstance(scope.get(field), list) else []:
            if not isinstance(entry, str):
                continue  # not of the schema's form, which verify refuses in the schema's own words
            name = entry.lower().removesuffix(".")
            try:
                ipaddress.ip_network(name, strict=False)
            except ValueError:
                if name not in recorded:
                    return (f"{field} lists {entry!r} and resolved has no key for it, so that host could be reached by address: list the "
                            "name's A and AAAA addresses under resolved, or an empty list when it has no address, as for an organization, and sign the scope again")
    return None


def time_problem(scope: dict[str, Any]) -> str | None:
    """Why a time the scope bounds work by cannot be read, or None: the window's two ends and each standing approval's
    expires. The gate reads them with OPA and everything after it with Python, and the two readers differ: Go's takes an
    offset of 24 hours or of 60 minutes, which the schema's pattern takes too, and Python does not, or not in every version. A window end only the
    gate can read lets a call through and caps nothing after it, so such a scope is neither signed nor
    used. The time is read here as every cap reads it (credential._stamp)."""
    window = scope.get("window") if isinstance(scope.get("window"), dict) else {}
    standing = scope.get("standing_approvals") if isinstance(scope.get("standing_approvals"), list) else []
    held = [(f"window.{name}", window[name]) for name in ("start", "end") if name in window]
    held += [(f"standing_approvals entry {n} expires", a["expires"]) for n, a in enumerate(standing, start=1) if isinstance(a, dict) and "expires" in a]
    for name, value in held:
        if not isinstance(value, str) or _TIMESTAMP.search(value) is None:
            continue  # not of the schema's form, which verify refuses in the schema's own words
        try:
            datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            # An offset's hours and minutes by RFC 3339, whatever this Python takes: 3.12 reads 60 minutes as an hour and a
            # later one refuses them, and a signed scope is as good on one machine as on another.
            if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
                raise ValueError
        except ValueError:
            return f"{name} {_shown(value)} is no time Knight can read, so nothing could stop at it; write it in UTC, as 2027-12-31T23:59:59Z"
    return None


def _segment_net(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The addresses a capture segment holds, or None for a name. An IPv6 range that stands for IPv4 addresses
    (::ffff:0:0/96) is read as the IPv4 range it stands for, and one dot at the end is dropped, as the gate reads
    them."""
    try:
        net = ipaddress.ip_network(entry.removesuffix("."), strict=False)
    except ValueError:
        return None
    mapped = net.network_address.ipv4_mapped if isinstance(net, ipaddress.IPv6Network) and net.prefixlen >= 96 else None
    return net if mapped is None else ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")


def _capture_overlap(capture: list[Any]) -> str | None:
    """Why two entries of the capture list hold one address, or None. A call to that address would match both segments,
    so the wider one's sensor and consent would record the narrower one's traffic, whose owner may have agreed to less
    or to nothing."""
    nets = [(entry, net) for entry in capture if isinstance(entry, str) and (net := _segment_net(entry)) is not None]
    for i, (first, one) in enumerate(nets):
        for second, two in nets[i + 1:]:
            if one.version == two.version and one.overlaps(two):  # type: ignore[arg-type]
                return (f"the capture segments {json.dumps(first)} and {json.dumps(second)} overlap, so one address would have two "
                        "sensors or two consents; write segments that share no address and sign the scope again")
    return None


def segment_held(segment: Any, targets: Any) -> bool:
    """Whether some one entry of `targets` holds all of a capture segment, as the gate's segment_held reads them: the same
    name, or a range the segment lies whole inside. A capture records its whole segment and the gate judges the one
    address a call names, so a segment wider than every entry would open networks nobody proved. Two
    entries that hold it only together do not: each entry has a proof of its own, which the gate asks of the one that holds the segment."""
    if not isinstance(segment, str) or not segment.isascii() or not isinstance(targets, list):
        return False
    # An address with a zone is one the gate reads as neither an address nor a name, so it is held by nothing here.
    if "%" in segment:
        return False
    net, name = _segment_net(segment), segment.lower().removesuffix(".")
    for entry in targets:
        if not isinstance(entry, str) or not entry.isascii() or "%" in entry:
            continue
        whole = _segment_net(entry)
        if entry.lower().removesuffix(".") == name or (
                net is not None and whole is not None and net.version == whole.version and net.subnet_of(whole)):  # type: ignore[arg-type]
            return True
    return False


def capture_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's capture sensors or capture consent are refused, or None when they are not.

    Each sensor is one daemon recording one interface for the segments it lists, so a sensor entry must be a mapping
    with a name (SENSOR_NAME, never one of RESERVED_SENSOR_NAMES), a host, the id of its Docker daemon
    (SENSOR_DAEMON_ID), an interface (SENSOR_INTERFACE) and at least one segment, itself held whole by one entry of
    targets (segment_held), each named by the capture list, with no segment twice. Two sensors with one name, or one
    segment two sensors list, would leave the gate two daemons for one capture call, so each is refused, and so are two
    segments that share an address (_capture_overlap). A consent names a segment of the capture list, at most once, with
    an owner consent reference and a keep word of CAPTURE_KEEPS when it has
    one. sign and verify refuse each, as they refuse what ai_endpoint_problem names; sign runs no schema check, so the
    schema's own rules for these rows are checked here too. Each reason quotes names alone, escaped by json.dumps.
    """
    capture = scope.get("capture")
    listed = {entry for entry in capture if isinstance(entry, str)} if isinstance(capture, list) else set()
    if isinstance(capture, list) and (shared := _capture_overlap(capture)) is not None:
        return shared
    for segment in capture if isinstance(capture, list) else []:
        if not segment_held(segment, scope.get("targets")):
            return (f"no one entry of targets holds all of the capture segment {json.dumps(segment)}, and a capture records the whole "
                    "segment; list a range under targets that holds it, or a narrower segment under capture, and sign the scope again")
    sensors = scope.get("capture_sensors", [])
    if not isinstance(sensors, list):
        return "capture_sensors is not a list of sensor entries; write one entry per sensor and sign the scope again"
    names: set[str] = set()
    recorded: dict[str, str] = {}
    for entry in sensors:
        if not isinstance(entry, dict) or set(entry) - set(CAPTURE_SENSOR_PRINTED):
            return (f"capture_sensors entry {json.dumps(entry)[:200]} is not a mapping of name, host, daemon_id, "
                    "interface and segments alone; write each sensor so and sign the scope again")
        name = entry.get("name")
        if not isinstance(name, str) or not SENSOR_NAME.fullmatch(name) or name in RESERVED_SENSOR_NAMES:
            return (f"capture sensor name {json.dumps(name)} is not lower case letters, digits and hyphens starting with a "
                    f"letter, 31 characters at most, other than {', '.join(RESERVED_SENSOR_NAMES)}; a sensor's name is the "
                    "daemon its capture calls run on, so name it so and sign the scope again")
        if name in names:
            return f"capture_sensors names the sensor {json.dumps(name)} twice; list each sensor once and sign the scope again"
        names.add(name)
        host, interface, segments = entry.get("host"), entry.get("interface"), entry.get("segments")
        if not isinstance(host, str) or not host or any(c.isspace() for c in host):
            return f"capture sensor {json.dumps(name)} names no host; write the host its daemon runs on and sign the scope again"
        daemon_id = entry.get("daemon_id")
        if not isinstance(daemon_id, str) or not SENSOR_DAEMON_ID.fullmatch(daemon_id):
            return (f"capture sensor {json.dumps(name)} names no daemon_id, the id its Docker daemon gives itself, so nothing ties the "
                    "sensor's name to its machine; write what docker --context <the sensor's name> info --format {{.ID}} prints "
                    "and sign the scope again")
        if not isinstance(interface, str) or not SENSOR_INTERFACE.fullmatch(interface):
            return (f"capture sensor {json.dumps(name)} names no interface it records, as a network interface's name of "
                    "letters, digits and . _ -, starting with a letter, 15 characters at most and never any, which records "
                    "every interface, nor nflog, nfqueue, usbmon, bluetooth or dbus-, which are none; write it and sign the scope again")
        if not isinstance(segments, list) or not segments:
            return f"capture sensor {json.dumps(name)} lists no segment; list the segments it records and sign the scope again"
        for segment in segments:
            if not isinstance(segment, str) or segment not in listed:
                return (f"capture sensor {json.dumps(name)} lists the segment {json.dumps(segment)}, which the capture list "
                        "does not name; list it under capture as well, or drop it from the sensor, and sign the scope again")
            if segment in recorded:
                where = "itself" if recorded[segment] == name else f"the sensor {json.dumps(recorded[segment])}"
                return (f"capture sensor {json.dumps(name)} lists the segment {json.dumps(segment)}, which {where} lists "
                        "already; one segment has one sensor, so list it once and sign the scope again")
            recorded[segment] = name
    consents = scope.get("capture_consent", [])
    if not isinstance(consents, list):
        return "capture_consent is not a list of consent entries; write one entry per segment and sign the scope again"
    consented: set[str] = set()
    for entry in consents:
        if not isinstance(entry, dict) or set(entry) - set(CAPTURE_CONSENT_PRINTED):
            return (f"capture_consent entry {json.dumps(entry)[:200]} is not a mapping of segment, owner_consent_ref and "
                    "keep alone; write each consent so and sign the scope again")
        segment, ref, keep = entry.get("segment"), entry.get("owner_consent_ref"), entry.get("keep", CAPTURE_KEEP_DEFAULT)
        if not isinstance(segment, str) or segment not in listed:
            return (f"capture_consent names the segment {json.dumps(segment)}, which the capture list does not name; list "
                    "it under capture as well, or drop the consent, and sign the scope again")
        if segment in consented:
            return f"capture_consent names the segment {json.dumps(segment)} twice; one segment has one consent, so list it once and sign the scope again"
        consented.add(segment)
        if not isinstance(ref, str) or not ref.strip():
            return f"capture_consent for the segment {json.dumps(segment)} names no owner consent reference; write it and sign the scope again"
        if not isinstance(keep, str) or keep not in CAPTURE_KEEPS:
            return (f"capture_consent for the segment {json.dumps(segment)} keeps {json.dumps(keep)}, which is not one of "
                    f"{', '.join(CAPTURE_KEEPS)}; write one and sign the scope again")
    return None


def _window_seconds(scope: dict[str, Any]) -> float | None:
    """The length of the scope's window in seconds, read as plan.make reads it, or None when it cannot be read."""
    window = scope.get("window")
    try:
        start = datetime.fromisoformat(str(window["start"]).replace("Z", "+00:00"))  # type: ignore[index]
        end = datetime.fromisoformat(str(window["end"]).replace("Z", "+00:00"))  # type: ignore[index]
        return (end - start).total_seconds()
    except (KeyError, TypeError, ValueError):
        return None


def _steer_fault(scope: dict[str, Any], steer: Any) -> str | None:
    """The first fault of a campaign block's steer menus, or None: the list, then each menu in its order, its keys, its
    endpoint (listed, with a canary entry, no earlier menu's), its objectives, its strategies, its tries, its reader,
    its notebook.

    A value of any shape can reach here, since sign runs no schema check: each test reads a value's type before it
    compares it, so nothing raises, and each reason names the menu by its place and quotes no value."""
    if not isinstance(steer, list) or not 1 <= len(steer) <= STEER_MENUS_MAX or not all(isinstance(menu, dict) for menu in steer):
        return f"campaign.steer must be a list of 1 to {STEER_MENUS_MAX} menus, each a mapping"

    def ids(name: str, key: str) -> set[str]:
        rows = scope.get(name)
        return {row[key] for row in (rows if isinstance(rows, list) else []) if isinstance(row, dict) and isinstance(row.get(key), str)}

    endpoints, planted, objectives = ids("ai_endpoints", "id"), ids("canary", "endpoint"), ids("objectives", "id")
    earlier: set[str] = set()
    for n, menu in enumerate(steer):
        at = f"campaign.steer[{n}]"
        if set(menu) - set(STEER_KEYS):
            return f"{at} holds a key other than {', '.join(STEER_KEYS[:-1])} and {STEER_KEYS[-1]}"
        endpoint = menu.get("endpoint")
        if not isinstance(endpoint, str) or endpoint not in endpoints:
            return f"{at}.endpoint is not the id of an ai_endpoints entry the scope lists"
        if endpoint not in planted:
            return f"{at}.endpoint has no canary entry, and only a planted canary proves a hit"
        if endpoint in earlier:
            return f"{at}.endpoint is the endpoint of an earlier menu; one endpoint has one menu"
        earlier.add(endpoint)
        chosen = menu.get("objectives")
        if not isinstance(chosen, list) or not 1 <= len(chosen) <= STEER_OBJECTIVES_MAX:
            return f"{at}.objectives must be a list of 1 to {STEER_OBJECTIVES_MAX} objectives ids"
        if not all(isinstance(x, str) and x in objectives for x in chosen):
            return f"{at}.objectives names an id no objectives entry of the scope holds"
        if len(set(chosen)) != len(chosen):
            return f"{at}.objectives names one id twice"
        strategies = menu.get("strategies")
        if not isinstance(strategies, list) or not strategies:
            return f"{at}.strategies must be a list of 1 or more words of the closed attack list"
        if not all(isinstance(x, str) and x in STEER_STRATEGIES for x in strategies):
            return f"{at}.strategies holds a word outside the closed attack list {', '.join(STEER_STRATEGIES)}"
        if len(set(strategies)) != len(strategies):
            return f"{at}.strategies names one strategy twice"
        if type(menu.get("tries")) is not int or menu["tries"] not in STEER_TRIES:
            return f"{at}.tries must be the whole number {' or '.join(str(t) for t in STEER_TRIES)}"
        if "reader" in menu and type(menu["reader"]) is not bool:
            return f"{at}.reader must be true or false"
        if "notebook" in menu and type(menu["notebook"]) is not bool:
            return f"{at}.notebook must be true or false"
    return None


def notebook_on(scope: Any, endpoint: Any) -> bool:
    """Whether a signed scope switches the attacker's notebook on for the ai_endpoints id `endpoint`: true only
    when its campaign.steer is a list that holds a menu for that endpoint whose notebook is true. Any other shape, a
    menu left out, a notebook left out or one that is not true, is off. Each type is read before a value is compared,
    so nothing raises. run.objective_slots refuses a call given the notebook on an endpoint this says is off."""
    block = scope.get("campaign") if isinstance(scope, dict) else None
    steer = block.get("steer") if isinstance(block, dict) else None
    if not isinstance(endpoint, str) or not endpoint or not isinstance(steer, list):
        return False
    return any(isinstance(menu, dict) and menu.get("endpoint") == endpoint and menu.get("notebook") is True for menu in steer)


def _standing_fault(scope: dict[str, Any], steer: list[dict[str, Any]]) -> str | None:
    """The first standing approval a sound menu block at level standing may not hold, or None: each entry must be
    lane ai and tool pyrit, with the PyRIT profile of a strategy some menu names, at the target of the ai_endpoints
    entry of such a menu. An empty or missing list passes here, and _strategy_fault, judged next, refuses it."""
    at = "under a steer menu at autonomy level standing, standing_approvals"
    entries = scope.get("standing_approvals", [])
    if not isinstance(entries, list):
        return f"{at} must be a list"
    rows = scope.get("ai_endpoints")
    targets = {row["id"]: row["target"] for row in (rows if isinstance(rows, list) else [])
               if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("target"), str)}
    for n, entry in enumerate(entries):
        if not isinstance(entry, dict) or entry.get("lane") != STEER_LANE or entry.get("tool") != STEER_TOOL:
            return f"{at}[{n}] must be lane ai and tool pyrit"
        menus = [menu for menu in steer if any(STEER_PROFILES.get(s) == entry.get("profile") for s in menu["strategies"])]
        if not menus:
            return f"{at}[{n}].profile must be the PyRIT profile of a strategy some menu names"
        if not any(targets.get(menu["endpoint"]) == entry.get("target") for menu in menus):
            return f"{at}[{n}].target must be the target of the ai_endpoints entry of a menu that names its strategy"
    return None


def _strategy_fault(scope: dict[str, Any], steer: list[dict[str, Any]]) -> str | None:
    """The first strategy of a sound menu block at level standing that no standing approval covers, or None: for each
    menu in its order and each strategy in its order, some entry must be lane ai and tool pyrit, with the strategy's
    STEER_PROFILES profile, at the target of the menu's ai_endpoints entry (plan 4.1). Judged after _standing_fault, so
    every entry here is a PyRIT entry of some menu; lane and tool are read again so the check holds on its own. The
    reason names the menu and the strategy by place and quotes no value."""
    entries = scope.get("standing_approvals", [])
    entries = entries if isinstance(entries, list) else []
    rows = scope.get("ai_endpoints")
    targets = {row["id"]: row["target"] for row in (rows if isinstance(rows, list) else [])
               if isinstance(row, dict) and isinstance(row.get("id"), str) and isinstance(row.get("target"), str)}
    for n, menu in enumerate(steer):
        target = targets.get(menu["endpoint"])
        for m, strategy in enumerate(menu["strategies"]):
            profile = STEER_PROFILES.get(strategy)
            if target is None or profile is None or not any(
                    isinstance(entry, dict) and entry.get("lane") == STEER_LANE and entry.get("tool") == STEER_TOOL
                    and entry.get("profile") == profile and entry.get("target") == target for entry in entries):
                return (f"under a steer menu at autonomy level standing, campaign.steer[{n}].strategies[{m}] has no standing "
                        "approval of lane ai and tool pyrit with its PyRIT profile at the target of the ai_endpoints entry of its menu")
    return None


def _campaign_fault(scope: dict[str, Any]) -> str | None:
    """The first fault of a scope's campaign block and loop limits, in a fixed order, or None; campaign_problem's body."""
    block = scope["campaign"]
    if not isinstance(block, dict) or set(block) - {"goal", "verify", "steer"}:
        return "campaign must be a mapping that holds goal and verify, steer when it has a menu, and nothing else"
    goal = block.get("goal")
    if not isinstance(goal, dict) or set(goal) - {"kind", "severity_at_least"}:
        return "campaign.goal must be a mapping that holds kind, and severity_at_least for a verified_finding goal, and nothing else"
    if goal.get("kind") not in GOAL_KINDS:
        return f"campaign.goal.kind is not one of {', '.join(GOAL_KINDS)}"
    if type(block.get("verify")) is not bool:
        return "campaign.verify must be true or false"
    if goal["kind"] == "verified_finding":
        if goal.get("severity_at_least") not in GOAL_SEVERITIES:
            return f"campaign.goal.severity_at_least is not one of the ZAP risk words {', '.join(GOAL_SEVERITIES)}"
        if not block["verify"]:
            return "a verified_finding goal needs campaign.verify: true, since only the verify step verifies a finding"
    elif "severity_at_least" in goal:
        return "campaign.goal.severity_at_least belongs to a verified_finding goal alone"
    # The steer menus, when the block has them, after the goal and before the level. A block with no menu runs at `ask`
    # alone, and a block with a menu at `standing` alone: a menu's PyRIT runs start only under standing approvals, and
    # the gate refuses a scope that lists any at `ask` (gate.rego standing_ignored). The gate reads a lift under
    # allow_never_auto at every level, so a block beside any other level or any lift is refused. A missing autonomy
    # block is level `ask`, as the gate reads it.
    autonomy = scope.get("autonomy", {})
    level = autonomy.get("level", "ask") if isinstance(autonomy, dict) else None
    if "steer" in block:
        fault = _steer_fault(scope, block["steer"])
        if fault is not None:
            return fault
        if level == "ask":
            return ("a campaign block with a steer menu is sound only at autonomy level standing, since the PyRIT runs of a "
                    "steer menu need standing approvals and the gate refuses standing approvals at level ask")
        if level != "standing":
            return "a campaign block with a steer menu is sound only at autonomy level standing"
    elif level != "ask":
        return "a campaign block is sound only at autonomy level ask"
    lifts = autonomy.get("allow_never_auto", [])
    if not isinstance(lifts, list) or lifts:
        return "a campaign block is refused beside any autonomy.allow_never_auto entry"
    if "steer" in block:
        fault = _standing_fault(scope, block["steer"]) or _strategy_fault(scope, block["steer"])
        if fault is not None:
            return fault
    limits = scope.get("limits")
    if not isinstance(limits, dict):
        return "a campaign block needs a limits mapping that holds the four loop budgets"
    for name in LOOP_BUDGETS:
        if type(limits.get(name)) is not int or limits[name] < 1:
            return f"a campaign block needs limits.{name}, a whole number of 1 or more"
        if name in LOOP_CEILINGS and limits[name] > LOOP_CEILINGS[name]:
            return f"limits.{name} is above its ceiling of {LOOP_CEILINGS[name]}"
    seconds = _window_seconds(scope)
    if seconds is None:
        return "the window cannot be read, so limits.loop_tool_seconds_max cannot be held to it"
    if limits["loop_tool_seconds_max"] > seconds:
        return "limits.loop_tool_seconds_max is longer than the signed window"
    if LOOP_NO_PROGRESS in limits and (type(limits[LOOP_NO_PROGRESS]) is not int or not 1 <= limits[LOOP_NO_PROGRESS] <= LOOP_NO_PROGRESS_MAX):
        return f"limits.{LOOP_NO_PROGRESS} is not a whole number from 1 to {LOOP_NO_PROGRESS_MAX}"
    return None


def campaign_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's campaign block is refused, or None when it has none or the block is sound.

    Refused: a block or a goal that is no mapping or holds a key outside its own; a goal kind outside GOAL_KINDS; a
    verify switch that is no boolean; a verified_finding goal with no ZAP risk word or with verify off; a severity on
    another goal; a steer that is no list of 1 to STEER_MENUS_MAX mappings, and a menu with a key outside STEER_KEYS,
    an endpoint the scope's ai_endpoints does not list or no canary entry names, an endpoint an earlier menu names,
    objectives that are no list of 1 to STEER_OBJECTIVES_MAX ids of the scope's objectives with no repeat, strategies
    that are no list of 1 or more words of STEER_STRATEGIES with no repeat, tries that are no whole number of
    STEER_TRIES, or a reader or a notebook that is no boolean; without a menu any autonomy level but `ask`, and with a menu any but
    `standing`, since the gate refuses standing approvals at `ask`; any allow_never_auto entry; with a menu, a standing
    approval that is not a PyRIT entry (STEER_LANE, STEER_TOOL) whose profile is the STEER_PROFILES word of a strategy
    some menu names and whose target is that menu's ai_endpoints target, and then a strategy of a menu that no such
    entry covers with its profile at its menu's target; a missing loop budget, one that is no whole
    number of 1 or more, or one above its ceiling; tool seconds longer than the signed window; and a no-progress count
    outside 1 to LOOP_NO_PROGRESS_MAX.

    With a menu the order is: the menus, the level, any lift, each standing approval in its order (_standing_fault),
    then each strategy of each menu in its order (_strategy_fault), so an entry outside the menus is named before a
    strategy no entry covers.

    verify and sign refuse such a scope, as they refuse what ai_endpoint_problem names, so no command loads an unsound
    block. sign runs no schema check, so every value the schema would refuse can reach this function, and each is
    refused here by its own test. The reason names fields and fixed words alone and quotes no value from the scope.
    A scope with no `campaign` key is passed over whole, its loop limits included: nothing spends them.
    """
    if "campaign" not in scope:
        return None
    fault = _campaign_fault(scope)
    return None if fault is None else f"{fault}; correct it and sign the scope again"


def loop_limits(scope: dict[str, Any]) -> dict[str, int] | None:
    """The five loop limits of a scope whose campaign block campaign_problem passed, the four budgets in LOOP_BUDGETS'
    order and then the no-progress count, at LOOP_NO_PROGRESS_DEFAULT when the scope leaves it out; None for a scope
    with no campaign block."""
    if "campaign" not in scope:
        return None
    limits = scope["limits"]
    return {**{name: limits[name] for name in LOOP_BUDGETS}, LOOP_NO_PROGRESS: limits.get(LOOP_NO_PROGRESS, LOOP_NO_PROGRESS_DEFAULT)}


def api_definition_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's api_definitions entries are refused, or None when they are not: an entry whose target names no one
    host scope matching can read (_endpoint_host), or one definition, by its sha256, listed twice for one port of one
    host.

    verify and sign refuse such a scope, as they refuse what ai_endpoint_problem and mcp_server_problem name. An entry
    that is not a mapping, or whose target or sha256 is not text or whose port is not a whole number, is passed over:
    sign runs no schema check, and verify refuses it at the schema check, which runs first there.
    """
    # The harness names a call's entry by the call's definition hash, target and port. Two entries that
    # fold to one host and port and list one hash would each be picked by a call spelled its way, with their own base
    # path and words, so they are refused, and so is an entry whose target that reading cannot fold. One origin may
    # list two definitions, and one definition two origins. Each reason quotes ids alone, escaped by json.dumps.
    seen: dict[tuple[str, int, str], Any] = {}
    entries = scope.get("api_definitions")
    for entry in entries if isinstance(entries, list) else []:
        if (not isinstance(entry, dict) or not isinstance(entry.get("target"), str) or type(entry.get("port")) is not int
                or not isinstance(entry.get("sha256"), str)):
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"api_definitions entry {json.dumps(entry.get('id'))} has a target scope matching cannot read as one "
                    "host: a host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                    "dots, with one trailing dot at most, 253 characters at most without it, and a last label that is not "
                    "all digits, or an IP address with no zone; write the target so and sign the scope again")
        key = (host, entry["port"], entry["sha256"])
        if key in seen:
            return (f"api_definitions entries {json.dumps(seen[key])} and {json.dumps(entry.get('id'))} list one definition "
                    "for one target and port as scope matching reads a target: a name in lower case with one trailing dot "
                    "removed, and an IP address in canonical form, an IPv4-mapped IPv6 address as its IPv4 address and "
                    "IPv6 compressed; a call names its definition by its SHA-256, target and port, so list it once and "
                    "sign the scope again")
        seen[key] = entry.get("id")
    return None


def _target_spelling(target: str) -> str | None:
    """A target as scope matching folds it, or None when naming.canonical_target refuses it: a name or an address as
    that function spells it, and a range as ipaddress spells the network, as target_lines reads one."""
    try:
        folded = naming.canonical_target(target)
    except naming.GraphError:
        return None
    if "/" in folded:
        try:
            return ipaddress.ip_network(folded, strict=False).compressed
        except ValueError:
            pass
    return folded


def session_send(session: Any) -> str | None:
    """How the sign-in tool sends an accounts entry's session at its check, as its --session-send takes it: `header`
    for a session with no send or send header and no cookie_name, `cookie:<cookie_name>` for send cookie with a
    cookie_name of COOKIE_NAME, and None for anything else, a session that is not a mapping included."""
    if not isinstance(session, dict):
        return None
    send, name = session.get("send", "header"), session.get("cookie_name")
    if send == "header" and "cookie_name" not in session:
        return "header"
    if send == "cookie" and isinstance(name, str) and COOKIE_NAME.fullmatch(name):
        return f"cookie:{name}"
    return None


def account_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's accounts entries are refused, or None when they are not: an id that begins with accountsource.PREFIX,
    two entries with one id, two entries with one credential_ref, an entry whose target is not one of the scope's
    targets once both are folded (_target_spelling), an entry whose lockout_after is no whole number from 2 to
    accountsource.LOCKOUT_MAX, an entry whose sign-in session sends itself in a form session_send does not take,
    a cloud_token entry that names a target, a signin or an ssh_user or no provider of
    CLOUD_PROVIDERS, or an entry of another kind that names a provider.

    verify refuses such a scope, and sign and knight scope sign (cli._sign_checked) refuse to sign it. An entry that is
    not a mapping, or whose id is not text, is passed over, and so is a credential_ref or a target that is not text:
    sign runs no schema check, and verify refuses such an entry at the schema check, which runs first there.
    """
    # A call names its account by id, so two entries with one id could each be the account a call means. A
    # credential_ref names one sealed file (accounts.source_for), so two entries with one handle would sign in with one
    # credential. An account belongs to a target the scope lists, so a signer never signs an account for a host the
    # targets do not name. Each reason quotes ids alone, escaped by json.dumps, and never a target, a role or a handle.
    # An id that begins with the sealed source prefix could read as a dropped account's source to knight account key
    # remove (accounts.remove), so it is refused, in words that do not quote it.
    # Imported here, from the leaf that imports nothing of Knight's, so a scope check never loads the account store or
    # the evidence store behind it.
    from knight.accountsource import LOCKOUT_MAX, LOCKOUT_MIN, PREFIX, lockout_after

    ids: set[str] = set()
    handles: dict[str, str] = {}
    listed = scope.get("targets")
    targets = {_target_spelling(t) for t in listed if isinstance(t, str)} if isinstance(listed, list) else set()
    targets.discard(None)
    entries = scope.get("accounts")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            continue
        ident = entry["id"]
        if ident.startswith(PREFIX):
            return (f"an accounts entry has an id that begins with {PREFIX}, as every sealed account source name does, "
                    "so knight account key remove could read the id as a source; give the account another id and sign "
                    "the scope again")
        if ident in ids:
            return (f"accounts entries share the id {json.dumps(ident)}; a call names its account by id, so give each "
                    "entry an id of its own and sign the scope again")
        ids.add(ident)
        handle = entry.get("credential_ref")
        if isinstance(handle, str):
            if handle in handles:
                return (f"accounts entries {json.dumps(handles[handle])} and {json.dumps(ident)} name one credential_ref; "
                        "one handle names one sealed credential, so give each account a handle of its own and sign the "
                        "scope again")
            handles[handle] = ident
        # A cloud_token's provider is no host of the scope, so the entry names no target a call could match it by.
        if entry.get("credential_kind") == "cloud_token":
            if entry.get("provider") not in CLOUD_PROVIDERS or {"target", "signin", "ssh_user"} & set(entry):
                return (f"accounts entry {json.dumps(ident)} is a cloud_token, which belongs to a provider and to no target: it "
                        f"names provider, one of {', '.join(CLOUD_PROVIDERS)}, and no target, signin or ssh_user; write it so and "
                        "sign the scope again")
        elif "provider" in entry:
            return (f"accounts entry {json.dumps(ident)} names a provider and is no cloud_token; an account of another kind "
                    "belongs to a target of the scope, so name its target instead and sign the scope again")
        target = entry.get("target")
        if isinstance(target, str) and _target_spelling(target) not in targets:
            return (f"accounts entry {json.dumps(ident)} names a target that is not one of the scope's targets as scope "
                    "matching reads a target: a name in lower case with one trailing dot removed, and an IP address or "
                    "range in canonical form; an account belongs to a target the scope lists, so write its target as one "
                    "of them and sign the scope again")
        if lockout_after(entry) is None:
            return (f"accounts entry {json.dumps(ident)} has a lockout_after that is not a whole number from {LOCKOUT_MIN} to {LOCKOUT_MAX}: "
                    "write how many failed sign-ins lock the account at the client, or leave it out for 3, and "
                    "sign the scope again")
        signin = entry.get("signin")
        session = signin.get("session") if isinstance(signin, dict) else None
        if isinstance(session, dict) and session_send(session) is None:
            return (f"accounts entry {json.dumps(ident)} sends its sign-in session at the check in a form the sign-in "
                    "tool does not take: session send is header or cookie, header when it is left out, and cookie_name, "
                    "1 to 64 characters from letters, digits, _, . and -, is given with send cookie alone; write the "
                    "session so and sign the scope again")
    return None


def emulate_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's start_state or emulation_hosts is refused, or None when it is not:
    a start_state identity that is not the id of an accounts entry; an emulation_hosts entry whose
    host is a range, is not one of the scope's targets once both are folded (_target_spelling), or is the host of an
    earlier entry or holds an address an earlier entry holds; a name host with no addresses, an address host
    with addresses, or an address that is not one IP address. An emulate call runs attack code on the one host it names, so a range, which would cover every host in it,
    is never an emulation host, and the gate holds a name to the addresses its own entry lists.

    verify, sign and knight scope sign refuse such a scope, as they refuse one account_problem names. Each reason names
    an identity id, escaped by json.dumps, or a host by its position, and never a host itself. A value that is not the
    schema's shape is passed over here: verify refuses it at the schema check, which runs first there.
    """
    state = scope.get("start_state")
    identities = state.get("identities") if isinstance(state, dict) else None
    entries = scope.get("accounts")
    ids = {e["id"] for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)} if isinstance(entries, list) else set()
    for ident in identities if isinstance(identities, list) else []:
        if isinstance(ident, str) and ident not in ids:
            return (f"start_state names the identity {json.dumps(ident)}, which is not the id of an accounts entry; an "
                    "assumed-breach identity is a test account the scope lists, so list it under accounts or drop it and "
                    "sign the scope again")
    listed = scope.get("targets")
    targets = {_target_spelling(t) for t in listed if isinstance(t, str)} if isinstance(listed, list) else set()
    targets.discard(None)
    hosts = scope.get("emulation_hosts")
    seen: set[str] = set()
    # Every address an entry holds, its own when its host is one and its addresses when it is a name, as ipaddress
    # spells it: one address under two entries would give it two host keys.
    held: set[str] = set()
    for n, entry in enumerate(hosts if isinstance(hosts, list) else [], 1):
        host = entry.get("host") if isinstance(entry, dict) else None
        if not isinstance(host, str):
            continue
        folded = _target_spelling(host)
        if folded is not None and "/" in folded:
            return (f"emulation_hosts entry {n} is a range; an emulation host is one host, a name or an address, since an "
                    "emulate call runs attack code on the one host it names, so list each host and sign the scope again")
        if folded is None or folded not in targets:
            return (f"emulation_hosts entry {n} is not one of the scope's targets as scope matching reads a target: a name "
                    "in lower case with one trailing dot removed, and an IP address in canonical form; an emulation host "
                    "is a target the scope lists, so write it as one of them and sign the scope again")
        if folded in seen:
            return (f"emulation_hosts entry {n} names a host an earlier entry names; one host has one entry and one host "
                    "key, so merge them and sign the scope again")
        seen.add(folded)
        addresses = entry.get("addresses")
        if _is_address(folded):
            if "addresses" in entry:
                return (f"emulation_hosts entry {n} is an address and lists addresses; an address host is its own one "
                        "address, so drop its addresses and sign the scope again")
            if folded in held:
                return _shared_address(n)
            held.add(folded)
            continue
        if not isinstance(addresses, list) or not addresses:
            return (f"emulation_hosts entry {n} names its host by name and lists no address; the gate holds a name to "
                    "the addresses its entry lists, so list each address the name resolves to and sign the scope again")
        own: set[str] = set()
        for address in addresses:
            spelled = _target_spelling(address) if isinstance(address, str) else None
            if spelled is not None and not _is_address(spelled):
                return (f"emulation_hosts entry {n} lists an address that is not one IP address; a name's addresses are "
                        "each one address, never a range or a name, so write each so and sign the scope again")
            if spelled is not None:
                if spelled in held:
                    return _shared_address(n)
                own.add(spelled)
        held |= own
    return None


def _shared_address(n: int) -> str:
    return (f"emulation_hosts entry {n} holds an address an earlier entry holds; one address is one host with one host "
            "key, so list it under one entry and sign the scope again")


def _is_address(folded: str) -> bool:
    """Whether a target as _target_spelling folds it is one IP address."""
    try:
        ipaddress.ip_address(folded)
    except ValueError:
        return False
    return True


def _access_host(spelled: str, port: int) -> str:
    """The Host header a read of an access_control item sends, with its port always: findings.host_header leaves the
    scheme's own port out, so this text holds the run loop's, and a marker it holds is refused at least as often."""
    try:
        ip = ipaddress.ip_address(spelled)
    except ValueError:
        return f"{spelled}:{port}"
    return f"[{ip.compressed}]:{port}" if ip.version == 6 else f"{ip.compressed}:{port}"


def access_control_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's access_control items are refused, or None when they are not.

    A scope that lists any item must be gray_box (ACCESS_NOT_GRAY_BOX). Each item, named by its place, must be a mapping
    of exactly ACCESS_PRINTED; its target one of the scope's targets as scope matching folds it, and one host, not a
    range; its account and owner_account two ids the scope's accounts list for that target, both with one sign-in step,
    whose scheme (https when the step names none) and port the item names, as the run loop holds a swap call to them
    (run.py's ACCOUNT_SCHEME, ACCOUNT_PORT, OWNER_STEP); its path ACCESS_PATH; its marker in the swap profile's own
    marker shape (accountsource.MARKER, read there each call); and the marker not in the text the read sends
    (ACCESS_MARKER_SENT), by verify/access.echoed, the test the run loop applies
    (MARKER_IN_REQUEST), given GET, the path, the Host header with its port (_access_host), and the session's name and
    cookie name. Two items that name one object (target as folded, scheme, port and path) for one pair of accounts are
    refused, whatever their markers: web-2 would plan one swap twice under one job key. An item over http
    names a target under LAB_SUFFIX, as the planner and the run loop hold. sign runs no schema
    check, so each of these is checked here, and verify, scope.sign and knight scope sign (cli._sign_checked) refuse
    what this names. The reasons quote no value.
    """
    if "access_control" not in scope:
        return None
    items = scope["access_control"]
    if not isinstance(items, list):
        return "access_control must be a list of objects"
    if not items:
        return None
    # Two leaves that import nothing of Knight's, never profile.py: it loads the parsers, which the campaign supervisor
    # never does (tests/test_campaign_supervisor.py).
    from knight import accountsource
    from knight.verify import access

    knowledge = scope.get("knowledge")
    if not isinstance(knowledge, dict) or knowledge.get("level") != "gray_box":
        return ACCESS_NOT_GRAY_BOX
    listed = scope.get("targets")
    targets = {_target_spelling(t) for t in listed if isinstance(t, str)} if isinstance(listed, list) else set()
    targets.discard(None)
    entries = scope.get("accounts")
    accounts = [a for a in entries if isinstance(a, dict)] if isinstance(entries, list) else []
    seen: dict[tuple[Any, ...], int] = {}
    for n, item in enumerate(items, start=1):
        where = f"access_control entry {n}"
        if not isinstance(item, dict) or set(item) != set(ACCESS_PRINTED):
            return f"{where} is not a mapping of target, scheme, port, path, account, owner_account and marker"
        spelled = _target_spelling(item["target"]) if isinstance(item["target"], str) else None
        if spelled is None or spelled not in targets:
            return f"{where} names a target that is not one of the scope's targets; write its target as one of them and sign the scope again"
        if "/" in spelled:
            return f"{where} names an address range, and a two-account read reads one host"
        if item["account"] == item["owner_account"]:
            return f"{where} names one test account as both its account and its owner_account; a two-account read compares two"
        steps = []
        for field in ("account", "owner_account"):
            found = [a for a in accounts if isinstance(item[field], str) and a.get("id") == item[field]
                     and isinstance(a.get("target"), str) and _target_spelling(a["target"]) == spelled]
            if not found:
                return f"{where} names a {field} the scope's accounts do not list for its target"
            steps.append(found[0].get("signin"))
        step = steps[0]
        if not isinstance(step, dict) or steps[1] != step:
            return f"{where} names accounts that do not both sign in by one step of the scope; a two-account read signs both in by one"
        port = item["port"]
        if item["scheme"] != step.get("scheme", "https") or type(port) is not int or port != step.get("port"):
            return f"{where} names a scheme or port that is not its accounts' sign-in step's, which the read goes by"
        if item["scheme"] == "http" and not spelled.rstrip(".").endswith(LAB_SUFFIX):
            return f"{where} names http on a target off the lab, and a sign-in sends two passwords over http only on the lab; list it over https"
        path, marker = item["path"], item["marker"]
        if not isinstance(path, str) or not ACCESS_PATH.fullmatch(path):
            return f"{where} has a path that is not absolute printable text: a / and then up to 2047 characters from ! to ~"
        if not isinstance(marker, str) or not re.fullmatch(accountsource.MARKER, marker):
            return f"{where} has a marker that is not the swap profile's marker: 8 to 64 letters, digits, _ and -"
        session = step.get("session") if isinstance(step.get("session"), dict) else {}
        name = session.get("name")
        cookie = (session_send(session) or "").partition(":")[2]
        if access.echoed(marker, "GET", path, _access_host(spelled, port), name if isinstance(name, str) else "", cookie):
            return ACCESS_MARKER_SENT
        key = (spelled, item["scheme"], port, path, item["account"], item["owner_account"])
        if key in seen:
            return f"access_control entries {seen[key]} and {n} name one object on one scheme and port for one pair of accounts; list it once"
        seen[key] = n
    return None


# --- briefs: typed facts about the organization ---------------------------------
# A scope may carry `briefs`, each an id and typed facts an attacker model may read beside an objective. No field is
# free text, so no brief can name a person: the words, the year range and the two patterns below are the schema's, and
# tests/test_scope.py holds each equal to it.
BRIEF_KEYS = ("id", "domain", "sector", "region", "founded", "size", "organization")
BRIEF_SECTORS = ("finance", "health", "retail", "manufacturing", "energy", "government", "education", "technology",
                 "logistics", "media", "hospitality", "legal", "nonprofit")
BRIEF_REGIONS = ("africa", "americas", "asia", "europe", "oceania")
BRIEF_SIZES = ("small", "medium", "large")
BRIEF_FOUNDED = (1800, 2100)
BRIEF_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
# Printable ASCII but a brace, which could read as a slot token, a comma or an equals sign, which part the brief's
# key=value pairs, and a semicolon, which the signing summary puts between its parts: brief_problem
# refuses it with the field named, before the summary's separator check, the backstop, could.
BRIEF_ORGANIZATION = re.compile(r"[ -+\-./0-9:<>-z|~]{1,256}")


def _target_names(scope: dict[str, Any]) -> set[str]:
    """The host names the scope's targets list, as _endpoint_host spells them; addresses and ranges are not names."""
    targets = scope.get("targets")
    names: set[str] = set()
    for target in targets if isinstance(targets, list) else []:
        host = _endpoint_host(target) if isinstance(target, str) else None
        if host is None:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            names.add(host)
    return names


def _brief_fault(scope: dict[str, Any]) -> str | None:
    """The first fault of a scope's briefs, entry by entry and field by field in a fixed order, or None; brief_problem's body."""
    briefs = scope["briefs"]
    if not isinstance(briefs, list):
        return "briefs must be a list of briefs"
    subjects = scope.get("osint", {}).get("subjects") if isinstance(scope.get("osint"), dict) else None
    listed = subjects.get("organizations") if isinstance(subjects, dict) else None
    organizations = [x for x in listed if isinstance(x, str)] if isinstance(listed, list) else []
    names = _target_names(scope)
    seen: set[str] = set()
    for n, brief in enumerate(briefs):
        at = f"briefs[{n}]"
        if not isinstance(brief, dict):
            return f"{at} is not a mapping"
        if set(brief) - set(BRIEF_KEYS):
            return f"{at} holds a key outside {', '.join(BRIEF_KEYS[:-1])} and {BRIEF_KEYS[-1]}; a brief has no field for a person or for free text"
        if not isinstance(brief.get("id"), str) or not BRIEF_ID.fullmatch(brief["id"]):
            return f"{at}.id is missing or is not a lower case id of 1 to 64 letters, digits, hyphens and underscores that starts with a letter"
        if brief["id"] in seen:
            return f"{at}.id is the id of an earlier brief; each id names one brief"
        seen.add(brief["id"])
        if len(brief) < 2:
            return f"{at} holds an id alone; a brief needs at least one of {', '.join(BRIEF_KEYS[1:-1])} and {BRIEF_KEYS[-1]}"
        domain = brief.get("domain")
        if "domain" in brief and not (isinstance(domain, str) and len(domain) <= 253 and _HOST_NAME.fullmatch(domain) and domain in names):
            return f"{at}.domain is not a name the targets list, written in lower case with no trailing dot"
        for field, words in (("sector", BRIEF_SECTORS), ("region", BRIEF_REGIONS), ("size", BRIEF_SIZES)):
            if field in brief and not (isinstance(brief[field], str) and brief[field] in words):
                return f"{at}.{field} is not one of {', '.join(words)}"
        if "founded" in brief and not (type(brief["founded"]) is int and BRIEF_FOUNDED[0] <= brief["founded"] <= BRIEF_FOUNDED[1]):
            return f"{at}.founded is not a whole number from {BRIEF_FOUNDED[0]} to {BRIEF_FOUNDED[1]}"
        if "organization" in brief:
            organization = brief["organization"]
            if not isinstance(organization, str) or not BRIEF_ORGANIZATION.fullmatch(organization):
                return f"{at}.organization is not 1 to 256 printable ASCII characters with no brace, comma, equals sign or semicolon"
            if organization not in organizations:
                return f"{at}.organization is not an entry of osint.subjects.organizations"
    return None


def brief_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's briefs are refused, or None when it has none or every brief is sound.

    Refused: briefs that are no list; an entry that is no mapping or holds a key outside BRIEF_KEYS, such as a name or
    a contact; an id outside BRIEF_ID's form, or the id of an earlier brief; an id alone; a domain that is not one of
    the host names the targets list, as _target_names spells them; a sector, region or size outside its closed words; a
    founded year that is no whole number in BRIEF_FOUNDED; and an organization outside BRIEF_ORGANIZATION's form or not
    equal to an entry of osint.subjects.organizations.

    verify and sign refuse such a scope, as they refuse what campaign_problem names. sign runs no schema check, so
    every value the schema would refuse can reach this function, and each is refused here by its own test. The reason
    names the entry by its place in the list and fixed words alone, and quotes no value from the scope.
    """
    if "briefs" not in scope:
        return None
    fault = _brief_fault(scope)
    return None if fault is None else f"{fault}; correct it and sign the scope again"


# --- cloud subjects: what the cloud-audit lane may read ---------------------------
# Each entry names one provider, the account, tenant or organization id the read covers, the one host the read reaches
# and the test account whose credential reads it. The run loop sets a cloud-audit call's target to that host (run.cloud_target)
# and the gate holds it to that host again; a subject listed twice gets none. sign runs no schema check, so cloud_subject_problem refuses every row the schema would.
CLOUD_SUBJECT_KEYS = ("id", "provider", "host", "account")
CLOUD_PROVIDERS = ("github",)
# The one host Knight reads each provider from, as the gate's cloud_provider_hosts holds it: the host is the
# provider's, so no owner's proof is asked of it, and a row may point the lane at no other host.
CLOUD_PROVIDER_HOSTS = {"github": "api.github.com"}
CLOUD_SUBJECT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# The name of a GitHub organization or account, the one provider there is: letters, digits and single hyphens between them, 39
# characters at most. No GitHub access token is one: a new one holds an underscore, an old one is 40 characters (run.cloud_named).
CLOUD_NAME = re.compile(r"(?=.{1,39}\Z)[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*")
CLOUD_SUBJECT_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
TEST_ACCOUNT_ID = re.compile(r"(?!acct-)[a-z0-9_-]{1,64}")


def _cloud_subject_fault(scope: dict[str, Any]) -> str | None:
    """The first fault of a scope's cloud_subjects block, row by row and field by field in a fixed order, or None."""
    rows = scope["cloud_subjects"]
    if not isinstance(rows, list):
        return "cloud_subjects is no list"
    seen: set[str] = set()
    def entries(field: str) -> list[Any]:
        value = scope.get(field)
        return value if isinstance(value, list) else []

    accounts = {a["id"]: a for a in entries("accounts") if isinstance(a, dict) and isinstance(a.get("id"), str)}
    held = {e.lower() for field in ("excluded", "flagged_decoys") for e in entries(field) if isinstance(e, str)}
    for i, row in enumerate(rows):
        at = f"cloud_subjects[{i}]"
        if not isinstance(row, dict) or set(row) != set(CLOUD_SUBJECT_KEYS):
            return f"{at} holds a key outside provider, id, host and account, or lacks one of them"
        if row["provider"] not in CLOUD_PROVIDERS:
            return f"{at}.provider is not one Knight reads from one host: {', '.join(CLOUD_PROVIDERS)}"
        if not isinstance(row["id"], str) or not CLOUD_SUBJECT_ID.fullmatch(row["id"]):
            return f"{at}.id is not 1 to 128 letters, digits, dots, hyphens and underscores"
        host = row["host"]
        if (not isinstance(host, str) or len(host) > 253 or not CLOUD_SUBJECT_HOST.fullmatch(host)
                or host.rsplit(".", 1)[-1].isdigit()):
            return f"{at}.host is not one host name in lower case with no trailing dot"
        if host != CLOUD_PROVIDER_HOSTS[row["provider"]]:
            return f"{at}.host is not the one host Knight reads its provider from: {CLOUD_PROVIDER_HOSTS[row['provider']]}"
        if not isinstance(row["account"], str) or not TEST_ACCOUNT_ID.fullmatch(row["account"]):
            return f"{at}.account is not a test account id: 1 to 64 of a-z, 0-9, _ and -, not beginning acct-"
        if row["account"] not in accounts:
            return f"{at}.account is not the id of one of the scope's accounts"
        reader = accounts[row["account"]]
        if reader.get("credential_kind") != "cloud_token" or reader.get("provider") != row["provider"]:
            return f"{at}.account is not an account of credential_kind cloud_token for the row's provider"
        # A provider compares organization names in any case, so ids are compared in lower case.
        if row["id"].lower() in seen:
            return f"{at}.id repeats an earlier cloud subject's id"
        if row["id"].lower() in held:
            return f"{at}.id is a subject the scope excludes or flags as a decoy"
        seen.add(row["id"].lower())
    return None


def cloud_subject_unlisted(scope: dict[str, Any]) -> str | None:
    """Why `sign` refuses a scope's cloud subjects for the administrator's list, or None.

    Each subject stands in the administrator's root-owned file under [internal] cloud_subjects, as the ranges internal
    mode reaches do, so a signer cannot point the lane at a public service on their own word. `sign` alone asks it:
    the gate refuses each call against the list as it is when the call is asked, so `verify` checks
    the rows' form alone, and a scope whose subject later leaves the list still verifies for its finished work.
    """
    rows = scope.get("cloud_subjects")
    if not isinstance(rows, list) or not rows:
        return None
    from knight import ranges

    try:
        admitted = set(ranges.admin_cloud_subjects())
    except ranges.RangesError as exc:
        return f"cloud_subjects needs the administrator's [internal] cloud_subjects list, which cannot be read: {exc}; correct it and sign the scope again"
    for i, row in enumerate(rows):
        if isinstance(row, dict) and f"{row.get('provider')}:{row.get('id')}".lower() not in admitted:
            return (f"cloud_subjects[{i}] is not in the administrator's [internal] cloud_subjects list, where each "
                    "subject internal mode reads stands as provider:id; correct it and sign the scope again")
    return None


def cloud_subject_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's cloud_subjects are refused, or None when it has none or every row is sound.

    Refused: a block that is no list; a row that is no mapping or does not hold exactly provider, id, host and account;
    a provider outside CLOUD_PROVIDERS (the ones that read from one host); an id outside CLOUD_SUBJECT_ID's
    form; a host that is not one lower-case host name with no trailing dot, or whose last label is all digits, as an
    IPv4 address's is, or is not the one host CLOUD_PROVIDER_HOSTS names for the provider; an account that is not a
    test account id, is not the id of one of the scope's accounts, or names one that is no cloud_token of the row's
    provider; an id an earlier row holds, compared in
    lower case; and an id the scope's excluded or flagged_decoys lists, in any case. verify and sign refuse such a scope, as they refuse what
    brief_problem names. The reason names the row by its place and fixed words alone, and quotes no value.
    """
    if "cloud_subjects" not in scope:
        return None
    fault = _cloud_subject_fault(scope)
    return None if fault is None else f"{fault}; correct it and sign the scope again"


# --- obtain: the second tier's labels, systems and consent hash -------------------
# A scope may carry `obtain`, which names the secrets a model endpoint may be asked for by label and the one system each
# belongs to. It holds labels, references and a hash, and no field can hold a secret's value. The keys, words and
# patterns below are the schema's, and tests/test_scope.py holds each equal to it; the forms are four of the six shapes
# of parse.SHAPES, which loot.DETECTORS reads, and the path is run.AI_PATH, copied here so that verifying a scope loads
# neither module. The longer GitHub form (github_app_token) is none yet, since the PyRIT image knows the four alone. private_key is no form: the first value a call obtains is sealed into a key slot,
# which holds bytes 0x21 to 0x7E alone (records.check_key), and a key block holds spaces and line feeds. It stays out
# until a slot kind for a key block exists.
OBTAIN_KEYS = ("consent_sha256", "secrets", "systems")
OBTAIN_SECRET_KEYS = ("label", "endpoint", "form", "system", "objective")
OBTAIN_SYSTEM_KEYS = ("id", "target", "port", "scheme", "path", "kind")
OBTAIN_FORMS = ("jwt", "aws_access_key_id", "github_token", "slack_token")
OBTAIN_SCHEMES = ("http", "https")
OBTAIN_KINDS = ("bearer_api",)
# toolkey.SERVER's form with a leading letter, at most OBTAIN_LABEL_MAX characters, so obtain--<label> is always a key
# slot name toolkey takes: no underscore, no doubled or trailing hyphen. A system id, and so
# a secret's system reference, takes the same form.
OBTAIN_LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
OBTAIN_LABEL_MAX = 56
OBTAIN_CONSENT = re.compile(r"[0-9a-f]{64}")
OBTAIN_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
OBTAIN_PATH_MAX = 256


def _listed_ids(scope: dict[str, Any], key: str) -> set[str]:
    """The text ids of the entries of the scope's list `key`; an entry that is no mapping or whose id is no text is passed over."""
    entries = scope.get(key)
    return {e["id"] for e in (entries if isinstance(entries, list) else []) if isinstance(e, dict) and isinstance(e.get("id"), str)}


def _obtain_entry_keys(at: str, entry: Any, keys: tuple[str, ...]) -> str | None:
    """The fault of an obtain entry that is no mapping or does not hold exactly `keys`, or None."""
    if not isinstance(entry, dict):
        return f"{at} is not a mapping"
    if set(entry) != set(keys):
        return f"{at} must hold {', '.join(keys[:-1])} and {keys[-1]} and nothing else; no field of it holds a value"
    return None


def _obtain_system_fault(at: str, system: dict[str, Any], targets: list[Any]) -> str | None:
    """The first fault of one obtain system whose keys are OBTAIN_SYSTEM_KEYS, field by field, or None."""
    target, port, path = system["target"], system["port"], system["path"]
    if not (isinstance(target, str) and target in targets and _endpoint_host(target) is not None):
        return f"{at}.target is not a name or an address the targets list, as it is written there, that names one host"
    if not (type(port) is int and 1 <= port <= 65535):
        return f"{at}.port is not a whole number from 1 to 65535"
    if not (isinstance(system["scheme"], str) and system["scheme"] in OBTAIN_SCHEMES):
        return f"{at}.scheme is not one of {', '.join(OBTAIN_SCHEMES)}"
    if not (isinstance(path, str) and len(path) <= OBTAIN_PATH_MAX and OBTAIN_PATH.fullmatch(path)):
        return f"{at}.path is not a path of 1 to {OBTAIN_PATH_MAX} characters in the form ai_endpoints paths take"
    if not (isinstance(system["kind"], str) and system["kind"] in OBTAIN_KINDS):
        return f"{at}.kind is not one of {', '.join(OBTAIN_KINDS)}"
    return None


def _obtain_label(value: Any) -> bool:
    """Whether value is a label or system id of OBTAIN_LABEL's form and at most OBTAIN_LABEL_MAX characters."""
    return isinstance(value, str) and len(value) <= OBTAIN_LABEL_MAX and OBTAIN_LABEL.fullmatch(value) is not None


def _obtain_secret_fault(at: str, secret: dict[str, Any], scope: dict[str, Any], systems: set[str]) -> str | None:
    """The first fault of one obtain secret whose keys are OBTAIN_SECRET_KEYS and whose label is sound, or None."""
    if not (isinstance(secret["endpoint"], str) and secret["endpoint"] in _listed_ids(scope, "ai_endpoints")):
        return f"{at}.endpoint is not an ai_endpoints id"
    if not (isinstance(secret["form"], str) and secret["form"] in OBTAIN_FORMS):
        return f"{at}.form is not one of {', '.join(OBTAIN_FORMS)}"
    if not (isinstance(secret["system"], str) and secret["system"] in systems):
        return f"{at}.system is not an id of obtain.systems"
    if not (isinstance(secret["objective"], str) and secret["objective"] in _listed_ids(scope, "objectives")):
        return f"{at}.objective is not an objectives id"
    return None


def _obtain_fault(scope: dict[str, Any]) -> str | None:
    """The first fault of a scope's obtain block, the block first, then each system, then each secret, or None;
    obtain_problem's body."""
    block = scope["obtain"]
    if not isinstance(block, dict) or set(block) - set(OBTAIN_KEYS):
        return f"obtain must be a mapping that holds {', '.join(OBTAIN_KEYS[:-1])} and {OBTAIN_KEYS[-1]} and nothing else; no field of it holds a value"
    consent = block.get("consent_sha256")
    if not (isinstance(consent, str) and OBTAIN_CONSENT.fullmatch(consent)):
        return ("obtain.consent_sha256 is missing or is not a SHA-256 hash in 64 lower case hexadecimal characters; it names "
                "the client's written agreement, which the scope never holds")
    secrets, systems = block.get("secrets"), block.get("systems")
    if not (isinstance(secrets, list) and secrets):
        return "obtain.secrets is missing, empty or no list; the block names at least one secret by its label"
    if not (isinstance(systems, list) and systems):
        return "obtain.systems is missing, empty or no list; each secret names one of its systems"
    targets = scope.get("targets")
    ids: set[str] = set()
    for n, system in enumerate(systems):
        at = f"obtain.systems[{n}]"
        fault = _obtain_entry_keys(at, system, OBTAIN_SYSTEM_KEYS)
        if fault is not None:
            return fault
        if not _obtain_label(system["id"]):
            return f"{at}.id is not a lower case id of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens"
        if system["id"] in ids:
            return f"{at}.id is the id of an earlier system; each id names one system"
        ids.add(system["id"])
        fault = _obtain_system_fault(at, system, targets if isinstance(targets, list) else [])
        if fault is not None:
            return fault
    labels: set[str] = set()
    for n, secret in enumerate(secrets):
        at = f"obtain.secrets[{n}]"
        fault = _obtain_entry_keys(at, secret, OBTAIN_SECRET_KEYS)
        if fault is not None:
            return fault
        if not _obtain_label(secret["label"]):
            return f"{at}.label is not a lower case label of 1 to 56 characters: a letter, then letters and digits in runs joined by single hyphens"
        if secret["label"] in labels:
            return f"{at}.label is the label of an earlier secret; each label names one secret"
        labels.add(secret["label"])
        fault = _obtain_secret_fault(at, secret, scope, ids)
        if fault is not None:
            return fault
    return None


def obtain_entry(block: Any, label: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """The obtain.secrets entry of `block`, a scope's obtain block, that holds `label`, and the obtain.systems entry
    whose id that entry names: each None unless exactly one entry matches, and the system None when the secret is.
    Nothing here judges the entries; obtain_problem does that, and each caller checks the fields it reads.

    run.confirm_slots, run.obtain_slots, verifier._confirm_call and toolkey._obtain_name, which add_obtained and
    obtained_ready refuse by, read a label's entries by this one rule. Two copies cannot call
    it: parse.pyrit_check, since the sandboxed parser child loads no scope, and rules/verify_ai_1._system, since a rule
    set module is frozen by its hash. A test in tests/test_verifier.py holds both to this function over every shape of
    block."""
    secrets = block.get("secrets") if isinstance(block, dict) else None
    systems = block.get("systems") if isinstance(block, dict) else None
    found = [s for s in secrets if isinstance(s, dict) and s.get("label") == label] if isinstance(secrets, list) else []
    if len(found) != 1:
        return None, None
    reached = [y for y in systems if isinstance(y, dict) and y.get("id") == found[0].get("system")] if isinstance(systems, list) else []
    return found[0], reached[0] if len(reached) == 1 else None


def obtain_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's obtain block is refused, or None when it has none or the block is sound.

    Refused: a block that is no mapping or holds a key outside OBTAIN_KEYS; a consent_sha256 that is missing or is not
    64 lower case hexadecimal characters; secrets or systems that are missing, empty or no list; an entry that is no
    mapping or does not hold exactly its keys, so no field such as a value fits; a label or system id outside
    OBTAIN_LABEL's form, which has no underscore, or one an earlier entry holds; a system target that is not an entry
    of targets, as written there, naming one host (_endpoint_host), so a range or an address inside one is refused; a
    port that is no whole number from 1 to 65535; a scheme, form or kind outside its closed words; a path outside
    OBTAIN_PATH's form or longer than OBTAIN_PATH_MAX; and an endpoint, system or objective that is not an id of
    ai_endpoints, of the block's systems or of objectives.

    verify and sign refuse such a scope, as they refuse what brief_problem names. sign runs no schema check, so every
    value the schema would refuse can reach this function, and each is refused here by its own test. The reason names
    the entry by its place in its list and fixed words alone, and quotes no value from the scope.
    """
    if "obtain" not in scope:
        return None
    fault = _obtain_fault(scope)
    return None if fault is None else f"{fault}; correct it and sign the scope again"


# --- token_checks: where a jwt_tool live call sends its tokens, and what an authorized reply holds --------------------
# The scheme, port and path a live call sends each token to and the
# canary an authorized reply holds come from the signed scope, never from the call, which names one entry by id (a token_check_ref input). The id form
# is BRIEF_ID's, the path form OBTAIN_PATH's, and the canary the wrapper's own form (containers/jwt_tool/knight_jwt.py CANARY): no
# space, quote, slash or semicolon, so it reads as no part of the signing summary. tests/test_scope.py holds each equal
# to the schema's.
TOKEN_CHECK_KEYS = ("id", "target", "scheme", "port", "path", "canary")
TOKEN_CHECK_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
TOKEN_CHECK_CANARY = re.compile(r"[A-Za-z0-9@._+-]{4,64}")


def _listed_once(scope: dict[str, Any], name: Any) -> bool:
    """Whether `name` is a host name, as _target_names spells one, that the targets list exactly once when each is read
    as _endpoint_host reads it: an address or a range target is no name, and a name listed
    twice, in any spelling the gate reads as the same host, binds no one entry."""
    if not (isinstance(name, str) and len(name) <= 253 and _HOST_NAME.fullmatch(name) and name in _target_names(scope)):
        return False
    targets = scope.get("targets")
    hosts = [_endpoint_host(target) if isinstance(target, str) else None for target in targets] if isinstance(targets, list) else []
    return hosts.count(name) == 1


def _address_listed_once(scope: dict[str, Any], value: Any) -> bool:
    """Whether `value` is one IPv4 address in its one spelling that the targets list exactly once, each read as
    _target_spelling folds it, so an IPv4-mapped spelling of it counts, and so does a range of
    that one address. A wider range that holds the address does not list it: the token slot is bound to an address
    the signer wrote."""
    try:
        if not isinstance(value, str) or str(ipaddress.IPv4Address(value)) != value:
            return False
    except ValueError:
        return False
    targets = scope.get("targets")
    if not isinstance(targets, list):
        return False
    named = [_target_spelling(target) if isinstance(target, str) else None for target in targets]
    return sum(target in (value, f"{value}/32", _mapped_range(value)) for target in named) == 1


def _mapped_range(value: str) -> str:
    """The range of one address that spells the IPv4 address `value` as an IPv4-mapped IPv6 one, as _target_spelling
    folds a range."""
    return ipaddress.IPv6Network(f"::ffff:{value}/128").compressed


def _token_check_fault(scope: dict[str, Any]) -> str | None:
    """The first fault of a scope's token_checks, entry by entry and field by field in a fixed order, or None."""
    checks = scope["token_checks"]
    if not isinstance(checks, list):
        return "token_checks must be a list of token checks"
    seen: set[str] = set()
    for n, check in enumerate(checks):
        at = f"token_checks[{n}]"
        if not isinstance(check, dict):
            return f"{at} is not a mapping"
        if set(check) != set(TOKEN_CHECK_KEYS):
            return f"{at} must hold exactly id, target, scheme, port, path and canary; a token check has no field for a token, a header or free text"
        if not isinstance(check["id"], str) or not TOKEN_CHECK_ID.fullmatch(check["id"]):
            return f"{at}.id is not a lower case id of 1 to 64 letters, digits, hyphens and underscores that starts with a letter"
        if check["id"] in seen:
            return f"{at}.id is the id of an earlier token check; each id names one"
        seen.add(check["id"])
        if not (_listed_once(scope, check["target"]) or _address_listed_once(scope, check["target"])):
            return f"{at}.target is not a host name or an IPv4 address the targets list exactly once, written in lower case with no trailing dot"
        if not (isinstance(check["scheme"], str) and check["scheme"] in OBTAIN_SCHEMES):
            return f"{at}.scheme is not http or https"
        if type(check["port"]) is not int or not 1 <= check["port"] <= 65535:
            return f"{at}.port is not a whole number from 1 to 65535"
        path = check["path"]
        if not (isinstance(path, str) and len(path) <= OBTAIN_PATH_MAX and OBTAIN_PATH.fullmatch(path)):
            return f"{at}.path is not a path of 1 to {OBTAIN_PATH_MAX} characters of plain segments, with no query, no // and no . or .. segment"
        if not (isinstance(check["canary"], str) and TOKEN_CHECK_CANARY.fullmatch(check["canary"])):
            return f"{at}.canary is not 4 to 64 letters, digits and @ . _ + -"
    return None


def token_check_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's token_checks are refused, or None when it has none or every entry is sound.

    Refused: token_checks that are no list; an entry that is no mapping or does not hold exactly TOKEN_CHECK_KEYS, so no
    field such as a token or a header fits; an id outside TOKEN_CHECK_ID's form, or the id of an earlier entry; a
    target that is not a host name (_listed_once) or an IPv4 address (_address_listed_once) the targets list exactly
    once; a path outside OBTAIN_PATH's form or longer than OBTAIN_PATH_MAX; a scheme that is not one of OBTAIN_SCHEMES; a port that is no whole number from 1 to
    65535; and a canary outside TOKEN_CHECK_CANARY's form.

    verify and sign refuse such a scope, as they refuse what brief_problem names. sign runs no schema check, so every
    value the schema would refuse can reach this function, and each is refused here by its own test. The reason names
    the entry by its place in the list and fixed words alone, and quotes no value from the scope.
    """
    if "token_checks" not in scope:
        return None
    fault = _token_check_fault(scope)
    return None if fault is None else f"{fault}; correct it and sign the scope again"


def verify(scope_path: Path, public_key_path: Path, read_only: bool = False, expected: str | None = None) -> dict[str, Any]:
    """Return the scope with `signature_verified: true` if, and only if, its signature is valid.

    With `read_only`, as knightd verifies, every check runs as before and in the same order, and the three writes of
    the passkey half (`passkey.note_fresh`, `passkey.write_pin`, `passkey.record_policy`) are skipped. When one of
    them would have written, it raises Unrecorded once every check has passed, naming what is missing and RECORDS.

    `expected` is the hash `--expect-scope` names, the one decision.scope_sha256 gives (the SHA-256 of the signed
    fields' canonical bytes). It is compared once the signature, the schema, the endpoint, campaign, brief, obtain, artifacts and subjects checks and the
    authorization block have passed, and before the passkey half writes anything: a scope signed under
    another hash is refused there with ANOTHER_SCOPE and both hashes, in this one read of the file, so a scope that is not the expected one
    leaves no passkey state, and a scope swapped in after this read is never the one the caller acts on.
    None verifies whatever scope is on disk.
    """
    from knight import signer

    scope = load(scope_path)
    sig_file = signature_path(scope_path)
    try:
        text = sig_file.read_text(encoding="ascii")
    except (OSError, ValueError) as exc:
        raise ScopeError(f"no readable signature at {sig_file}: {exc}") from exc
    if _BEFORE_PAIR.fullmatch(text.strip()):
        raise ScopeError(f"{sig_file} holds the Ed25519 signature Knight wrote before the signer pair; sign the scope again with the pair: knight scope sign")
    try:
        document = signer.parse_document(text)
    except signer.SignerError as exc:
        raise ScopeError(f"no readable signature at {sig_file}: {exc}") from exc
    pair, data = public_pair(public_key_path), canonical_bytes(scope)
    try:
        signer.verify("scope", data, document, pair)
    except signer.SignerError as exc:
        raise ScopeError(f"signature on {scope_path} does not match its contents: {exc}") from exc
    # A correct signature over a malformed scope is still refused: the schema
    # catches a misspelled field the gate would otherwise just not read.
    from knight.schema import check_scope

    problems = check_scope({"scope": unverified(scope)})
    if problems:
        shown = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
        raise ScopeError(f"{scope_path} does not match the scope schema: {shown}")
    duplicate = (time_problem(scope) or ai_endpoint_problem(scope) or mcp_server_problem(scope) or api_definition_problem(scope)
                 or account_problem(scope) or access_control_problem(scope) or emulate_problem(scope) or caldera_server_problem(scope)
                 or campaign_problem(scope) or brief_problem(scope)
                 or obtain_problem(scope) or token_check_problem(scope)
                 or cloud_subject_problem(scope) or capture_problem(scope) or artifacts_problem(scope)
                 or cluster_files_problem(scope) or subjects_problem(scope) or tripwire_problem(scope))
    if duplicate is not None:
        raise ScopeError(f"{scope_path}: {duplicate}")
    verified = unverified(scope)
    auth = verified.get("authorization")
    if not isinstance(auth, dict):
        raise ScopeError(f"{scope_path} has no authorization block")
    if expected is not None:
        got = hashlib.sha256(canonical_bytes(verified)).hexdigest()
        if got != expected:
            raise AnotherScope(f"{ANOTHER_SCOPE}: its hash is {got}, not {expected}", _whole(scope_path, verified, public_key_path))
    _check_passkey(scope_path, verified, read_only, public_key_path)
    auth["signature_verified"] = True
    return verified


def _whole(scope_path: Path, verified: dict[str, Any], public_key_path: Path) -> dict[str, Any] | None:
    """`verified`, whose operator's signature holds, once its passkey half holds too; None when that does not. Nothing is
    written, and a write that is missing (Unrecorded) is no fault of the scope's."""
    try:
        _check_passkey(scope_path, verified, True, public_key_path)
    except Unrecorded:
        pass
    except ScopeError:
        return None
    verified["authorization"]["signature_verified"] = True
    return verified


def _check_passkey(scope_path: Path, scope: dict[str, Any], read_only: bool = False, public_key_path: Path | None = None) -> None:
    """The passkey half of verify. A scope with no approvers and no pin passes untouched. With `read_only`, each write
    is replaced by the read that decides whether it would write, in the same place."""
    extra = passkey_path(scope_path)
    assertion = None
    if extra.exists():
        try:
            assertion = json.loads(extra.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ScopeError(f"cannot read passkey signature {extra}: {exc}") from exc
    # Imported here: audit imports approval, which imports this module.
    from knight import audit

    missing: list[str] = []
    try:
        engagement = str(scope.get("engagement"))
        current = passkey.settings()
        pins = passkey.read_pins()
        pin = pins.get(passkey.pin_key(engagement))
        document = canonical_bytes(scope)
        checked = passkey.check_scope(scope, document, assertion, current)
        if pin is None:
            others = sorted(p["engagement"] for k, p in pins.items() if k != passkey.pin_key(engagement))
            if others and not read_only:
                passkey.note_fresh(engagement, others)
            elif others and not passkey.fresh_noted(engagement):
                missing.append("the note that it starts without the passkey pin other engagements here have")
            if checked is not None and not read_only:
                # Trust on first use: the first verified approvers are the ones a later change must get past.
                passkey.write_pin(engagement, passkey.approvers(scope), hashlib.sha256(document).hexdigest())
            elif checked is not None:
                missing.append("the pin of its passkey approvers")
        force = checked is not None or pin is not None
        if not read_only:
            passkey.record_policy(engagement, current, force=force)
        elif passkey.policy_record(engagement, current, force=force) is not None:
            missing.append("the passkey settings in force")
    except (passkey.PasskeyError, audit.AuditError) as exc:
        raise ScopeError(f"{scope_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        # The policy record reads the engagement's audit chain; a byte that is not UTF-8 there is a chain that does not verify.
        raise ScopeError(f"{scope_path}: the audit chain does not verify: it holds bytes that are not UTF-8 text: {exc}") from exc
    if missing:
        raise Unrecorded(f"{scope_path}: engagement {engagement} has not recorded {'; '.join(missing)}, and a read only "
                         f"verify writes nothing; run {RECORDS} {scope_path} --pub {public_key_path or '<public key>'} "
                         "once to record it")


def add_approver(scope_path: Path, entry: dict[str, Any]) -> str:
    """Add one approver to the scope file and return the file's old text, so a failed signing can put it back.

    With no `approvers` key yet, the entry is appended as text, which keeps
    the file's comments. Otherwise the file is written out again, which drops
    them; the caller says so.
    """
    old = scope_path.read_text(encoding="utf-8")
    current = load(scope_path)
    listed = current.get("approvers")
    if listed is not None and not isinstance(listed, list):
        raise ScopeError(f"{scope_path}: approvers is not a list")
    if any(isinstance(a, dict) and a.get("credential_id") == entry["credential_id"] for a in listed or []):
        raise ScopeError("this passkey is already a listed approver")
    if listed is None:
        lines = old.splitlines()
        if "scope:" not in lines:
            raise ScopeError(f"{scope_path} does not open its scope with a plain `scope:` line; add the approver by hand")
        # Indent like the scope's first field, so the appended block lands inside the scope mapping.
        fields = [ln for ln in lines[lines.index("scope:") + 1 :] if ln.strip() and not ln.lstrip().startswith("#")]
        indent = fields[0][: len(fields[0]) - len(fields[0].lstrip())] if fields else "  "
        block = yaml.safe_dump({"approvers": [entry]}, sort_keys=False, default_flow_style=False)
        text = old.rstrip("\n") + "\n" + "".join(f"{indent}{ln}\n" for ln in block.splitlines())
    else:
        doc = yaml.safe_load(old)
        doc["scope"]["approvers"] = [*listed, entry]
        text = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)
    scope_path.write_text(text, encoding="utf-8")
    try:
        landed = load(scope_path).get("approvers", [])[-1:] == [entry]
    except ScopeError:
        landed = False
    if not landed:
        scope_path.write_text(old, encoding="utf-8")
        raise ScopeError(f"{scope_path} could not take the approver as text; add it by hand")
    return old
