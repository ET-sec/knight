#!/usr/bin/env python3
"""Check a Knight engagement bundle with this one file and a plain Python.

Run it as:  python3 -I knight_check.py folder
       or:  python3 -I knight_check.py --require-witness folder

Run it as a file, as above, and never with -m. The -I keeps Python from reading its environment and from importing
anything out of this file's own folder. Without it this file still takes its own folder off the import path before it
imports anything, so a file planted beside it is not loaded; it cannot do that for -m, or for a Python whose
environment someone else set up.

The folder is the one the operator handed over, in the bundle format knight.bundle/1 (decision 0047 in the Knight
repository is its specification). This file imports nothing outside Python's standard library and nothing from Knight.
It opens no socket, starts no program and writes no file. It needs Python 3.8 or later.

The bundle is read as hostile input. No link is followed. A file is reached through the handle of its folder where the
system has such handles, so a folder swapped for a link during the run leads nowhere. Nothing outside the folder is
read but this file itself, to say when the bundle's copy of it is another file. Each file is read once and held to a
size cap, and every value that came from the bundle is cleaned before it is printed, so nothing in a bundle can move
the cursor, clear the screen or write a line of its own. This tool cuts a long line into rows itself: no row is longer
than 76 characters, every row after the first of a line opens with four spaces, and a value from the bundle is printed
with no colon, so on a terminal of any width no row reads as a line of this tool's own unless it is one.

A copy of this file inside a bundle is covered only by the manifest the operator made. A reader who does not take the
operator's word gets this file from the Knight project and runs that one.

Every run that names a folder ends with the list of what this tool cannot check, and then with one of two sentences:
"every check this tool can make held" or "N checks did not hold". The exit status is 0 when every check held, 1 when
one did not, and 2 when the folder or its manifest cannot be read.

What it checks:
- files: every file the manifest lists is in the bundle with the SHA-256 the manifest names, and the bundle holds no
  file the manifest does not list, outside the two witness files.
- chain: every entry of the audit chain has its number, follows the entry before it and has the hash of its own
  content, as Knight's own verify checks them; the chain has the count and the head the manifest names; and every entry
  names this engagement. It then prints what the chain records: calls by status, each refused call with its reasons,
  refused submissions by reason code, replays by verdict, halts and resumes.
- operator key: public/operator.pub.pem is one ed25519 public key in a Privacy Enhanced Mail (PEM) file, and its
  fingerprint is the one the manifest names.
  The fingerprint is printed for a person to compare with the engagement letter, on a row of its own under its label.
- manifest signature: the operator's key signed a statement that names this manifest by the SHA-256 of its bytes, this
  engagement and this chain head, and that says it is a bundle statement.
- scope: the operator's key signed the bytes of scope/scope.canonical.json, which name this engagement. The YAML file
  beside it is for a person to read; this tool reads no YAML and does not compare the two.
- report: the operator's key signed a statement that names this report file by its SHA-256 as the full tier; the
  report's header names a head the chain holds with that hash, the SHA-256 of notes.yaml and the SHA-256 of the signed
  scope bytes; and the statement names that same head and notes file.
- signed entries: every chain entry that carries a signature is signed by the operator's key over a statement that
  names this engagement and is no signed scope, and an entry of a kind Knight always signs fails when it carries none
  or when its statement is not one of that kind.
- the report's entries: a report_rendered entry names this report file with the head, renderer, notes file and scope
  its header names, and a report_signed entry holds the statement of the report's signature file.
- evidence index: every row of the report's evidence index names chain entries, at or before the report's head, with
  the hashes the chain holds there.
- witness: when the folder holds one, it is an OpenSSH signature over the bytes of manifest.json, made under the
  namespace knight-bundle by the key in witness/client.pub. An ssh-ed25519 key is verified here, and once its signature
  verified the key's fingerprint is printed for the reader to compare with the key their own client holds. For another
  key type the signature file is still read and held to that key and that namespace, the type is named, the key is
  named as the key the file claims, and the ssh-keygen command to run by hand, with the key the reader's own client
  gave them, is printed: until that command passes, the witness bounds nothing, so a witness this tool did not verify
  is a check that did not hold. With no witness the
  first lines say so, and --require-witness makes a missing witness a failure too.

It carries its own ed25519 signature check, written from RFC 8032 (section 5.1) in plain Python. It only verifies: it
makes no signature and holds no secret, so it has nothing to keep and its speed tells nobody anything.
"""
import sys

# This file may be run from a folder someone else made, such as the bundle it checks. Python puts the folder of the
# script it runs first on its import path, so a file there named like a standard module would be loaded in that
# module's place, before the first check. That folder is taken off the path here, before anything else is imported,
# with `sys` alone, which Python always has loaded. Under -I, or -P from Python 3.11 on, Python never puts the folder
# there, so nothing is taken off. This is also why the file has no `from __future__` line: that is an import too.
if __name__ == "__main__" and sys.path:
    try:
        _guarded = bool(sys.flags.isolated or sys.flags.safe_path)
    except AttributeError:  # before Python 3.11 there is no safe_path
        _guarded = bool(sys.flags.isolated)
    if not _guarded:
        del sys.path[0]

import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402

FORMAT = "knight.bundle/1"
USAGE = "usage: python3 -I knight_check.py [--require-witness] DIR"
REQUIRE_WITNESS = "--require-witness"
# The caps a hostile bundle is held to: the bytes read of the chain, of any other listed file, of the manifest and of a
# witness file, the entries a folder walk reads, the characters of one value shown, the reasons shown of one refused
# call, the lines one check prints, and the keys one count names. The chain is the one file that grows with an
# engagement, so it alone has the large cap; a report, a scope or a page of a few mebibytes is already far past any
# Knight writes.
MAX_CHAIN = 64 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_WITNESS = 64 * 1024
MAX_FILES = 64
MAX_SHOWN = 200
# The most characters of one row of output, and what opens every row after the first of a line cut into rows. No row is
# longer than the two together, 76 characters, so a terminal of 76 columns or more wraps nothing this tool writes.
WIDTH = 72
CONTINUED = "    "
# Some values from a bundle are printed as they are, since the pattern each was held to allows only letters, digits and
# a few marks: a path, the engagement id, a word of the chain, a key type, a claim id. Such a value is cut to MAX_PLAIN
# characters, so none holds the 64 of a fingerprint, and it opens with the character STAYS: the writer never cuts a
# line at the space before that character, so the value stays on a row with the word of this tool's own before it.
# The character itself is never written.
MAX_PLAIN = 48
STAYS = "\x1f"
MAX_REASONS = 8
MAX_LINES = 20
MAX_KEYS = 32
# The most rows the lines that name refused calls take together, whatever the chain holds.
MAX_ROWS = 60
MAX_COUNT = 10 ** 9
# The most digits of a whole number in any JSON this tool reads. Knight writes none longer (a 64 bit number has 20).
MAX_DIGITS = 20

MANIFEST = "manifest.json"
MANIFEST_SIG = "manifest.sig.json"
# The copy of this file that every bundle holds.
OWN_COPY = "knight_check.py"
FOLDERS = ("chain", "scope", "report", "public", "witness")
# The two files the manifest cannot list, since they sign it: the client's public key line and the client's signature.
WITNESS_KEY = "witness/client.pub"
WITNESS_SIG = "witness/manifest.json.sig"
WITNESS_FILES = (WITNESS_KEY, WITNESS_SIG)
# What a witness is signed under (decision 0047, item 5). A scope co-signature is made under knight-scope, so it is none.
NAMESPACE = b"knight-bundle"
ED25519 = b"ssh-ed25519"
SSHSIG_MAGIC = b"SSHSIG"
SSHSIG_BEGIN, SSHSIG_END = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
KEY_TYPE = re.compile(r"[a-z0-9][a-z0-9@.-]{0,63}")
BASE64 = re.compile(r"[A-Za-z0-9+/]{1,16384}={0,2}")
MANIFEST_KEYS = ("engagement", "entries", "files", "head", "operator_key", "report", "schema")
PART = re.compile(r"[A-Za-z0-9_.-]{1,255}")
ENGAGEMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX128 = re.compile(r"[0-9a-f]{128}")
WORD = re.compile(r"[a-z][a-z0-9_]{0,63}")
GENESIS = "0" * 64
REPORT = re.compile(r"report/[A-Za-z0-9_.-]{1,240}\.md")

HELD = "every check this tool can make held"
NOT_HELD = "%d checks did not hold"
# Words of this tool's own that no value from a bundle may spell: the end of each closing sentence and the words both
# fingerprint lines hold. `shown` writes the space inside each as an escape.
OWN_WORDS = ("make held", "not hold", "key fingerprint")
# What no run of this tool can check, printed on every run (decision 0047, item 10).
CANNOT_CHECK = (
    "the copy of this tool in the bundle: only the manifest the operator made covers it, so a reader who does not take the operator's word gets the checker "
    "from the Knight project and not from the bundle",
    "whether the operator's key is the operator's: only the fingerprint in the engagement letter says so",
    "whether the witness key is the client's: only its fingerprint, compared with the client's own key, says so",
    "anything before the witness: the witness bounds a rewrite of the chain only from the moment the client signed, and with no witness nothing bounds it",
    "passkeys and approvals: no passkey assertion is in the bundle, so who approved a call or a signature cannot be checked from it",
    "the scope's co-signature: when the bundle holds scope/scope.yaml.cosig this tool holds that file to its SHA-256 and verifies no signature in it, so "
    "nothing here shows the client's signature on the scope",
    "evidence: the bundle holds no opened evidence, so no SHA-256 the report names for a record or an evidence file can be checked",
    "the report's findings text: only the report's header and its evidence index are held to the chain, so what the report says of a finding is the "
    "operator's signed word and no more",
    "a submission refused before its scope verified, which leaves no record",
    "whether a replay's verdict is right: judging it again needs the sealed records",
    "the tester's notes and the scope's YAML text beyond their hashes: a person reads those",
)

try:
    _NOFOLLOW = os.O_NOFOLLOW
except AttributeError:  # Windows has no such flag; the lstat before the open and the fstat after it still refuse a link
    _NOFOLLOW = 0
try:
    _NONBLOCK = os.O_NONBLOCK
except AttributeError:
    _NONBLOCK = 0
try:
    _BINARY = os.O_BINARY  # type: ignore[attr-defined, unused-ignore]  # Windows only: without it a read changes line ends
except AttributeError:
    _BINARY = 0
try:
    _DIRECTORY = os.O_DIRECTORY
except AttributeError:
    _DIRECTORY = 0
# Whether this platform lets a file be looked at and opened by the handle of the folder it is in. Where it does, the
# reader holds each folder open and reaches the file through that handle, so a folder swapped for a link while the
# file is read leads nowhere. Where it does not (Windows), the reader looks at each part of the path and then opens
# the file by that path, as it always did.
# The question is asked of os.stat: Python lists os.stat and os.open among the functions that take a folder's handle,
# and before Python 3.12 or so never os.lstat, though os.lstat takes one wherever os.stat does. Asked of os.lstat, the
# switch is off on most Pythons a client holds.
BY_HANDLE = bool(_DIRECTORY) and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd


# The purpose a manifest statement names, and the keys it holds, exactly (decision 0047, item 4). The operator's key
# signs reports, scopes and chain entries too, so a statement of another kind never reads as a manifest's.
STATEMENT_KIND = "knight.bundle.v1"
STATEMENT_KEYS = ("engagement", "head", "kind", "manifest_sha256", "operator", "time")
SCOPE_SIG = "scope/scope.yaml.sig"
SCOPE_BYTES = "scope/scope.canonical.json"
NOTES = "notes.yaml"
# The lines of a rendered report's header, as a reader sees them, for every renderer from knight.report/1 on.
HEADER = (
    ("engagement", re.compile(r"# Findings report for engagement (.+)"), "an engagement"),
    ("tier", re.compile(r"Tier: ([a-z]+)\. Renderer: (.+)\."), "a tier and a renderer"),
    ("at", re.compile(r"As of audit chain entry ([0-9]{1,12}), hash ([0-9a-f]{64})\. That entry was written .*\."), "the audit chain entry it is pinned at"),
    ("hashes", re.compile(r"Notes file SHA-256 ([0-9a-f]{64}), scope SHA-256 ([0-9a-f]{64})\."), "the notes file's and the scope's SHA-256"),
)
# The entry kinds Knight always writes with a signed statement (decision 0047, item 9).
ALWAYS_SIGNED = ("resume", "pause_acknowledged", "chain_repair", "legal_hold_released", "authority_check", "engagement_closed", "finding_rejected",
                 "report_signed")
# What tells the statement of each of those kinds from every other text the operator's key signs: one key, with one of
# the values Knight's own readers of the chain hold it to. A report's statement, the one kind not here, names its tiers
# and no purpose. The purposes of an authority check are today's and the one from before its fields were sealed.
STATEMENT_MARKS = {
    "resume": ("resume", (True,)),
    "pause_acknowledged": ("acknowledge", ("pause",)),
    "chain_repair": ("repair", ("torn_tail",)),
    "legal_hold_released": ("release", ("legal_hold",)),
    "authority_check": ("kind", ("knight.authority_check.v1", "knight.authority_check.v2")),
    "engagement_closed": ("close", (True,)),
    "finding_rejected": ("reject", ("finding",)),
}
# The kinds Knight writes a call's outcome under, and the kinds it writes a replay's verdict under: one kind for each
# verdict, so a replay that did not reproduce is a `finding_dropped` entry.
CALLS = ("call", "osint_query")
REPLAYS = ("finding_replayed", "finding_dropped", "finding_replay_inconclusive")
TICKS = re.compile("`+")
SPACES = re.compile(" {2,}")
PROSE_OPEN = re.compile(r"(`{3,})tester-prose")
INDEX_HEADING = "## Evidence index"
# A row of the evidence index opens with its claim id, a number of at most nine digits. A longer one is refused, never
# printed: it is in every line that names its row.
INDEX_ROW = re.compile(r"\| (c[0-9]{1,9}) \| ")
LONG_CLAIM = re.compile(r"\| c[0-9]{10}")
OPERATOR_KEY = "public/operator.pub.pem"
# The first 12 bytes of every ed25519 public key in its standard binary form; the key's 32 bytes follow.
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
PEM_BEGIN, PEM_END = "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----"


class Refused(Exception):
    """One thing of the bundle is not what the format says. The text is fixed words around cleaned values."""


# --- what reaches the terminal ------------------------------------------------------------------------------------


def printable(text: str) -> str:
    """`text` with every character that is not printable ASCII written as an escape, so it can only be read."""
    out = []
    for ch in text:
        n = ord(ch)
        if 0x20 <= n < 0x7F:
            out.append(ch)
        elif n <= 0xFF:
            out.append("\\x%02x" % n)
        elif n <= 0xFFFF:
            out.append("\\u%04x" % n)
        else:
            out.append("\\U%08x" % n)
    return "".join(out)


def shown(value: object) -> str:
    """A value from the bundle, for a line of output: in quotes, cut to MAX_SHOWN characters, with nothing but printable
    ASCII in it, no colon, no run of spaces, and nowhere the words of this tool's closing sentences or of its
    fingerprint lines. A value that is no text is named by its kind and never printed."""
    if not isinstance(value, str):
        return "a value that is not text"
    cut = value[:MAX_SHOWN]
    text = printable(cut.replace("\\", "\\\\").replace("'", "\\'"))
    # Three more escapes keep a value from reading as a line of this tool's own on a terminal narrower than a row, which
    # wraps it. Every line of this tool that a reader acts on holds a colon, so a value keeps none. The words of
    # OWN_WORDS never stand whole. And a run of spaces, which could push text to the start of a wrapped row, keeps only
    # its first space.
    text = text.replace(":", "\\x3a")
    for words in OWN_WORDS:
        text = text.replace(words, words.replace(" ", "\\x20"))
    text = SPACES.sub(lambda m: " " + "\\x20" * (len(m.group(0)) - 1), text)
    # The written form is held to the same length as the value: an escape is up to ten characters for one, so a value
    # of escapes alone would otherwise be shown ten times as long. The cut may fall inside an escape, which only
    # shortens it.
    whole = len(value) <= MAX_SHOWN and len(text) <= MAX_SHOWN
    return "'%s'%s" % (text[:MAX_SHOWN], "" if whole else " (cut at %d characters)" % MAX_SHOWN)


def plain(value: str) -> str:
    """A value that is printed as it is, for a line of output: marked so that the writer keeps it on a row with the word
    before it, and cut to MAX_PLAIN characters with fixed words that say so."""
    return STAYS + value[:MAX_PLAIN] + ("" if len(value) <= MAX_PLAIN else " " + STAYS + "(cut)")


def named(path: object) -> str:
    """A path for a line of output: as `plain` gives it when it is a path the format could hold, and as `shown` gives
    it otherwise."""
    return plain(path) if isinstance(path, str) and parts_of(path) is not None else shown(path)


def rows_of(text: str) -> "list[str]":
    """One line of output as the rows this tool writes for it. A line of WIDTH characters or fewer is one row. A longer
    one is cut into rows of at most WIDTH characters, and every row after the first opens with CONTINUED.

    A row is cut after a space where it holds one past its first word, and the space stays at the end of the row; a
    word longer than a row is cut inside. So the rows, each without its opening, put end to end are the line again.
    Every line this tool writes opens with words of its own, so no row opens with text from a bundle.

    A space written as STAYS is no place to cut: `say` writes the space before a value from `plain` so, and the value
    goes to the next row only together with the word before it.
    """
    rows = []
    rest = text
    while len(rest) > WIDTH:
        first = len(rest) - len(rest.lstrip(" "))
        cut = rest.rfind(" ", first, WIDTH) + 1
        if cut == 0:
            cut = WIDTH
        rows.append(rest[:cut])
        rest = rest[cut:]
    rows.append(rest)
    return rows[:1] + [CONTINUED + row for row in rows[1:]]


class Output:
    """Every line this tool prints, and the count of checks that did not hold. `say` is the one place that writes."""

    def __init__(self, errors: bool = False) -> None:
        self.errors = errors
        self.failed = 0

    def say(self, text: str) -> None:
        # Each STAYS in the text marks a value from `plain`. The space before it becomes a space the writer does not
        # cut at, kept as STAYS until the rows are made; a STAYS after anything else is dropped.
        tied = ""
        for n, piece in enumerate(text.split(STAYS)):
            if n and tied.endswith(" "):
                tied = tied[:-1] + STAYS
            tied += printable(piece)
        stream = sys.stderr if self.errors else sys.stdout
        stream.write("\n".join(rows_of(tied)).replace(STAYS, " ") + "\n")
        stream.flush()  # a line is on the screen, or in the pipe, before the work it speaks of starts

    def held(self, text: str) -> None:
        self.say("held: " + text)

    def fail(self, text: str) -> None:
        self.failed += 1
        self.say("not held: " + text)


# --- reading the folder -------------------------------------------------------------------------------------------


def parts_of(path: str) -> "list[str] | None":
    """The parts of a relative path the format could hold, one or two of them, or None for any other text."""
    parts = path.split("/")
    if not 1 <= len(parts) <= 2 or any(PART.fullmatch(p) is None or p in (".", "..") for p in parts):
        return None
    if len(parts) == 2 and parts[0] not in FOLDERS:
        return None
    return parts


def reparse_point(looked: object) -> bool:
    """Whether what `os.lstat` saw is a Windows reparse point, such as a junction: a folder that leads somewhere else
    and that Python before 3.12 does not call a link. Other systems have no such attribute, and nothing is one there."""
    try:
        attributes = looked.st_file_attributes  # type: ignore[attr-defined]
    except AttributeError:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_file(root: str, path: str, cap: int = MAX_FILE) -> bytes:
    """The bytes of the regular file at `path` under `root`, read once. Refused when any part of the path is a link,
    when it is no regular file, when it is larger than `cap`, or when it changed between the look and the read.

    Where the platform has it (BY_HANDLE), the bundle's folder and the folder inside it are each opened first, and the
    file is looked at and opened through its folder's handle and never by its path: once a folder is open, putting a
    link where it was changes nothing this reads. A folder is opened with no link followed, so a link put there before
    is refused.
    """
    parts = parts_of(path)
    if parts is None:
        raise Refused("%s is not a path the bundle format holds" % shown(path))
    path = plain(path)  # from here on the path is only named in what is said
    missing = "%s is not in the bundle" % path
    held: "list[int]" = []  # the handles of the folders on the way to the file, the bundle's own first
    try:
        if BY_HANDLE:
            try:
                held.append(os.open(root, os.O_RDONLY | _DIRECTORY))
            except OSError:
                raise Refused(missing) from None
        at = root
        for folder in parts[:-1]:
            at = os.path.join(at, folder)
            try:
                looked = os.lstat(folder, dir_fd=held[-1]) if held else os.lstat(at)  # lstat never follows, so a link to a folder is no folder here
                if not stat.S_ISDIR(looked.st_mode) or reparse_point(looked):
                    raise Refused(missing)
                if held:
                    held.append(os.open(folder, os.O_RDONLY | _DIRECTORY | _NOFOLLOW, dir_fd=held[-1]))
                    opened = os.fstat(held[-1])
                    if (opened.st_dev, opened.st_ino) != (looked.st_dev, looked.st_ino):
                        raise Refused(missing)
            except OSError:
                raise Refused(missing) from None
        name = parts[-1]
        full = os.path.join(at, name)
        try:
            before = os.lstat(name, dir_fd=held[-1]) if held else os.lstat(full)
        except OSError:
            raise Refused(missing) from None
        if stat.S_ISLNK(before.st_mode) or reparse_point(before):
            raise Refused("%s is a link, and this tool follows none" % path)
        if not stat.S_ISREG(before.st_mode):
            raise Refused("%s is not a regular file, and this tool did not read it" % path)
        too_large = "%s is larger than the %d bytes this tool reads of one file" % (path, cap)
        if before.st_size > cap:
            raise Refused(too_large)
        flags = os.O_RDONLY | _NOFOLLOW | _NONBLOCK | _BINARY
        try:
            fd = os.open(name, flags, dir_fd=held[-1]) if held else os.open(full, flags)
        except OSError:
            raise Refused("%s cannot be opened" % path) from None
        try:
            after = os.fstat(fd)
            if not stat.S_ISREG(after.st_mode) or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                raise Refused("%s changed while this tool read it" % path)
            chunks = []
            total = 0
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise Refused(too_large)
                chunks.append(chunk)
        except OSError:
            raise Refused("%s cannot be read" % path) from None
        finally:
            os.close(fd)
        return b"".join(chunks)
    finally:
        for handle in held:
            os.close(handle)


def walk(root: str) -> "tuple[list[str], dict[str, str]]":
    """Every regular file of the bundle as a relative path, and every other thing in it with why it is not read.

    Nothing is opened and no link is followed: each entry is looked at as it is. Only the format's own folders are
    walked into, one level down. More than MAX_FILES entries stops the walk, since the format holds far fewer.
    """
    files: "list[str]" = []
    problems: "dict[str, str]" = {}
    inner: "list[str]" = []
    seen = 0
    for prefix in [""] + [name + "/" for name in FOLDERS]:
        if prefix and prefix[:-1] not in inner:
            continue
        try:
            entries = os.scandir(os.path.join(root, prefix[:-1]) if prefix else root)
        except OSError:
            raise Refused("the folder %s cannot be listed" % (prefix[:-1] or "of the bundle")) from None
        with entries:
            for entry in entries:
                seen += 1
                if seen > MAX_FILES:
                    raise Refused("the folder holds more than the %d files and folders this tool reads" % MAX_FILES)
                path = prefix + entry.name
                try:
                    if entry.is_symlink() or reparse_point(entry.stat(follow_symlinks=False)):
                        problems[path] = "%s is a link, and this tool follows none" % named(path)
                    elif entry.is_dir(follow_symlinks=False):
                        if not prefix and entry.name in FOLDERS:
                            inner.append(entry.name)
                        else:
                            problems[path] = "%s is a folder the bundle format does not hold, and this tool did not open it" % named(path)
                    elif entry.is_file(follow_symlinks=False):
                        files.append(path)
                    else:
                        problems[path] = "%s is not a regular file, and this tool did not read it" % named(path)
                except OSError:
                    problems[path] = "%s cannot be looked at" % named(path)
    return sorted(files), problems


# --- the manifest -------------------------------------------------------------------------------------------------


def _no_key_twice(pairs: "list[tuple[str, object]]") -> "dict[str, object]":
    doc: "dict[str, object]" = {}
    for key, value in pairs:
        if key in doc:
            raise Refused("writes the key %s twice" % shown(key))
        doc[key] = value
    return doc


def _no_constant(name: str) -> object:
    raise ValueError(name)


def _whole_number(text: str) -> int:
    """A whole number of a JSON text, refused before it is read when it has more than MAX_DIGITS digits. No honest bundle
    holds one, and a Python from before 3.11, or an early patch level of 3.8 to 3.10, takes time that grows with the
    square of the digits to read one. Knight's own verify reads such a number, so this tool is stricter than it here."""
    if len(text) - text.startswith("-") > MAX_DIGITS:
        raise Refused("holds a number of more than %d digits" % MAX_DIGITS)
    return int(text)


def strict_json(raw: bytes, what: str) -> "dict[str, object]":
    """`raw` as one JSON object in UTF-8 with no key written twice, no number that is not one and no whole number of
    more than MAX_DIGITS digits, or Refused."""
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_key_twice, parse_constant=_no_constant, parse_int=_whole_number)
    except Refused as exc:
        raise Refused("%s %s" % (what, exc)) from None
    except (ValueError, RecursionError):
        raise Refused("%s is not JSON in UTF-8" % what) from None
    if not isinstance(doc, dict):
        raise Refused("%s is not a JSON object" % what)
    return doc


def layout(engagement: str, report: str) -> "dict[str, bool]":
    """Every path a manifest may list, and whether every bundle holds it (decision 0047, item 2)."""
    return {
        "chain/%s.jsonl" % engagement: True,
        "scope/scope.yaml": True,
        "scope/scope.yaml.sig": True,
        "scope/scope.yaml.passkey.json": False,
        "scope/scope.yaml.cosig": False,
        "scope/scope.canonical.json": True,
        report: True,
        report + ".sig.json": True,
        "notes.yaml": True,
        "public/operator.pub.pem": True,
        OWN_COPY: True,
        "README.txt": True,
    }


class Manifest:
    """A manifest that passed `read_manifest`: every value has the shape the format gives it."""

    def __init__(self, raw: bytes, engagement: str, entries: int, head_hash: str, operator_key: str, report: str, files: "dict[str, str]") -> None:
        self.raw = raw
        self.engagement = engagement
        self.entries = entries
        self.head_seq = entries - 1
        self.head_hash = head_hash
        self.operator_key = operator_key
        self.report = report
        self.files = files
        self.chain = "chain/%s.jsonl" % engagement


def read_manifest(root: str) -> Manifest:
    """The manifest, held to the format's keys and shapes (decision 0047, item 3), or Refused in fixed words."""
    raw = read_file(root, MANIFEST, MAX_MANIFEST)
    doc = strict_json(raw, MANIFEST)
    if tuple(sorted(doc)) != MANIFEST_KEYS:
        raise Refused("%s does not hold exactly the keys of the bundle format" % MANIFEST)
    if doc["schema"] != FORMAT:
        raise Refused("%s names the bundle format %s, and this tool reads %s" % (MANIFEST, shown(doc["schema"]), FORMAT))
    engagement, entries, head, key, report, files = (doc[k] for k in ("engagement", "entries", "head", "operator_key", "report", "files"))
    if not isinstance(engagement, str) or ENGAGEMENT.fullmatch(engagement) is None or engagement in (".", ".."):
        raise Refused("%s names an engagement id that cannot name a file" % MANIFEST)
    if type(entries) is not int or entries < 1:
        raise Refused("%s does not name a chain of at least one entry" % MANIFEST)
    if (not isinstance(head, dict) or sorted(head) != ["hash", "seq"] or type(head["seq"]) is not int
            or not isinstance(head["hash"], str) or HEX64.fullmatch(head["hash"]) is None):
        raise Refused("%s does not name the chain's head as a number and a SHA-256" % MANIFEST)
    if head["seq"] != entries - 1:
        raise Refused("%s names a head that is not the last of its entries" % MANIFEST)
    if not isinstance(key, str) or not key.startswith("sha256:") or HEX64.fullmatch(key[7:]) is None:
        raise Refused("%s does not name the operator key's fingerprint as sha256: and a SHA-256" % MANIFEST)
    if not isinstance(report, str) or REPORT.fullmatch(report) is None or parts_of(report) is None:
        raise Refused("%s does not name the report as a Markdown file under report/" % MANIFEST)
    if (not isinstance(files, dict) or not files or len(files) > MAX_FILES
            or not all(isinstance(sha, str) and HEX64.fullmatch(sha) for sha in files.values())):
        raise Refused("%s does not list its files as paths with a SHA-256 each" % MANIFEST)
    allowed = layout(engagement, report)
    for path in sorted(files):
        if path not in allowed:
            raise Refused("%s lists %s, which the bundle format does not hold" % (MANIFEST, named(path)))
    for path, needed in allowed.items():
        if needed and path not in files:
            raise Refused("%s does not list %s, which every bundle holds" % (MANIFEST, plain(path)))
    return Manifest(raw, engagement, entries, head["hash"], key, report, dict(files))


# --- the checks ---------------------------------------------------------------------------------------------------


def check_files(root: str, manifest: Manifest, found: "list[str]", problems: "dict[str, str]", out: Output) -> "dict[str, bytes]":
    """Hold every listed file to its SHA-256 and the folder, as `walk` found it, to the manifest's list; return the bytes
    of each file that matched, read once, so every later check reads the bytes that were hashed here."""
    listed = manifest.files
    said = dict(problems)
    good: "dict[str, bytes]" = {}
    for path in found:
        if path in (MANIFEST, MANIFEST_SIG) or path in WITNESS_FILES:
            continue
        if path not in listed:
            said[path] = "%s is in the bundle and the manifest does not list it" % named(path)
    for path, sha in listed.items():
        if path in said:
            continue  # the walk already said why: a link, a folder, or no regular file
        if path not in found:
            said[path] = "%s is not in the bundle" % plain(path)
            continue
        try:
            data = read_file(root, path, MAX_CHAIN if path == manifest.chain else MAX_FILE)
        except Refused as exc:
            said[path] = str(exc)
            continue
        if hashlib.sha256(data).hexdigest() != sha:
            said[path] = "%s has another SHA-256 than the manifest names" % plain(path)
        else:
            good[path] = data
    for path in sorted(said):
        out.fail(said[path])
    if not said:
        out.held("all %d files the manifest lists have the SHA-256 it names, and the bundle holds no other file" % len(listed))
    return good


def own_bytes() -> "bytes | None":
    """The bytes of this file as it is being run, or None where it cannot be read. It is the one file outside the bundle
    that this tool reads, and it reads it only to compare it with the bundle's copy."""
    try:
        fd = os.open(__file__, os.O_RDONLY | _BINARY)
    except (NameError, OSError):
        return None
    try:
        chunks = []
        total = 0
        while total <= MAX_FILE:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b"".join(chunks)
            total += len(chunk)
            chunks.append(chunk)
        return None
    except OSError:
        return None
    finally:
        os.close(fd)


def say_own_copy(files: "dict[str, bytes]", out: Output) -> None:
    """Say so when the bundle's copy of this tool, which held to the manifest, is not the file being run. It is no
    failure: a bundle made with an older checker is an honest one. But a reader should know that the copy in the folder
    checked nothing here, and that nothing but the operator's own manifest speaks for it. And say so when this file
    could not be read, so that no reader takes a compare that was never made for one that found the two the same."""
    own = own_bytes()
    if own is None:
        out.say("note: this tool could not read its own file, so it did not compare the copy of it in this bundle with the file being run")
    elif OWN_COPY in files and files[OWN_COPY] != own:
        out.say("note: %s in this bundle is not the file being run. Every check here was made by the file being run; the bundle's copy was only held to "
                "the SHA-256 the manifest names" % OWN_COPY)


def data_of(entry: "dict[str, object]") -> "dict[str, object]":
    """An entry's data when it is a mapping, and an empty one when it is anything else."""
    data = entry.get("data")
    return data if isinstance(data, dict) else {}


def seq_of(entry: "dict[str, object]") -> int:
    """The number of an entry of a chain that held, which `read_chain` checked is a whole number."""
    seq = entry.get("seq")
    return seq if type(seq) is int else -1


def entry_hash(entry: "dict[str, object]") -> str:
    """An entry's hash as the audit chain defines it: SHA-256 over its JSON with sorted keys and no spaces, without `hash`."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_chain(raw: bytes) -> "list[dict[str, object]]":
    """The chain's entries, each checked for its number, its link and its hash, or Refused at the first break.

    This is Knight's own check (`verified_entries` in src/knight/audit.py), step for step and in its order, so the two
    accept the same chains and refuse the same ones at the same place, but for one thing: this tool refuses a line that
    holds a whole number of more than MAX_DIGITS digits, which Knight's verify reads.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("the chain is not text in UTF-8") from None
    prev = GENESIS
    entries: "list[dict[str, object]]" = []
    for n, line in enumerate(text.splitlines()):
        if not line.strip():
            raise Refused("line %d of the chain is blank" % (n + 1))
        try:
            entry = json.loads(line, parse_int=_whole_number)
        except Refused:
            raise Refused("line %d of the chain holds a number of more than %d digits" % (n + 1, MAX_DIGITS)) from None
        except (ValueError, RecursionError):
            raise Refused("line %d of the chain is not JSON" % (n + 1)) from None
        if not isinstance(entry, dict):
            raise Refused("line %d of the chain is not an entry" % (n + 1))
        if type(entry.get("seq")) is not int or entry["seq"] != n:
            raise Refused("line %d of the chain is not entry %d" % (n + 1, n))
        if entry.get("prev") != prev:
            raise Refused("entry %d of the chain does not follow the entry before it" % n)
        if entry.get("hash") != entry_hash(entry):
            raise Refused("entry %d of the chain was changed after it was written" % n)
        prev = entry["hash"]
        entries.append(entry)
    return entries


def check_chain(manifest: Manifest, files: "dict[str, bytes]", out: Output) -> "list[dict[str, object]] | None":
    """Hold the chain to its own links and to the manifest's count, head and engagement; return its entries when all of
    that held, and None otherwise, so nothing later reads a chain that is not the one the manifest names."""
    if manifest.chain not in files:
        out.say("not checked: the chain, since its file is not the one the manifest names")
        return None
    try:
        entries = read_chain(files[manifest.chain])
    except Refused as exc:
        out.fail(str(exc))
        return None
    if len(entries) != manifest.entries:
        out.fail("the chain holds %d entries, and the manifest names %d" % (len(entries), manifest.entries))
        return None
    head = entries[-1]["hash"]
    if head != manifest.head_hash:
        out.fail("the chain's head, entry %d, has the hash %s, and the manifest names another" % (manifest.head_seq, STAYS + str(head)))
        return None
    # The hash is this tool's own count over the entry, 64 characters as a fingerprint's are. It is marked to stay on
    # a row with the word before it, as a value from the bundle is, so no row opens with it.
    out.held("the chain's %d entries follow one another, and its head is entry %d, hash %s, as the manifest names"
             % (len(entries), manifest.head_seq, STAYS + str(head)))
    for entry in entries:
        if entry.get("engagement") != manifest.engagement:
            out.fail("entry %d of the chain names another engagement than the manifest" % seq_of(entry))
            return None
    out.held("every entry of the chain names this engagement")
    return entries


def _tally(counts: "dict[str, int]", value: object, other: str) -> None:
    """Count `value` under itself when it is a plain lower case word, and under `other` when it is anything else, or
    when MAX_KEYS words are counted already and it is none of them: a count names a fixed number of keys however many
    the chain holds."""
    key = value if isinstance(value, str) and WORD.fullmatch(value) else other
    if key not in counts and len(counts) >= MAX_KEYS:
        key = other
    counts[key] = counts.get(key, 0) + 1


def _keys(counts: "dict[str, int]") -> str:
    """The keys of a count with the number of each, in brackets, for the end of a line: ` (done 2, refused 1)`. A key is
    a word of the chain, printed as `plain` gives it; the bracket is tied to the word before it and each key to the
    number before it, so a row is cut only between a key and its own number."""
    return " %s(%s)" % (STAYS, ", ".join("%s %d" % (plain(key), counts[key]) for key in sorted(counts)))


def _counted(total: int, counts: "dict[str, int]") -> str:
    return "%d%s" % (total, _keys(counts)) if counts else "%d" % total


def say_counts(entries: "list[dict[str, object]]", out: Output) -> None:
    """What a chain that held records, for a reader: calls by status, OSINT queries among them, each refused call
    with its reasons, refused submissions by reason code, counted apart from refused calls, replays by verdict under
    whichever kind the verdict was written, halts and resumes."""
    statuses: "dict[str, int]" = {}
    codes: "dict[str, int]" = {}
    verdicts: "dict[str, int]" = {}
    refused: "list[str]" = []
    calls = submissions = held_back = replays = halts = resumes = 0
    for entry in entries:
        kind, fields = entry.get("kind"), data_of(entry)
        if kind in CALLS:
            calls += 1
            _tally(statuses, fields.get("status"), "another status")
            if fields.get("status") == "refused":
                reasons = fields.get("reasons")
                if isinstance(reasons, list):
                    said = "; ".join(shown(r) for r in reasons[:MAX_REASONS]) or "no reason"
                    if len(reasons) > MAX_REASONS:
                        said += "; and %d more" % (len(reasons) - MAX_REASONS)
                else:
                    said = "reasons that are not a list"
                refused.append("refused call at entry %d: %s" % (seq_of(entry), said))
        elif kind == "sched" and fields.get("op") == "refuse":
            submissions += 1
            _tally(codes, fields.get("reason"), "another reason")
            count = fields.get("count")
            if type(count) is int and 0 <= count <= MAX_COUNT:
                held_back += count
        elif kind in REPLAYS:
            replays += 1
            _tally(verdicts, fields.get("result"), "another verdict")
        elif kind == "halt":
            halts += 1
        elif kind == "resume":
            resumes += 1
    out.say("What the chain records:")
    out.say("- calls: " + _counted(calls, statuses))
    # At most MAX_LINES refused calls are named, and their lines take at most MAX_ROWS rows together: with eight long
    # reasons one call is some 26 rows. One line then counts the calls not named.
    said = rows = 0
    for line in refused[:MAX_LINES]:
        rows += len(rows_of(printable("- " + line)))
        if rows > MAX_ROWS:
            break
        out.say("- " + line)
        said += 1
    if len(refused) > said:
        out.say("- and %d more refused calls" % (len(refused) - said))
    if submissions:
        out.say("- refused submissions: %d, holding %d calls%s" % (submissions, held_back, _keys(codes)))
    else:
        out.say("- refused submissions: 0")
    out.say("- replays: " + _counted(replays, verdicts))
    out.say("- halts: %d" % halts)
    out.say("- resumes: %d" % resumes)


# --- ed25519, verify only (RFC 8032, section 5.1) -----------------------------------------------------------------

# The field's prime, the order of the base point, the curve's constant, a square root of minus one, and the base point.
# A point is kept as (X, Y, Z, T) with x = X/Z, y = Y/Z and x*y = T/Z, so adding two points needs no division.
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def point_add(p: "tuple[int, int, int, int]", q: "tuple[int, int, int, int]") -> "tuple[int, int, int, int]":
    """The sum of two points. The formula has no special case: it also doubles a point and adds the neutral point."""
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_mul(k: int, p: "tuple[int, int, int, int]") -> "tuple[int, int, int, int]":
    """`p` added to itself `k` times, for k of zero or more."""
    q = (0, 1, 1, 0)  # the neutral point
    while k > 0:
        if k & 1:
            q = point_add(q, p)
        p = point_add(p, p)
        k >>= 1
    return q


def decode_point(data: bytes) -> "tuple[int, int, int, int] | None":
    """The point 32 bytes stand for, or None when they stand for none (RFC 8032, 5.1.3). The low 255 bits are y, read
    low byte first, and the top bit is the low bit of x."""
    number = int.from_bytes(data, "little")
    sign, y = number >> 255, number & ((1 << 255) - 1)
    if y >= P:
        return None  # y written a second way: the RFC refuses it, so one point has one spelling
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None  # the curve holds no point with this y
    if x == 0 and sign == 1:
        return None  # zero has no odd spelling
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def encode_point(p: "tuple[int, int, int, int]") -> bytes:
    """The one 32 byte spelling of a point."""
    z_inverse = pow(p[2], P - 2, P)
    x, y = p[0] * z_inverse % P, p[1] * z_inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


# The base point of RFC 8032: y is 4/5 and x is the even root.
BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BASE_Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960
BASE = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)


def small_order(p: "tuple[int, int, int, int]") -> bool:
    """Whether eight times the point is the neutral point. Under such a key a signature anyone can write verifies for
    one message in eight or more, so it is no key at all."""
    eight = point_mul(8, p)
    return eight[0] == 0 and eight[1] == eight[2]


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Whether `signature` is the ed25519 signature of `message` under the key `public` (RFC 8032, 5.1.7).

    It answers True only when the key is 32 bytes that decode to a point of large order, the signature is 64 bytes,
    its second half is a number below the group order, and the point S times the base minus h times the key has the
    spelling the first half holds. The RFC allows this exact equation or a looser one multiplied by eight; this is the
    exact one, which is also what OpenSSL checks.
    """
    if len(public) != 32:
        return False
    if len(signature) != 64:
        return False
    key = decode_point(public)
    if key is None:
        return False
    if small_order(key):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False  # the same signature written a second way
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % L
    minus_key = (P - key[0], key[1], key[2], P - key[3])
    return encode_point(point_add(point_mul(s, BASE), point_mul(h, minus_key))) == signature[:32]


def read_public_key(pem: bytes) -> "tuple[bytes, str]":
    """The 32 bytes of the ed25519 public key in a PEM file and its fingerprint: `sha256:` and the SHA-256 of the
    key's standard binary form, which is how Knight's root-owned anchor pins an operator key. Refused in fixed words
    for anything else: another kind of key, a private key, two keys, or text around the key."""
    refused = Refused("%s is not one ed25519 public key in a PEM file" % OPERATOR_KEY)
    try:
        rows = [row.strip() for row in pem.decode("ascii").splitlines() if row.strip()]
        if len(rows) < 3 or rows[0] != PEM_BEGIN or rows[-1] != PEM_END:
            raise refused
        der = base64.b64decode("".join(rows[1:-1]), validate=True)
    except ValueError:
        raise refused from None
    if len(der) != len(ED25519_PREFIX) + 32 or der[:len(ED25519_PREFIX)] != ED25519_PREFIX:
        raise refused
    raw = der[len(ED25519_PREFIX):]
    point = decode_point(raw)
    if point is None or small_order(point):
        raise refused
    return raw, "sha256:" + hashlib.sha256(der).hexdigest()


def check_operator_key(manifest: Manifest, files: "dict[str, bytes]", out: Output) -> "bytes | None":
    """Read the operator's public key, print its fingerprint and hold it to the manifest; return the key when both
    held, and None otherwise, so no signature is ever checked under a key the manifest does not name."""
    if OPERATOR_KEY not in files:
        out.say("not checked: the operator's key, since its file is not the one the manifest names")
        return None
    try:
        raw, fingerprint = read_public_key(files[OPERATOR_KEY])
    except Refused as exc:
        out.fail(str(exc))
        return None
    # The fingerprint is a line of its own, so it is one whole row that starts at the first column. A long value from
    # a bundle continues on rows that open with CONTINUED, and none starts a row, so no row shaped like this one is a
    # bundle's.
    out.say("operator key fingerprint:")
    out.say(fingerprint)
    out.say("  compare it with the fingerprint in the engagement letter: nothing in this folder can say whose key it is")
    if fingerprint != manifest.operator_key:
        out.fail("%s holds a key with another fingerprint than the manifest names" % OPERATOR_KEY)
        return None
    out.held("%s is an ed25519 public key with the fingerprint the manifest names" % OPERATOR_KEY)
    return raw


# --- signed statements --------------------------------------------------------------------------------------------


def read_signed(raw: bytes, name: str) -> "tuple[str, bytes]":
    """The statement and the signature of a signature file, the shape Knight writes beside a report: one JSON object
    with `statement` as text, `signature` as 128 hexadecimal characters and `signer`. Refused for any other shape."""
    doc = strict_json(raw, name)
    statement, signature = doc.get("statement"), doc.get("signature")
    if sorted(doc) != ["signature", "signer", "statement"] or not isinstance(statement, str) or not isinstance(signature, str) or HEX128.fullmatch(signature) is None:
        raise Refused("%s does not hold a statement, a signature and a signer" % name)
    return statement, bytes.fromhex(signature)


def signed_by(key: bytes, statement: str, signature: bytes) -> bool:
    """Whether `key` signed the bytes of `statement`. Text that has no UTF-8 bytes was signed by nobody."""
    try:
        return ed25519_verify(key, statement.encode("utf-8"), signature)
    except UnicodeEncodeError:
        return False


def said_in(statement: str) -> "dict[str, object] | None":
    """A statement's text as the JSON object it is, or None when it is no one JSON object."""
    try:
        return strict_json(statement.encode("utf-8"), "the statement")
    except (Refused, UnicodeEncodeError):
        return None


def check_manifest_signature(root: str, manifest: Manifest, key: "bytes | None", out: Output) -> bool:
    """Hold the operator's statement over the manifest (decision 0047, item 4): signed by the operator's key, a bundle
    statement by its purpose and its keys, and naming this engagement, this head and these manifest bytes. Return
    whether all of that held."""
    if key is None:
        out.say("not checked: the manifest's signature, since the operator's key did not hold")
        return False
    try:
        statement, signature = read_signed(read_file(root, MANIFEST_SIG, MAX_MANIFEST), MANIFEST_SIG)
    except Refused as exc:
        out.fail(str(exc))
        return False
    if not signed_by(key, statement, signature):
        out.fail("the manifest's statement is not signed by the operator's key")
        return False
    said = said_in(statement)
    if said is None or tuple(sorted(said)) != STATEMENT_KEYS or said["kind"] != STATEMENT_KIND:
        out.fail("the manifest's statement is not a bundle statement: its kind is not %s, or its keys are not the format's" % STATEMENT_KIND)
        return False
    head = {"seq": manifest.head_seq, "hash": manifest.head_hash}
    if said["engagement"] != manifest.engagement or said["head"] != head or said["manifest_sha256"] != hashlib.sha256(manifest.raw).hexdigest():
        out.fail("the manifest's statement names another engagement, head or manifest SHA-256 than this bundle holds")
        return False
    out.held("the operator's key signed a statement over this manifest: its SHA-256, this engagement and this head")
    out.say("  that statement names the operator %s and the time %s" % (shown(said["operator"]), shown(said["time"])))
    return True


def check_scope(manifest: Manifest, files: "dict[str, bytes]", key: "bytes | None", out: Output) -> None:
    """Hold the scope's signature over the signed bytes, and those bytes to this engagement. The signature file holds the
    signature alone, in base64, as Knight writes it beside a scope."""
    if key is None or SCOPE_SIG not in files or SCOPE_BYTES not in files:
        out.say("not checked: the scope's signature, since %s" % ("the operator's key did not hold" if key is None else "its files are not the ones the manifest names"))
        return
    try:
        signature = base64.b64decode(files[SCOPE_SIG].decode("ascii").strip(), validate=True)
    except ValueError:
        signature = b""
    if len(signature) != 64:
        out.fail("%s does not hold one signature in base64" % SCOPE_SIG)
        return
    if not ed25519_verify(key, files[SCOPE_BYTES], signature):
        out.fail("the scope's signature over %s is not the operator's key's" % SCOPE_BYTES)
        return
    try:
        scope = strict_json(files[SCOPE_BYTES], SCOPE_BYTES)
    except Refused:
        scope = {}
    # A scope has an authorization block and names no purpose; a signed statement of another kind has neither shape.
    if not isinstance(scope.get("authorization"), dict) or "kind" in scope:
        out.fail("%s is not a signed scope: it is no JSON object with an authorization, or it names a statement's purpose" % SCOPE_BYTES)
        return
    if scope.get("engagement") != manifest.engagement:
        out.fail("the signed scope names another engagement than the manifest")
        return
    out.held("the operator's key signed the scope in %s, which names this engagement" % SCOPE_BYTES)
    out.say("  scope/scope.yaml is that scope for a person to read: this tool reads no YAML and did not compare the two")


# --- the report ---------------------------------------------------------------------------------------------------


def as_read(line: str) -> "tuple[list[str], str]":
    """The code spans of one line of a rendered report, and the line as a reader sees it: each backslash escape read as
    the character after it and each code span opened. This is how Knight's own lint reads a line (`_split` in
    src/knight/report.py): a span opened by a run of backticks closes at the next run of exactly that length.

    The runs are found once, so the cost grows with the line's length and not with the number of runs in it.
    """
    starts: "dict[int, list[int]]" = {}
    for run in TICKS.finditer(line):
        starts.setdefault(run.end() - run.start(), []).append(run.start())
    tried: "dict[int, int]" = {}
    spans: "list[str]" = []
    plain: "list[str]" = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            plain.append(line[i + 1])
            i += 2
            continue
        if ch == "`":
            run_end = i
            while run_end < len(line) and line[run_end] == "`":
                run_end += 1
            size = run_end - i
            same = starts.get(size, [])
            k = tried.get(size, 0)
            while k < len(same) and same[k] < run_end:
                k += 1
            tried[size] = k
            if k == len(same):
                plain.append(line[i:run_end])
                i = run_end
                continue
            body = line[run_end:same[k]]
            if len(body) >= 2 and body[0] == body[-1] == " " and not body.isspace():
                body = body[1:-1]
            spans.append(body)
            plain.append(body)
            i = same[k] + size
            continue
        plain.append(ch)
        i += 1
    return spans, "".join(plain)


def report_header(text: str) -> "dict[str, tuple[str, ...]]":
    """What the lines before a report's first section say, each under its name in HEADER when the line is there: the
    engagement, the tier and the renderer, the head's number and hash, and the notes and scope SHA-256."""
    got: "dict[str, tuple[str, ...]]" = {}
    for line in text.split("\n"):
        if line.startswith("## "):
            break
        plain = as_read(line)[1]
        for name, pattern, _what in HEADER:
            m = pattern.fullmatch(plain)
            if m and name not in got:
                got[name] = m.groups()
    return got


def outside_prose(text: str) -> "list[str]":
    """The lines of a rendered report that are Knight's own: every line but a tester prose block and its two fences.
    This is how Knight's lint tells them apart (`_marks` in src/knight/report.py)."""
    out: "list[str]" = []
    fence = None
    for line in text.split("\n"):
        if fence is None:
            m = PROSE_OPEN.fullmatch(line)
            if m:
                fence = m.group(1)
            else:
                out.append(line)
        elif line == fence:
            fence = None
    return out


def report_index(text: str) -> "list[tuple[str, list[tuple[int, str]]]]":
    """The rows of a report's evidence index: each claim id with the chain entries it names, as (number, hash) pairs.

    The index is read outside tester prose, so a line of prose that looks like its heading or like a row is neither. A
    row whose entries and hashes do not pair up is Refused.
    """
    lines = outside_prose(text)
    if INDEX_HEADING not in lines:
        raise Refused("the report has no evidence index")
    rows: "list[tuple[str, list[tuple[int, str]]]]" = []
    for line in lines[lines.index(INDEX_HEADING) + 1:]:
        m = INDEX_ROW.match(line)
        if m is None:
            if LONG_CLAIM.match(line):
                raise Refused("the evidence index names a claim by a number of more than 9 digits")
            continue
        cells = line[2:-2].split(" | ") if line.endswith(" |") else []
        if len(cells) != 5:
            raise Refused("the evidence index row for claim %s does not hold five cells" % plain(m.group(1)))
        numbers, hashes = as_read(cells[2])[1], as_read(cells[3])[0]
        named = [] if numbers == "none" else numbers.split(", ")
        if len(named) != len(hashes) or not all(n.isascii() and n.isdigit() and len(n) <= 12 for n in named):
            raise Refused("the evidence index row for claim %s does not name each entry with one hash" % plain(m.group(1)))
        rows.append((m.group(1), [(int(named[i]), hashes[i]) for i in range(len(named))]))
    return rows


def check_report(manifest: Manifest, files: "dict[str, bytes]", key: "bytes | None", entries: "list[dict[str, object]] | None",
                 out: Output) -> "dict[str, tuple[str, ...]] | None":
    """Hold the report to its signed statement, and its header to the chain, the notes file and the signed scope bytes.
    Return the header when the statement held and the header could be read, for the checks that read the report's own
    chain entries and its index, and None otherwise."""
    name, sig_name = manifest.report, manifest.report + ".sig.json"
    if key is None or name not in files or sig_name not in files:
        out.say("not checked: the report, since %s" % ("the operator's key did not hold" if key is None else "its files are not the ones the manifest names"))
        return None
    try:
        statement, signature = read_signed(files[sig_name], plain(sig_name))
    except Refused as exc:
        out.fail(str(exc))
        return None
    if not signed_by(key, statement, signature):
        out.fail("the report's statement is not signed by the operator's key")
        return None
    said = said_in(statement)
    if said is None:
        out.fail("the report's statement is not a report statement: it is no JSON object")
        return None
    if "kind" in said:
        out.fail("the report's statement is not a report statement: it names a purpose of its own")
        return None
    if said.get("engagement") != manifest.engagement:
        out.fail("the report's statement names another engagement than the manifest")
        return None
    tiers = said.get("tiers")
    if not isinstance(tiers, dict) or tiers.get("full") != hashlib.sha256(files[name]).hexdigest():
        out.fail("the report is not the file its signed statement names as the full tier: it was changed after it was signed, or another report was signed")
        return None
    out.held("the operator's key signed a statement that names this report file by its SHA-256 as the full tier of this engagement")
    try:
        header = report_header(files[name].decode("utf-8"))
    except UnicodeDecodeError:
        out.fail("the report is not text in UTF-8")
        return None
    missing = [what for field, _pattern, what in HEADER if field not in header]
    for what in missing:
        out.fail("the report's header does not name %s" % what)
    if missing:
        return None
    if header["engagement"][0] != manifest.engagement:
        out.fail("the report's header names another engagement than the manifest")
    if header["tier"][0] != "full":
        out.fail("the report's header does not say it is the full tier")
    if header["tier"][1] != said.get("renderer"):
        out.fail("the report's header names another renderer than its signed statement")
    seq, head_hash = int(header["at"][0]), header["at"][1]
    if entries is None:
        out.say("not checked: the head the report names, since the chain did not hold")
    elif seq >= len(entries):
        out.fail("the report's header names entry %d, and the chain holds no such entry" % seq)
    elif entries[seq]["hash"] != head_hash:
        out.fail("the report's header names entry %d with a hash the chain does not hold there" % seq)
    elif said.get("at") != {"seq": seq, "hash": head_hash}:
        out.fail("the report's header names another head than its signed statement")
    else:
        out.held("the report's header names entry %d, hash %s, which the chain holds, and its signed statement names the same head" % (seq, STAYS + head_hash))
    if NOTES not in files:
        out.say("not checked: the notes file the report names, since notes.yaml is not the file the manifest names")
    elif header["hashes"][0] != hashlib.sha256(files[NOTES]).hexdigest():
        out.fail("the report's header names another notes file SHA-256 than notes.yaml has")
    elif said.get("notes_sha256") != header["hashes"][0]:
        out.fail("the report's signed statement names another notes file SHA-256 than its header")
    else:
        out.held("the report's header names the SHA-256 of notes.yaml, and so does its signed statement")
    if SCOPE_BYTES not in files:
        out.say("not checked: the scope the report names, since %s is not the file the manifest names" % SCOPE_BYTES)
    elif header["hashes"][1] != hashlib.sha256(files[SCOPE_BYTES]).hexdigest():
        out.fail("the report's header names another scope SHA-256 than the signed scope bytes have")
    else:
        out.held("the report's header names the SHA-256 of the signed scope bytes")
    return header


def of_its_kind(kind: object, said: "dict[str, object]") -> bool:
    """Whether a signed statement is one an entry of `kind` signs. A kind Knight does not always sign has no statement
    of its own to be held to."""
    if kind == "report_signed":
        return isinstance(said.get("tiers"), dict) and "kind" not in said
    if not isinstance(kind, str) or kind not in STATEMENT_MARKS:
        return True
    name, values = STATEMENT_MARKS[kind]
    # The same type as well as the same value: in Python the number one equals true.
    return any(type(said.get(name)) is type(value) and said.get(name) == value for value in values)


def check_signed_entries(manifest: Manifest, key: bytes, entries: "list[dict[str, object]]", out: Output) -> None:
    """Hold every chain entry that carries a signature to the operator's key and to this engagement, and every entry of a
    kind Knight always signs to carrying one, over a statement of that kind. An entry carries a signature when its data
    holds a statement and a signature, both as text.

    The operator's key signs more than chain entries: a scope, a report's statement, a manifest's. Each is a JSON object
    that names the engagement, so without the last two checks any of them, put in the chain with its real signature,
    would pass as a resume or a close. A scope is told by its authorization, and passes as the statement of no entry.
    """
    kinds: "dict[str, int]" = {}
    problems: "list[str]" = []
    # Said before the first check: a chain at its cap holds some 166,000 such entries, minutes of plain Python, and a
    # reader should not take the lines above a still cursor for the whole answer.
    ahead = sum(1 for entry in entries if entry.get("kind") in ALWAYS_SIGNED
                or isinstance(data_of(entry).get("statement"), str) and isinstance(data_of(entry).get("signature"), str))
    out.say("note: this tool now checks the signatures of %d chain entries, a few thousandths of a second each. Until a line below says they held, it is "
            "still at work" % ahead)
    for entry in entries:
        kind, fields = entry.get("kind"), data_of(entry)
        statement, signature = fields.get("statement"), fields.get("signature")
        carries = isinstance(statement, str) and isinstance(signature, str)
        if kind not in ALWAYS_SIGNED and not carries:
            continue
        where = "the %s entry at chain entry %d" % (plain(kind) if isinstance(kind, str) and WORD.fullmatch(kind) else "signed", seq_of(entry))
        if not isinstance(statement, str) or not isinstance(signature, str) or HEX128.fullmatch(signature) is None:
            if kind in ALWAYS_SIGNED:
                problems.append("%s carries no signature, and every entry of that kind is signed" % where)
            else:
                problems.append("%s carries a signature that is not the operator's key's over its statement" % where)
            continue
        if not signed_by(key, statement, bytes.fromhex(signature)):
            problems.append("%s carries a signature that is not the operator's key's over its statement" % where)
            continue
        said = said_in(statement)
        if said is None or said.get("engagement") != manifest.engagement:
            problems.append("%s carries a statement that is no JSON object naming this engagement" % where)
            continue
        if "authorization" in said:
            problems.append("%s carries a signed scope where a statement belongs" % where)
            continue
        if not of_its_kind(kind, said):
            problems.append("%s carries a statement that is not one an entry of its kind signs" % where)
            continue
        _tally(kinds, kind, "another kind")
    for line in problems[:MAX_LINES]:
        out.fail(line)
    if len(problems) > MAX_LINES:
        out.fail("and %d more chain entries whose signature did not hold" % (len(problems) - MAX_LINES))
    if not problems:
        out.held("the %d chain entries that carry a signature are signed by the operator's key%s" % (sum(kinds.values()), _keys(kinds)))


def check_report_entries(manifest: Manifest, files: "dict[str, bytes]", header: "dict[str, tuple[str, ...]]", entries: "list[dict[str, object]]",
                         out: Output) -> None:
    """Find the chain's own record of the report: the entry written when this file was rendered, which must name what
    the header names, and the entry written when it was signed, which must hold the statement the signature file holds.
    Both signatures over that statement, the file's and the entry's, are checked where each is read."""
    sha = hashlib.sha256(files[manifest.report]).hexdigest()
    statement = read_signed(files[manifest.report + ".sig.json"], plain(manifest.report + ".sig.json"))[0]
    named = {"at": {"seq": int(header["at"][0]), "hash": header["at"][1]}, "renderer": header["tier"][1], "notes_sha256": header["hashes"][0],
             "scope_sha256": header["hashes"][1]}
    rendered = [e for e in entries if e.get("kind") == "report_rendered" and data_of(e).get("sha256") == sha and data_of(e).get("tier") == "full"]
    apart = [e for e in rendered if any(data_of(e).get(field) != value for field, value in named.items())]
    if not rendered:
        out.fail("no report_rendered entry in the chain names this report file's SHA-256 as a full tier")
    for entry in apart[:MAX_LINES]:
        out.fail("the report_rendered entry at chain entry %d names another head, renderer, notes file or scope than the report's header" % seq_of(entry))
    if len(apart) > MAX_LINES:
        out.fail("and %d more report_rendered entries that name another head, renderer, notes file or scope" % (len(apart) - MAX_LINES))
    if len(rendered) == 1 and not apart:
        out.held("chain entry %d records that this report file was rendered, with the head, renderer, notes file and scope its header names" % seq_of(rendered[0]))
    elif rendered and not apart:
        out.held("the %d report_rendered entries that name this report file, the last at chain entry %d, each name the head, renderer, notes file and "
                 "scope its header names" % (len(rendered), seq_of(rendered[-1])))
    signed = []
    for entry in entries:
        tiers = data_of(entry).get("tiers")
        if entry.get("kind") == "report_signed" and isinstance(tiers, dict) and tiers.get("full") == sha:
            signed.append(entry)
    if not signed:
        out.fail("no report_signed entry in the chain names this report file's SHA-256 as its full tier")
        return
    same = [e for e in signed if data_of(e).get("statement") == statement]
    if same:
        out.held("chain entry %d records the signing of this report file, with the statement its signature file holds" % seq_of(same[-1]))
    else:
        out.fail("the report_signed entry at chain entry %d holds another statement than the report's signature file" % seq_of(signed[-1]))


def check_index(manifest: Manifest, files: "dict[str, bytes]", header: "dict[str, tuple[str, ...]]", entries: "list[dict[str, object]]", out: Output) -> None:
    """Hold every row of the report's evidence index to the chain: each entry it names is in the chain, at or before the
    head the report is pinned at, with the hash the row gives."""
    try:
        rows = report_index(files[manifest.report].decode("utf-8"))
    except Refused as exc:
        out.fail(str(exc))
        return
    head = int(header["at"][0])
    problems: "list[str]" = []
    count = 0
    for claim, pairs in rows:
        for seq, entry_hash in pairs:
            count += 1
            if seq >= len(entries):
                problems.append("the evidence index row for claim %s names entry %d, and the chain holds no such entry" % (plain(claim), seq))
            elif entries[seq]["hash"] != entry_hash:
                problems.append("the evidence index row for claim %s names entry %d with a hash the chain does not hold there" % (plain(claim), seq))
            elif seq > head:
                problems.append("the evidence index row for claim %s names entry %d, which is after the head the report is pinned at" % (plain(claim), seq))
    for line in problems[:MAX_LINES]:
        out.fail(line)
    if len(problems) > MAX_LINES:
        out.fail("and %d more entries the evidence index names that the chain does not hold so" % (len(problems) - MAX_LINES))
    if not problems:
        out.held("the evidence index's %d rows name %d chain entries, each at or before the report's head, with the hash the chain holds there" % (len(rows), count))


# --- the client's witness (decision 0047, item 5) ------------------------------------------------------------------


def ssh_fields(blob: bytes, count: int) -> "list[bytes] | None":
    """`count` length-prefixed fields that make up the whole of `blob`, as OpenSSH writes them, or None when the bytes
    are anything else: a length that runs past the end, a field missing, or bytes left over."""
    fields: "list[bytes]" = []
    at = 0
    for _ in range(count):
        if at + 4 > len(blob):
            return None
        size = int.from_bytes(blob[at:at + 4], "big")
        at += 4
        if at + size > len(blob):
            return None
        fields.append(blob[at:at + size])
        at += size
    return fields if at == len(blob) else None


def read_client_key(raw: bytes) -> "tuple[str, bytes]":
    """A public key line's type and its key bytes as OpenSSH writes them, or Refused. The type before the key must be
    the type the key bytes name, so the type printed is the key's own."""
    refused = Refused("%s is not one OpenSSH public key line" % WITNESS_KEY)
    rows = [row for row in raw.splitlines() if row.strip()]
    parts = rows[0].split() if len(rows) == 1 else []
    try:
        # The type and the key are ASCII. What follows them is a comment in whatever bytes its writer chose, never read.
        words = [part.decode("ascii") for part in parts[:2]]
        if len(words) < 2 or KEY_TYPE.fullmatch(words[0]) is None or BASE64.fullmatch(words[1]) is None:
            raise refused
        blob = base64.b64decode(words[1], validate=True)
    except ValueError:
        raise refused from None
    named = blob[4:4 + int.from_bytes(blob[:4], "big")] if len(blob) >= 4 else b""
    if named != words[0].encode("ascii"):
        raise refused
    if named == ED25519:
        fields = ssh_fields(blob, 2)
        point = decode_point(fields[1]) if fields is not None and len(fields[1]) == 32 else None
        if point is None or small_order(point):
            raise refused
    return words[0], blob


def read_sshsig(raw: bytes) -> "tuple[bytes, bytes, bytes, bytes, bytes]":
    """An OpenSSH signature file's key bytes, namespace, hash name, signature type and signature bytes, or Refused.

    The file is the armored form `ssh-keygen -Y sign` writes: a magic word, version 1, then the public key, the
    namespace, a reserved field, the hash name and the signature, each with its length, and nothing after. The
    signature is itself a type and the signature bytes. This tool reads a file only when the reserved field is empty
    and the hash is one of the two the format names.
    """
    refused = Refused("%s is not an OpenSSH signature this tool can read" % WITNESS_SIG)
    try:
        rows = [row.strip() for row in raw.decode("ascii").splitlines() if row.strip()]
        if len(rows) < 3 or rows[0] != SSHSIG_BEGIN or rows[-1] != SSHSIG_END:
            raise refused
        blob = base64.b64decode("".join(rows[1:-1]), validate=True)
    except ValueError:
        raise refused from None
    if blob[:6] != SSHSIG_MAGIC or blob[6:10] != (1).to_bytes(4, "big"):
        raise refused
    fields = ssh_fields(blob[10:], 5)
    if fields is None:
        raise refused
    key_blob, namespace, reserved, hash_name, signature = fields
    parts = ssh_fields(signature, 2)
    if reserved != b"" or hash_name not in (b"sha256", b"sha512") or parts is None:
        raise refused
    return key_blob, namespace, hash_name, parts[0], parts[1]


def check_witness(root: str, manifest: Manifest, found: "list[str]", operator: "bytes | None", require: bool, out: Output) -> None:
    """Hold the witness over the manifest, when the bundle holds one. With none, `require` makes that a failure.

    Whatever the key's type, the signature file is read and must name the key in witness/client.pub and the namespace
    knight-bundle. The signature itself is verified here for an ssh-ed25519 key, and only once it verified is the key's
    fingerprint printed for the reader to compare: a fingerprint that matches the client's own key, printed beside a
    signature nobody verified, would tell a reader the wrong thing. For another type this tool says it did not verify
    the signature, names the key as the key the file claims, says that the witness bounds nothing until someone
    verifies it and how to do that by hand, and counts the witness as a check that did not hold, with `require` or
    without it: a run over a signature nobody verified never ends in the sentence that every check held.

    A witness under the operator's own key, `operator` when that key held, is none: it is one more signature by the
    party whose word the witness is there to bound.
    """
    present = [path for path in WITNESS_FILES if path in found]
    if not present:
        if require:
            out.fail("no witness is in the bundle, and %s asks for one" % REQUIRE_WITNESS)
        return
    if len(present) != len(WITNESS_FILES):
        out.fail("the witness is not whole: %s and %s come together, and only one is in the bundle" % (WITNESS_SIG, WITNESS_KEY))
        return
    try:
        kind, key_blob = read_client_key(read_file(root, WITNESS_KEY, MAX_WITNESS))
        signer, namespace, hash_name, sig_type, signature = read_sshsig(read_file(root, WITNESS_SIG, MAX_WITNESS))
        if kind.encode("ascii") == ED25519 and (sig_type != ED25519 or len(signature) != 64):
            raise Refused("%s is not an OpenSSH signature this tool can read" % WITNESS_SIG)
    except Refused as exc:
        out.fail(str(exc))
        return
    fields = ssh_fields(key_blob, 2)
    if operator is not None and kind.encode("ascii") == ED25519 and fields is not None and fields[1] == operator:
        out.fail("the witness key is the operator's own key, so the witness is the operator's signature and nobody else's")
        return
    if signer != key_blob:
        out.fail("the witness signature was made by another key than %s holds" % WITNESS_KEY)
        return
    if namespace != NAMESPACE:
        out.fail("the witness signature was made under another namespace than %s, so it is no witness of this bundle" % NAMESPACE.decode("ascii"))
        return
    fingerprint = "SHA256:%s" % base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")
    if kind.encode("ascii") != ED25519:
        out.say("not checked: the witness, since its key is of type %s, which this tool does not verify itself" % plain(kind))
        # One row, which opens with words that say what it is: the fingerprint is 50 characters, so the line is 70 and
        # the writer cuts nothing. A row with the fingerprint first is the shape of a key whose signature verified.
        out.say("  unverified claim: %s" % fingerprint)
        out.say("  that is the key the file %s claims, and no more: this tool did not check that this key signed anything" % WITNESS_KEY)
        out.say("  until the command below says the signature is good, nothing in this bundle bounds when the chain was written")
        # The reader makes the file from the key their client gave them. This tool prints no key for it and sends the
        # reader to no file of the bundle: the key file's comment is bytes this tool never read or cleaned. And with the
        # client's own key in the file, the command holds the signature to that key, not to the one the bundle claims.
        out.say("  to check it by hand, make a file outside this folder that holds one line: the words of the next row, one space, and then the line of the "
                "public key file your client gave you, never the one in this bundle")
        out.say('  client namespaces="%s"' % NAMESPACE.decode("ascii"))
        # The command is longer than a row, and a row the writer cut would leave the signature file's path opening a
        # row of its own: pasted into a shell, that row would run the bundle's file where the bundle was unpacked with
        # the file marked as a program. So it is written as two lines, each shorter than a row. The first ends in a
        # backslash, which joins the two in a shell, and the second opens with an option, which alone runs nothing.
        out.say("  then, in this folder, run this one command with the path of that file in place of the first word in capitals. It is on two rows, and the "
                "backslash that ends the first joins them")
        out.say("  ssh-keygen -Y verify -f ALLOWED -I client -n %s \\" % NAMESPACE.decode("ascii"))
        out.say("  -s %s < %s" % (WITNESS_SIG, MANIFEST))
        out.say("  when it says the signature is good, the key your client gave you signed this manifest")
        out.fail("the witness is in the bundle and this tool did not verify its signature: a signature nobody verified counts as a check that did not hold")
        return
    digest = hashlib.sha256(manifest.raw).digest() if hash_name == b"sha256" else hashlib.sha512(manifest.raw).digest()
    covered = SSHSIG_MAGIC + b"".join(len(field).to_bytes(4, "big") + field for field in (namespace, b"", hash_name, digest))
    if fields is None or not ed25519_verify(fields[1], covered, signature):
        out.fail("the witness signature is not the client key's over this manifest")
        return
    out.held("the key in %s signed this manifest under the namespace %s: if that key is the client's, the chain's head has not moved since the client signed"
             % (WITNESS_KEY, NAMESPACE.decode("ascii")))
    out.say("witness key fingerprint:")
    out.say("%s (%s)" % (fingerprint, kind))  # a line of its own, as the operator key's is
    out.say("  compare it with the key your own client holds: ssh-keygen -l -f on their public key file prints this form")


def check(root: str, require_witness: bool, out: Output) -> int:
    """Run every check over the bundle at `root`; return the exit status."""
    try:
        if not os.path.isdir(root):
            raise Refused("%s is not a folder this tool can read" % shown(root))
        manifest = read_manifest(root)
    except Refused as exc:
        out.fail(str(exc))
        return 2
    out.say("bundle format: %s" % FORMAT)
    out.say("engagement: %s" % plain(manifest.engagement))
    try:
        found, problems = walk(root)
    except Refused as exc:
        out.fail(str(exc))
        return 2
    if any(path in found for path in WITNESS_FILES):
        out.say("witness: the bundle holds one. Until a line below says it held, nothing in this bundle bounds when the chain was written.")
    else:
        out.say("witness: none. Every signature in this bundle is the operator's own, and nothing in it bounds when the chain was written.")
    files = check_files(root, manifest, found, problems, out)
    say_own_copy(files, out)
    key = check_operator_key(manifest, files, out)
    signed = check_manifest_signature(root, manifest, key, out)
    entries = check_chain(manifest, files, out)
    check_scope(manifest, files, key, out)
    header = check_report(manifest, files, key, entries, out)
    # A signature check is milliseconds of plain Python and a chain at its cap holds a couple of hundred thousand, so a
    # bundle whose manifest the operator's key did not sign is not owed them: it has failed already.
    if key is not None and entries is not None and signed:
        check_signed_entries(manifest, key, entries, out)
    else:
        out.say("not checked: the signatures in the chain, since %s did not hold"
                % ("the operator's key" if key is None else "the chain" if entries is None else "the manifest's signature"))
    if header is not None and entries is not None:
        check_report_entries(manifest, files, header, entries, out)
        check_index(manifest, files, header, entries, out)
    else:
        out.say("not checked: the report's own chain entries and its evidence index, since %s did not hold" % ("the chain" if header is not None else "the report"))
    check_witness(root, manifest, found, key, require_witness, out)
    if entries is None:
        out.say("the chain does not hold, so nothing is counted from it")
    else:
        say_counts(entries, out)
    return 1 if out.failed else 0


def main(argv: "list[str]") -> int:
    flags = [word for word in argv if word.startswith("-")]
    folders = [word for word in argv if not word.startswith("-")]
    if len(folders) != 1 or any(flag != REQUIRE_WITNESS for flag in flags):
        Output(errors=True).say(USAGE)
        return 2
    out = Output()
    try:
        code = check(folders[0], REQUIRE_WITNESS in flags, out)
    except KeyboardInterrupt:
        # The reader stopped a run, perhaps a long one. It ends as every run does, with the list and the sentence, and
        # as a check that did not hold: nothing above it is the whole answer.
        out.fail("this tool was stopped before it finished, so the rest was not checked")
        code = 1
    except Exception as exc:  # noqa: BLE001 - whatever a bundle made this tool do, the answer is words and a failure
        out.fail("this tool stopped on something in the bundle it did not expect (%s), so the rest was not checked" % type(exc).__name__)
        code = 1
    out.say("This tool cannot check:")
    for line in CANNOT_CHECK:
        out.say("- " + line)
    out.say(NOT_HELD % out.failed if out.failed else HELD)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
