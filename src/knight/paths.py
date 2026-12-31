"""The Knight home, owner-only folders and files under it, and the one rule for an id that names one.

`named_home` is the one place that reads KNIGHT_HOME, and only `home` and the
`knight anchor` commands call it: every module takes the home from `home`,
directly or through `passkey.home` and `approval.default_ledger`, and
`scripts/check_repo.py` `check_home_reads` refuses a read in any other module
under src/knight. `home_env` names the variable for a process Knight starts
(knightd.py `clean_env`), so that name too is written only here. With the
root-owned anchor installed (anchor.py), the home is the state folder it
pins: `home` refuses another. Two callers ask it not to (`strict=False`):
the kill switch, and daemons.py `config_path`, which the halt's sweep shares
with every caller that reads the docker settings.

Engagement and run ids become folder and file names, so every module that
reads or writes by id checks it with `safe_id`: letters, digits, dot, dash
or underscore, 1 to 128 characters, and never `.` or `..`. Each caller
raises its own error with its own wording when the check fails.

`write_private` and `replace_private` flush each file and its folder to the
drive, since a decision rests on what they hold. `replace_volatile` swaps a
small file in whole with no flush at all: it is for state a crash may lose
and nobody decides from, such as the command a call has in flight
(observe.py), which only knight status reads.
"""

from __future__ import annotations

import fcntl
import os
import pwd
import re
import sys
import tempfile
from pathlib import Path

from knight import anchor

SAFE_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# macOS's fcntl command that asks the drive to write out its cache; Python's fcntl module names it only on macOS.
F_FULLFSYNC = 51


class HomeError(anchor.AnchorError):
    """KNIGHT_HOME names no folder Knight can use: a value that is not an absolute path. An AnchorError, so every
    command that refuses an unsafe home already refuses this one in its own words."""


# How much of a KNIGHT_HOME value a refusal echoes, so a very long value cannot flood the terminal.
SHOWN = 80


def default_home() -> Path:
    """`.knight` in the user's home folder: the Knight home when KNIGHT_HOME is unset."""
    return Path.home() / ".knight"


def vm_state() -> Path:
    """The folder sandbox/vm/knight-re.sh keeps its files in, outside the guest's reach: `.knight/knight-re` in the account's
    own home (account_home), whatever KNIGHT_HOME or $HOME names, as the script reads it from the password database. One
    VM serves every Knight home on the machine, so a record of what it has served kept in one home would say nothing to
    another. Every reader of that folder asks this function, so the tests put a folder of their own in its place
    (tests/conftest.py `_private_vm_state`)."""
    return account_home() / ".knight" / "knight-re"


def home_problem() -> str | None:
    """Why KNIGHT_HOME names no folder Knight can use, or None: a value that is not an absolute path, an empty one
    included. Such a home would depend on the folder a command runs in, and the gate runs OPA from a temporary
    folder, where a relative path names nothing. It is never resolved against the working folder."""
    named = os.environ.get("KNIGHT_HOME")
    if named is None or os.path.isabs(named):
        return None
    shown = named if len(named) <= SHOWN else named[:SHOWN] + "..."
    return (f"KNIGHT_HOME is {shown!r}, which is not an absolute path; Knight never reads its home against the folder a "
            "command runs in, so set KNIGHT_HOME to an absolute path, or unset it for ~/.knight")


def named_home() -> Path:
    """The folder the environment names as the Knight home, KNIGHT_HOME or `.knight` in the user's home folder, read without the anchor.

    Only `home`, which holds it to the anchor, and `knight anchor check` and `init`, which show it beside what the
    anchor pins, read it; every folder Knight keeps state in comes from `home`. A KNIGHT_HOME that is not an absolute
    path, an empty one included, raises HomeError (`home_problem`).
    """
    problem = home_problem()
    if problem is not None:
        raise HomeError(problem)
    named = os.environ.get("KNIGHT_HOME")
    return default_home() if named is None else Path(named)


def home_fallback() -> Path | None:
    """The folder a non-strict read uses because KNIGHT_HOME is not an absolute path and no anchor that can be trusted
    pins one: `default_home`. None when the variable is usable, or when a trusted anchor pins the state folder.
    The kill switch reports a halt made there as incomplete (cli.py `_halt`)."""
    if home_problem() is None:
        return None
    try:
        found = anchor.load()
    except anchor.AnchorError:
        return default_home()
    return default_home() if found is None else None


def home_env(home: Path) -> dict[str, str]:
    """The environment entry that names `home`, as an absolute path, as the Knight home of a process Knight starts."""
    return {"KNIGHT_HOME": str(Path(home).absolute())}


def account_home() -> Path:
    """The account's own home folder, read from the password database for the real user id, never from $HOME: the
    environment can name another folder, and the root-owned anchor pins the Knight home, not $HOME."""
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def net_shared_dir() -> Path:
    """The folder knight-net's shared files live in, .knight/knight-net in the account's own home (account_home),
    whatever KNIGHT_HOME or $HOME names: the generation sandbox/vm/knight-net.sh create writes, its spent, touched and
    engagement marks, and the route lock. One VM serves every Knight home on the Mac, so what is true of it is kept
    where every home reads it, and a call with HOME pointed elsewhere still reads the marks every other call reads."""
    return account_home() / ".knight" / "knight-net"


def home(strict: bool = True) -> Path:
    """The Knight home: the folder KNIGHT_HOME names, or `.knight` in the user's home folder when it names none, held to the state folder the root-owned anchor pins when one is installed.

    Strict, the default, it raises AnchorError when the environment names another folder, naming both, and when the
    anchor is unsafe or not understood, so nothing reads or writes state in a folder an agent chose. With
    `strict=False` it gets the pinned folder when the environment names another, and the named folder when the
    anchor cannot be trusted, so a halt never waits on the anchor and never raises because of it. audit.py `halt` and
    its sweep ask that way, and so does daemons.py `config_path` for every caller, since the sweep shares it: each
    command that reads the docker settings (knight run, knight lab, image builds, the doctor rows) reads them from
    the pinned folder and never raises here. A KNIGHT_HOME that is not an absolute path raises HomeError when
    strict; not strict, it gives the pinned folder of a trusted anchor, or `default_home` with none (`home_fallback`).
    """
    # Strict, a KNIGHT_HOME that is not absolute raises HomeError here. Not strict, it names no folder: the halt then
    # takes the pinned folder from a trusted anchor, or default_home (home_fallback), and never raises.
    named = named_home() if strict or home_problem() is None else None
    try:
        found = anchor.load()
    except anchor.AnchorError:
        if strict:
            raise
        return default_home() if named is None else named
    if found is None:
        return default_home() if named is None else named
    if named is not None and anchor.same_path(named, found.state):
        return named
    if strict:
        raise anchor.AnchorError(f"the Knight home {named} is not the state folder the anchor pins: {found.path} pins {found.state}; "
                                 f"set KNIGHT_HOME to {found.state}")
    return found.state


def safe_id(value: str) -> bool:
    """True when `value` can name a file or folder. A caller that may hold a non-string checks the type first."""
    return SAFE_ID.fullmatch(value) is not None and value not in (".", "..")


def private_dir(path: Path) -> Path:
    """Create each missing level owner-only; mkdir's mode covers only the last one otherwise."""
    for level in reversed([path, *path.parents]):
        if not level.exists():
            # Another writer may create it between the check and the mkdir.
            level.mkdir(mode=0o700, exist_ok=True)
    return path


def flush(fd: int) -> None:
    """Flush `fd` to the drive itself, not only to the drive's cache, or raise OSError.

    On macOS `fsync` hands the data to the drive, which may keep it in a volatile cache; F_FULLFSYNC asks the drive
    to write its cache out. A volume that refuses F_FULLFSYNC (some network and external volumes) gets `fsync`, the
    most it offers. Elsewhere `fsync` is the full flush.
    """
    if sys.platform == "darwin":
        try:
            fcntl.fcntl(fd, F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def fsync_dir(path: Path) -> None:
    """Flush folder `path`, so a file created, renamed or removed in it keeps its name after a power loss."""
    fd = os.open(path, os.O_RDONLY)
    try:
        flush(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def write_private(path: Path, data: bytes) -> None:
    """Write a new owner-only file and flush it and its folder. An existing file is never overwritten: that raises FileExistsError."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_all(fd, data)
        flush(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def replace_private(path: Path, data: bytes) -> None:
    """Replace `path` with `data`, owner-only, through a temp file beside it that is flushed before it takes the name; then flush the folder.

    The temp file is new, with a name nobody can predict (tempfile.mkstemp opens it with O_CREAT and O_EXCL, mode 0600),
    so a link planted beside `path` is never followed. A temp file a failed write leaves is removed.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            _write_all(fd, data)
            flush(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    fsync_dir(path.parent)


def replace_volatile(path: Path, data: bytes) -> None:
    """Replace `path` with `data`, owner-only, through a temp file beside it, and flush neither the file nor its folder.

    For small files a crash may lose and nobody decides from, such as the in-flight record observe.py keeps. The temp
    file is made as `replace_private` makes its own (tempfile.mkstemp: a new name nobody can predict, O_CREAT and
    O_EXCL, mode 0600), so a link planted beside `path` is never followed, and it is removed when any step fails. The
    folder must exist; the caller makes it with `private_dir`. Never use it for evidence, chain entries, queue rows,
    pause flags or any file a decision rests on: those take `write_private` or `replace_private`.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            _write_all(fd, data)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def shared(folder: Path) -> bool:
    """True when users other than the owner can write `folder`: its group or others hold the write bit."""
    return folder.stat().st_mode & 0o022 != 0


# --- places on this machine a recorded reason never names --------------------------------------
# A refusal's or a failure's words become a recorded reason, the chain keeps it and a report prints it, so a path of the
# operator's machine in those words would carry the Knight home, the repository and the user's name into every tier.
# Knight writes each of these places as fixed words instead, when the entry is written (audit.append, run.write_record),
# and from knight.report/8 on the report does the same in Knight's own words in both tiers when it is built
# (report._knights_words), for a chain written before.
KNIGHT_HOME_WORDS = "<Knight home>"
REPOSITORY_WORDS = "<repository>"
VMS_WORDS = "<virtual machines>"
HOME_FOLDER_WORDS = "~"
# A place is replaced only where it stands whole and where a message of the system or a tool puts a path: at the start
# of the text, after a space, a quote, a backtick, an opening bracket, brace or angle bracket, a pipe, an equals sign,
# a colon, a comma, a semicolon or a letter (Docker writes a list as [/a /b], and a flag may run into its path, as
# -v/srv/al does), or right after unix:// or file://, with any number of slashes before and inside it.
# A letter leads a place only as the end of a word with no slash in it (SLASHED_WORD), so /mnt/srv/al is
# not /srv/al and a URL's path, http://example.test/srv/al, is kept; never after a digit, a dot, a dash, an underscore
# or a closing bracket, so http://[2001:db8::1]/srv/al keeps its path too. After it may come a slash, the text's end,
# or any character but a letter, a digit, a dash or an underscore; a full stop too, unless a name character follows
# it, so a sentence may end on a place and /srv/al.d is not /srv/al.
PLACE_LEAD = r"(?:^|(?<=[\s'\"`(\[{<|=:,;A-Za-z])|(?<=unix://)|(?<=file://))"
PLACE_TAIL = r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
# The word a place stands at the end of, from the last space before it: a letter before a place leads it only when
# this holds no slash.
SLASHED_WORD = re.compile(r"\S*/\S*$")
# A Mac's volumes ignore case by default, so a message may spell a place in another case than the environment does:
# there a place is found in any case. Elsewhere a path's case is its own.
CASELESS = sys.platform == "darwin"
# A place of fewer path parts than this, such as /root or /app, is never one: it names no user, and it is the kind of
# path a target's own words hold, which Knight must not rewrite.
PLACE_PARTS_MIN = 3


def machine_places() -> list[tuple[str, str]]:
    """Each place on this machine a recorded reason must not name, with the fixed words that stand for it, longest text
    first: the Knight home, the repository root, the folder of Knight's virtual machines, whose Docker sockets a daemon's
    error names, and the user's home folder, each as given and with its links followed.
    One that is two of these keeps the words of the first. A place that cannot be found is left out, and so is one of fewer than PLACE_PARTS_MIN parts, so this never raises:
    the halt's own entries pass through it. audit.append works them out once, before it takes the chain's lock."""
    found: dict[str, str] = {}

    def repository() -> Path:
        from knight import gate  # gate's imports reach the chain's own; read only when a reason is written

        return gate.repo_root()

    def machines() -> Path:
        from knight import confine  # read only when a reason is written, as the repository's module is

        return confine.lima_home()

    for get, words in ((lambda: home(strict=False), KNIGHT_HOME_WORDS), (repository, REPOSITORY_WORDS), (Path.home, HOME_FOLDER_WORDS), (machines, VMS_WORDS)):
        try:
            place = get()
            forms = [str(place), str(place.resolve())]
        except Exception:  # noqa: BLE001 - any failure to find a place leaves it out; the entry is written all the same
            continue
        for form in forms:
            if len(Path(form).parts) >= PLACE_PARTS_MIN and form not in found:
                found[form] = words
    return sorted(found.items(), key=lambda pair: -len(pair[0]))


def unplaced(text: str, places: list[tuple[str, str]] | None = None) -> str:
    """`text` with each place of `places` (machine_places when None) that stands whole (PLACE_LEAD, PLACE_TAIL, and after a
    letter only at the end of a word with no slash, SLASHED_WORD) replaced by its fixed words, in one pass over the text with the longest place tried first at
    each point, so the Knight home inside the home folder reads <Knight home> and not ~/.knight, and no replacement makes
    another place stand whole. A place may be written with doubled slashes, and on a Mac in any case (CASELESS); slashes
    before it are kept. A text that holds none comes back as it was."""
    folded = text.casefold() if CASELESS else text
    present = [(place, words) for place, words in (machine_places() if places is None else places)
               if (Path(place).name.casefold() if CASELESS else Path(place).name) in folded]
    if not present:
        return text
    bodies = ["(" + "/+".join(re.escape(part) for part in Path(place).parts[1:]) + ")" for place, _words in present]
    pattern = PLACE_LEAD + "(/*)/+(?:" + "|".join(bodies) + ")" + PLACE_TAIL

    def put(m: re.Match[str]) -> str:
        if m.start() and text[m.start() - 1].isalpha() and SLASHED_WORD.search(text, 0, m.start()):
            return m.group(0)
        at = next(i for i in range(2, len(present) + 2) if m.group(i) is not None)
        return m.group(1) + present[at - 2][1]

    return re.sub(pattern, put, text, flags=re.IGNORECASE if CASELESS else 0)
