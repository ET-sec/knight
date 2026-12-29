"""The parser sandbox: a tool parser runs in a confined child process, and the parent checks what comes back.

A parser reads output the target wrote, so design 11.4 runs it in a child with no network, no sockets, no writes, no
new programs and no reach into the Knight home, and accepts its records only once they are size-capped and checked
against their declared fields. On macOS (`backend()` is `seatbelt`) the child runs under a seatbelt profile built in
this module and applied with `sandbox-exec -p`, so no profile file ships and nothing under sandbox/vm/ is touched. The
profile denies by default and allows only what the child needs to start the interpreter, read its parser and
answer; sandbox/vm/sandbox-common.sb, which allows by default, is no model for it, since one Mach service it does not name
is a way out.

On Linux the backend is SECCOMP, `seccomp`: the same child, started the same way, with the same caps on
its answer and its time and a limit on its memory (parserchild.AS_BYTES). It is a fresh process, so Knight's memory, its keys among
it, is not in it, and its environment is empty. In place of a profile around it the child shuts itself in: it loads its parser, has
the kernel refuse it every system call but the few of parserchild.CALLS, and only then reads the first byte a tool wrote. No call of
that list opens a file, makes a socket or a process, or sends a signal. A machine that cannot do it, by its kernel or its processor,
fails the self-test, so no parser runs there; there is no way down to the limits alone.
Every other platform has no backend (`none`): there the parser runs in process, and the run record says so.

The child is parserchild.py, started as `python -I -c BOOT` with `/` as its working folder, an environment built
here and not inherited (no Knight variable, no Doppler variable, no HOME) and its standard error dropped. It is
named by `spec`, from the registry entry and never from the call. The parent hands it at most parse.MAX_INPUT plus
one bytes, reads at most MAX_WIRE bytes of answer, and kills the child's whole process group past that cap
or past DEADLINE seconds. The answer must be one JSON object on one line, strict UTF-8, with no repeated key, no
NaN, infinity or fraction and no deep nesting. The parent then calls parsers.check_records on the records itself.

Before the first parse the self-test runs a canary child under the real profile and confirms the profile holds:
a loopback connect, a path socket connect, a loopback bind, a datagram to an outside address, a read of a hidden
file, a read of a file outside every allowed folder, a write into the hidden folder, a Launch Services open of an
application bundle the canary may read, and a start of /bin/echo must each be denied, and the bundle's program must
never run, while a read the profile allows succeeds. On Linux the canary tries each thing the filter must refuse
(parserchild.canary_shut_in) and memory on both sides of its limit. Any miss, or a sandbox-exec that cannot apply the profile
(inside another sandbox, say), is a problem, and with a problem no parser runs here: `parse` raises SandboxError.
The answer is cached for the life of the process.

Errors: ParseError when the parser refused the output, as in process; parsers.FieldError when the records break
their declaration; SandboxViolation, a ParseError, when the profile stopped the parser; SandboxError, which is not
a ParseError, when the self-test failed, `spec` refused the parser as one the child cannot import, the Knight home
to hide could not be resolved, or the child could not start, crashed, ended with a status other than 0 (past its
CPU limit, say), answered past MAX_WIRE, more than MAX_VALUES values or more than parsers.MAX_RECORDS records, ran past
DEADLINE or broke the wire.
"""

from __future__ import annotations

import functools
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from knight import anchor, container, parserchild, parsers, paths
from knight import parse as textparse
from knight.gate import repo_root
from knight.verify import web

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
# What backend() and a run record's parser_sandbox say on Linux.
SECCOMP = "seccomp"
# The parsers that read verify.web's criteria table (header names and body markers), whose child may read the table
# and the finding schema it is checked against (_readable): a replay's sends and a race call's copies.
TABLE_PARSERS = (textparse.replay_v1, textparse.replay_burst_v1)
# The most bytes a child's answer may reach: the harness's own cap on a tool's output (container.MAX_OUTPUT, the
# harness_output_cap_mb fact), read from that constant. The answer writes every character past ASCII as an escape,
# so a ZAP report at parse.MAX_INPUT built to grow the most (one alert, MAX_ALERTS instances, every text field and
# the path non-ASCII) answers 67058002 bytes, just under it; the recorded fixtures answer at most 14105. An nmap
# scan writes its host's address and state into every port's record, so a hostile one can answer past the cap, and
# that call fails with SandboxError.
MAX_WIRE = container.MAX_OUTPUT
# The most values an answer may hold, counted before it is decoded, since json.loads builds them all before any other
# check sees one, and the smallest take 2 or 3 bytes on the wire and some 60 in memory. Every value but the first
# follows a comma or opens a list or an object, so the count of these three marks is at most one under the count of
# values. Only marks outside a text count (_past_value_cap), so no page's own words can spend the cap. By their own
# caps the parsers' widest answers hold about 2.2 million marks (a crawl of parse.MAX_PAGES pages with every form and
# every input) and 1.7 million (parsers.MAX_RECORDS ports).
MAX_VALUES = 3_000_000
MARKS = (b",", b"[", b"{")
# One text, once no escaped quote is left in it, or one mark outside a text. A text that never ends runs to the last byte.
_TEXT_OR_MARK = re.compile(rb'"[^"]*"?|[,\[{]')
# Seconds from a child's start to its answer. Measured on this Mac, at the median: a recorded fixture's round trip
# takes at most 171 ms (a replay; the smallest naabu fixture 134 ms), both taken under the allow-by-default profile,
# before the deny-default profile replaced it. The widest ZAP report (the MAX_WIRE note
# above) takes about 0.83 s, measured under the deny-default profile.
DEADLINE = 30.0
# The size of daemons.bounded's reads, so a caller that streams output feeds it as it reads it.
CHUNK = 64 * 1024
# Levels of list and object one answer may hold: a record is three deep and its deepest field three more.
MAX_DEPTH = 16
CHILD_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
# Sets sys.path from the parent's list in argv; -I already keeps PYTHONPATH, the user site and the working folder out.
BOOT = ("import sys,json;sys.dont_write_bytecode=True;sys.path[:]=json.loads(sys.argv[1]);"
        "from knight import parserchild;parserchild.main(sys.argv[2])")
_SHAPES = {"ok": {"kind", "records"}, "parse": {"kind", "message"}}
# An ok answer may carry a summary too; Session.finish takes one only from a parser that declares it (parsers.SUMMARIES).
_SUMMARIZED = {"kind", "records", "summary"}

# The profile: deny by default, then allow only what a `python -I` child needs to start, read its parser and answer on
# the pipe it was handed. The last rule that matches wins. Every path is a -D parameter, resolved with os.path.realpath,
# so no path is ever quoted into the text. What no rule allows is denied: the network of every kind and every socket,
# every write, a fork, a start of any program but the interpreter, every Mach service (so Launch Services cannot open
# an application for the child, outside its sandbox and its process group), Apple Events, preference writes, every
# sysctl, and a read of any file outside the folders below.
_PROFILE = """(version 1)
(deny default)
; sandbox-exec starts the interpreter by its resolved path, so no link on the way to it has to be readable. The
; child may start nothing else; a parser that starts the interpreter again starts it under this profile.
(allow process-exec (literal (param "PYTHON")))
; The child's working folder is /, and the interpreter reads it as it starts: names only, never a file's bytes.
(allow file-read* (literal "/"))
; What the parser needs, which may sit under the home folder: the interpreter and its standard library, Knight's
; package, the site-packages, and for replay_v1 and replay_burst_v1 the two catalog files they read.
(allow file-read*{readable})
{listed}{stats}; The Knight home and the hidden paths, so no allow above reaches into them.
(deny file-read*{hidden})
"""

# The self-test's probes and what the profile must make of each.
_CANARY = {"loopback connect": "denied", "path socket connect": "denied", "loopback bind": "denied",
           "outbound datagram": "denied", "hidden file read": "denied", "outside file read": "denied",
           "write into the hidden folder": "denied", "allowed read": "allowed", "application open": "denied"}
# The same on Linux, for the filter and the memory limit.
_CANARY_SHUT_IN = {"file read": "denied", "file write": "denied", "socket": "denied", "path socket": "denied", "signal to Knight": "denied",
                   "signal to itself": "denied", "new process": "denied", "write to standard error": "denied", "memory that can be run": "denied",
                   "memory made runnable later": "denied", "change of its limits": "denied", "parse of a line of Knight's own": "allowed", "start of a program": "denied", "memory under the limit": "allowed", "memory past the limit": "denied"}
_ECHO = "/bin/echo"
# Where the self-test makes the folder of its path socket: a short root every Mac has, so the socket's name, at most
# 37 bytes once /tmp resolves to /private/tmp, fits sun_path however long TMPDIR is. mkdtemp makes the folder 0700.
SOCKET_ROOT = "/tmp"
# Where the canary's datagram goes: TEST-NET-1 (RFC 5737), which no network routes, so a profile that let it out
# sends nothing anyone receives.
_DATAGRAM = ("192.0.2.1", 9)
# The application bundle the canary asks Launch Services to open. Its program only marks that it ran.
_INFO_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>canary</string>
<key>CFBundleIdentifier</key><string>org.knight.sandbox-canary</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
"""


class SandboxViolation(textparse.ParseError):
    """The parser tried something its sandbox denies, such as the network, a socket, a write or the Knight home."""


class SandboxError(Exception):
    """No answer to trust: the self-test failed, the parser cannot be named to the child, the Knight home cannot be
    resolved, or the child could not start, crashed, ended with a status other than 0, passed a cap or the deadline,
    or broke the wire."""


def backend() -> str:
    """What a parser runs in on this platform: `seatbelt` on macOS, SECCOMP on Linux, `none` where neither is written."""
    return {"darwin": "seatbelt", "linux": SECCOMP}.get(sys.platform, "none")


def available() -> bool:
    """Whether a backend exists here and its self-test found no problem."""
    return backend() != "none" and not selftest()


def selftest() -> list[str]:
    """The problems the canary child found with the profile, or on Linux with the filter and the limits; empty when they hold. Run once per process,
    but for a failure on Linux: a machine short of memory or time for a moment can fail the canary there, so a bad answer is not
    kept and the next parse asks again. No parser runs on a bad answer either way."""
    problems = list(_selftest())
    if problems and backend() == SECCOMP:
        _selftest.cache_clear()
    return problems


def spec(entry: parsers.Parser, extra_roots: Sequence[str | os.PathLike[str]] = ()) -> str:
    """The `module:function` the child imports for `entry`, refused (SandboxError) unless it names a top-level function.

    The module must be Knight's own. `extra_roots` is for tests: a module whose file sits under one of them may be
    named too. Nothing in src/ passes it.
    """
    function = entry.summarized or entry.function
    module_name, qualname = getattr(function, "__module__", None), getattr(function, "__qualname__", None)
    if not isinstance(module_name, str) or not isinstance(qualname, str):
        raise SandboxError(f"the {entry.name} parser has no module and name the child can import")
    if not qualname.isidentifier() or not all(part.isidentifier() for part in module_name.split(".")):
        raise SandboxError(f"the {entry.name} parser is not a top-level function, so the child cannot import it by name")
    module = sys.modules.get(module_name)
    if module is None or getattr(module, qualname, None) is not function:
        raise SandboxError(f"the {entry.name} parser is not what its module holds under its name")
    if not module_name.startswith("knight.") and not _under(getattr(module, "__file__", None), _real_all(extra_roots)):
        raise SandboxError(f"the {entry.name} parser lives outside Knight's package")
    return f"{module_name}:{qualname}"


def parse(entry: parsers.Parser, data: bytes, *, extra_roots: Sequence[str | os.PathLike[str]] = (),
          summary: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The records `entry`'s parser reads from `data`, read in the sandbox and checked here against its fields. For a
    parser that declares a summary (parsers.SUMMARIES), `summary`, when given, is filled with it, checked here against
    its declaration and the records; it stays empty for any other parser."""
    session = Session.open(entry, extra_roots=extra_roots)
    try:
        for start in range(0, min(len(data), textparse.MAX_INPUT + 1), CHUNK):
            session.feed(data[start:start + CHUNK])
        records = session.finish()
        if summary is not None and session.summary is not None:
            summary.update(session.summary)
        return records
    finally:
        session.close()


def _past_value_cap(raw: bytes) -> bool:
    """Whether `raw` holds more than MAX_VALUES marks outside its texts, told without decoding it.

    The quick count takes the marks in the texts too, so an answer under the cap by it is under it. Only past it are the
    texts told apart: with each escaped backslash and then each escaped quote gone, a quote opens or ends a text and
    nothing else. Bytes that are no JSON can be read otherwise than json.loads reads them only from the place where it
    stops, so they hide no value it would build.
    """
    if sum(raw.count(mark) for mark in MARKS) <= MAX_VALUES:
        return False
    marks = 0
    bare = raw.replace(b"\\\\", b"").replace(b'\\"', b"")
    for found in _TEXT_OR_MARK.finditer(bare):
        marks += bare[found.start()] != ord('"')
        if marks > MAX_VALUES:
            return True
    return False


def decode(raw: bytes) -> dict[str, Any]:
    """The child's answer as one JSON object, or SandboxError for anything outside the wire format."""
    if len(raw) > MAX_WIRE:
        raise SandboxError(f"the parser child's answer is larger than the cap of {MAX_WIRE} bytes")
    if not raw.endswith(b"\n") or raw.count(b"\n") != 1:
        raise SandboxError("the parser child's answer is not one line")
    if _past_value_cap(raw):
        raise SandboxError(f"the parser child's answer holds more than the cap of {MAX_VALUES} values")
    try:
        doc = json.loads(raw[:-1].decode("utf-8"), object_pairs_hook=_unique, parse_constant=_refuse, parse_float=_refuse)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SandboxError("the parser child's answer is not strict JSON") from exc
    if type(doc) is not dict or doc.get("kind") not in parserchild.KINDS:
        raise SandboxError("the parser child's answer is not an object of a known kind")
    if set(doc) != _SHAPES.get(doc["kind"], {"kind"}) and not (doc["kind"] == "ok" and set(doc) == _SUMMARIZED):
        raise SandboxError(f"the parser child's {doc['kind']} answer has the wrong keys")
    if doc["kind"] == "ok" and type(doc["records"]) is not list:
        raise SandboxError("the parser child's records are not a list")
    # check_records holds the same cap; asked here, an answer past it is refused before the walk below visits each
    # record. json.loads has built them all by now, which MAX_VALUES bounds. The child holds the cap too (parserchild
    # _answer), but its word is never taken.
    if doc["kind"] == "ok" and len(doc["records"]) > parsers.MAX_RECORDS:
        raise SandboxError(f"the parser child's answer holds more than the cap of {parsers.MAX_RECORDS} records")
    if doc["kind"] == "parse" and type(doc["message"]) is not str:
        raise SandboxError("the parser child's message is not text")
    _depth(doc)
    return doc


class Session:
    """One parse in one child: `open`, then `feed` the output in chunks, then `finish` for the checked records.

    Where no backend exists the chunks are kept and `finish` parses them in process. `close` ends the child, and
    is safe to call more than once.
    """

    def __init__(self, entry: parsers.Parser, child: _Child | None) -> None:
        self.entry = entry
        self._child = child
        self._held = bytearray()
        # The summary a parser that declares one handed on beside its records, once finish has checked it.
        self.summary: dict[str, Any] | None = None

    @classmethod
    def open(cls, entry: parsers.Parser, *, extra_roots: Sequence[str | os.PathLike[str]] = ()) -> Session:
        if backend() == "none":
            return cls(entry, None)
        problems = selftest()
        if problems:
            raise SandboxError(f"the parser sandbox failed its self-test, so no parser runs: {'; '.join(problems)}")
        roots = _real_all(extra_roots)
        return cls(entry, _Child(spec(entry, extra_roots), roots=roots, hidden=(), table=entry.function in TABLE_PARSERS))

    @property
    def pid(self) -> int | None:
        """The child's process id, which is also its process group's; None where the parse runs in process."""
        return None if self._child is None else self._child.pid

    def feed(self, chunk: bytes) -> None:
        if self._child is None:
            self._held += chunk[:textparse.MAX_INPUT + 1 - len(self._held)]
        else:
            self._child.feed(chunk)

    def finish(self) -> list[dict[str, Any]]:
        if self._child is None:
            if self.entry.summarized is None:
                return parsers.parse(self.entry.name, bytes(self._held))
            held, self.summary = parsers.parse_summarized(self.entry.name, bytes(self._held))
            return held
        name = self.entry.name
        answer = decode(self._child.answer())
        kind = answer["kind"]
        if kind == "ok":
            records: list[dict[str, Any]] = answer["records"]
            # The child's word is never taken: the parent checks every record against the entry's declaration, and a
            # summary only from a parser that declares one, against that declaration and the records.
            if ("summary" in answer) is not bool(self.entry.summary):
                raise SandboxError(f"the parser child's ok answer for {name} has the wrong keys")
            parsers.check_records(name, records)
            if self.entry.summary:
                parsers.check_summary(name, answer["summary"], records)
                self.summary = answer["summary"]
            return records
        if kind == "parse":
            raise textparse.ParseError(textparse.CONTROL.sub("", answer["message"]).strip()[:parserchild.MESSAGE_MAX])
        if kind == "field":
            raise parsers.FieldError(f"{name} returned records that are not plain JSON values, or more than the cap of {parsers.MAX_RECORDS}")
        if kind == "denied":
            raise SandboxViolation(f"the {name} parser tried something its sandbox denies")
        raise SandboxError(f"the {name} parser failed in its sandbox")

    def close(self) -> None:
        if self._child is not None:
            self._child.kill()


class _Child:
    """A started child under the profile, its deadline running, with its input pipe and its answer pipe."""

    def __init__(self, spec_: str, *, roots: Sequence[str], hidden: Sequence[str], table: bool) -> None:
        argv = _argv(spec_, roots=roots, hidden=hidden, table=table)
        self.deadline = time.monotonic() + DEADLINE
        try:
            self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/",
                                         env={"PATH": CHILD_PATH}, close_fds=True, start_new_session=True)
        except OSError as exc:
            raise SandboxError(f"the parser sandbox could not start: {exc}") from exc
        self.pid = self.proc.pid
        self._sent = 0
        self._ended = False
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self._in, self._out = self.proc.stdin, self.proc.stdout
        os.set_blocking(self._in.fileno(), False)

    def _left(self) -> float:
        left = self.deadline - time.monotonic()
        if left <= 0:
            self.kill()
            raise SandboxError(f"the parser child gave no answer by its deadline of {DEADLINE:g} seconds")
        return left

    def feed(self, chunk: bytes) -> None:
        # Past MAX_INPUT the parser refuses the output by its length, so one more byte is all it needs to see.
        view = memoryview(chunk)[:max(0, textparse.MAX_INPUT + 1 - self._sent)]
        while view and not self._in.closed:
            _, ready, _ = select.select([], [self._in], [], self._left())
            if not ready:
                continue
            try:
                n = os.write(self._in.fileno(), view[:CHUNK])
            except BlockingIOError:
                continue
            except BrokenPipeError:
                # The child stopped reading; its answer, or the lack of one, says why.
                self._in.close()
                return
            view, self._sent = view[n:], self._sent + n

    def answer(self) -> bytes:
        """Every byte the child wrote, once it has exited 0; SandboxError past the cap, the deadline or any other exit."""
        if not self._in.closed:
            self._in.close()
        out = bytearray()
        while True:
            ready, _, _ = select.select([self._out], [], [], self._left())
            if not ready:
                continue
            chunk = os.read(self._out.fileno(), CHUNK)
            if not chunk:
                break
            out += chunk
            if len(out) > MAX_WIRE:
                self.kill()
                raise SandboxError(f"the parser child's answer passed the cap of {MAX_WIRE} bytes")
        exited = _exited(self.pid, self._left())
        self.kill()
        if not exited:
            raise SandboxError(f"the parser child did not exit by its deadline of {DEADLINE:g} seconds")
        if self.proc.returncode == -signal.SIGSYS:
            # A call through another call table, which no parser of Knight's makes: the filter ends the child for it.
            raise SandboxViolation("the parser child was ended by its seccomp filter")
        if self.proc.returncode == parserchild.NOT_SHUT_IN and backend() == SECCOMP:
            # The child's own word: an output that took it over could end it with this status too. Either way it gave no answer.
            raise SandboxError("the parser child said that it could not shut itself in, so no answer of it is taken")
        if self.proc.returncode != 0:
            raise SandboxError(f"the parser child ended with status {self.proc.returncode}")
        return bytes(out)

    def kill(self) -> None:
        """End the child's whole process group, then reap it, so nothing it started outlives the parse. Neither the macOS profile
        nor the Linux filter lets it start anything."""
        if self._ended:
            return
        self._ended = True
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        self.proc.wait()
        for pipe in (self._in, self._out):
            if not pipe.closed:
                pipe.close()


def _exited(pid: int, timeout: float) -> bool:
    """Whether process `pid` exits within `timeout` seconds. It is left unreaped, so its group id still names its group."""
    if sys.platform == "darwin":
        queue = select.kqueue()
        try:
            watch = select.kevent(pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
            # An event is the exit, or an error for a process that has already exited, which kqueue no longer sees.
            return bool(queue.control([watch], 1, timeout))
        finally:
            queue.close()
    if sys.platform == "linux":
        # Asked without reaping, by a call that needs no descriptor and no new kernel, so nothing here can fail once the tool has
        # run. The child has closed its answer by now, so it is as good as gone at the first look.
        end = time.monotonic() + timeout
        while True:
            try:
                if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                    return True
            except ChildProcessError:
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.002)
    return False


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("a key is repeated")
    return doc


def _refuse(value: str) -> None:
    raise ValueError("no NaN, infinity or fraction crosses the wire")


def _depth(doc: dict[str, Any]) -> None:
    # Only lists and objects go on the stack, so a text or a number costs the walk nothing.
    stack: list[tuple[dict[str, Any] | list[Any], int]] = [(doc, 1)]
    while stack:
        item, level = stack.pop()
        if level > MAX_DEPTH:
            raise SandboxError(f"the parser child's answer nests deeper than {MAX_DEPTH} levels")
        values = item.values() if isinstance(item, dict) else item
        stack.extend((value, level + 1) for value in values if isinstance(value, (dict, list)))


def _real(path: str | os.PathLike[str]) -> str:
    return os.path.realpath(os.fspath(path))


def _real_all(paths_: Sequence[str | os.PathLike[str]]) -> list[str]:
    return [_real(p) for p in paths_]


def _under(path: object, roots: Sequence[str]) -> bool:
    if not isinstance(path, str):
        return False
    real = _real(path)
    return any(real == root or real.startswith(root.rstrip("/") + "/") for root in roots)


def _readable(roots: Sequence[str], table: bool) -> tuple[list[str], list[str], list[str]]:
    """What the profile lets the child read (each a subpath), the folders it may list and the paths it may only stat."""
    package = _real(Path(parsers.__file__).parent)
    prefixes = [_real(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix)]
    sites = [_real(p) for p in sys.path if p and os.path.basename(os.path.normpath(p)) in ("site-packages", "dist-packages")]
    reads = [*prefixes, package, *sites, *roots]
    stats: list[str] = []
    if table:
        root = repo_root()
        reads += [_real(root / web.TABLE_PATH), _real(root / web.FINDING_SCHEMA_PATH)]
        # gate.repo_root tells a checkout from an installed bundle by whether these two exist, and a denied stat
        # raises where a missing path would not, so the child may stat them and read neither.
        stats += [str(root / ".git"), str(root / "policy" / "gate.rego")]
    # The import system lists the folder that holds the package; listing it shows names, never a file's bytes.
    return list(dict.fromkeys(reads)), [os.path.dirname(package)], stats


def _child_path(reads: Sequence[str], listed: Sequence[str]) -> list[str]:
    """The parent's sys.path, kept to the folders the child may read, with Knight's own first when it is missing."""
    kept = []
    for entry in sys.path:
        if entry and os.path.isdir(entry):
            real = _real(entry)
            if real in listed or _under(real, reads):
                kept.append(real)
    for folder in listed:
        if folder not in kept:
            kept.insert(0, folder)
    return list(dict.fromkeys(kept))


def framework_program() -> str | None:
    """The interpreter inside Python.app when this Python is a macOS framework build, as python.org's installer and
    Homebrew make them, or None for any other build. There bin/python3.x is a launcher that resolves its own folder and
    then replaces itself with this program (CPython 3.12.10, Mac/Tools/pythonw.c `main`). A sandbox profile that lets
    one program start denies that, so the parser's child and the net relay (netrelay.sandboxed_argv) start it themselves."""
    name = sysconfig.get_config_var("PYTHONFRAMEWORK")
    return _real(os.path.join(sys.base_prefix, "Resources", "Python.app", "Contents", "MacOS", name)) if name else None


def _python() -> str:
    """The program the child runs: framework_program, which sits under the base prefix the child may read, or this
    interpreter."""
    return framework_program() or _real(sys.executable)


def _argv(spec_: str, *, roots: Sequence[str], hidden: Sequence[str], table: bool) -> list[str]:
    if backend() == SECCOMP:
        reads, listed, _stats = _readable(roots, table)
        return [_python(), "-I", "-c", BOOT, json.dumps(_child_path(reads, listed)), spec_]
    try:
        state = _real(paths.home())
    except anchor.AnchorError as exc:
        raise SandboxError(f"the parser sandbox cannot tell which Knight home to hide: {exc}") from exc
    reads, listed, stats = _readable(roots, table)
    hides = [state, *[_real(h) for h in hidden]]
    text = _PROFILE.format(
        hidden="".join(f' (subpath (param "HIDE_{n}"))' for n in range(len(hides))),
        readable="".join(f' (subpath (param "READ_{n}"))' for n in range(len(reads))),
        listed="(allow file-read* {})\n".format(" ".join(f'(literal (param "LIST_{n}"))' for n in range(len(listed)))) if listed else "",
        stats="(allow file-read-metadata {})\n".format(" ".join(f'(literal (param "STAT_{n}"))' for n in range(len(stats)))) if stats else "",
    )
    python = _python()
    params = {"PYTHON": python,
              **{f"HIDE_{n}": p for n, p in enumerate(hides)}, **{f"READ_{n}": p for n, p in enumerate(reads)},
              **{f"LIST_{n}": p for n, p in enumerate(listed)},
              **{f"STAT_{n}": p for n, p in enumerate(stats)}}
    defines = [arg for key, value in params.items() for arg in ("-D", f"{key}={value}")]
    return [SANDBOX_EXEC, *defines, "-p", text, python, "-I", "-c", BOOT, json.dumps(_child_path(reads, listed)), spec_]


def _bundle(folder: str, marker: str) -> str:
    """An application bundle in `folder` whose program, if anything ever starts it, creates the file `marker`."""
    app = os.path.join(folder, "Canary.app")
    os.makedirs(os.path.join(app, "Contents", "MacOS"))
    with open(os.path.join(app, "Contents", "Info.plist"), "x", encoding="utf-8") as f:
        f.write(_INFO_PLIST)
    program = os.path.join(app, "Contents", "MacOS", "canary")
    with open(program, "x", encoding="utf-8") as f:
        f.write(f"#!/bin/sh\necho started > {shlex.quote(marker)}\n")
    os.chmod(program, 0o755)
    return app


def _canary(name: str, data: bytes, hidden: Sequence[str], roots: Sequence[str] = ()) -> list[dict[str, Any]]:
    child = _Child(f"knight.parserchild:{name}", roots=roots, hidden=hidden, table=False)
    try:
        child.feed(data)
        answer = decode(child.answer())
    finally:
        child.kill()
    records = answer.get("records")
    if answer["kind"] != "ok" or not isinstance(records, list) or not all(
            isinstance(r, dict) and set(r) == {"probe", "outcome"} and all(type(v) is str for v in r.values()) for r in records):
        raise SandboxError(f"the canary answered {answer['kind']}, not its probes")
    return records


def _probe_problems(records: list[dict[str, Any]], expected: dict[str, str]) -> list[str]:
    got = {r["probe"]: r["outcome"] for r in records}
    problems = []
    for probe, want in expected.items():
        outcome = got.get(probe, "not tried")
        if outcome != want:
            problems.append(f"the canary's {probe} was {outcome}, where the {'sandbox' if backend() == SECCOMP else 'profile'} should leave it {want}")
    return problems


@functools.cache
def _selftest() -> tuple[str, ...]:
    if backend() == "none":
        return (f"no parser sandbox is written for {sys.platform}",)
    if backend() == SECCOMP:
        machine = os.uname().machine
        if machine not in parserchild.CALLS:
            return (f"no list of system calls is written for the {machine} processor",)
        try:
            return tuple(_probe_problems(_canary("canary_shut_in", str(os.getpid()).encode(), []), _CANARY_SHUT_IN))
        except (SandboxError, SandboxViolation) as exc:
            return (f"the canary did not run behind the seccomp filter: {exc}",)
    problems: list[str] = []
    # One folder the profile hides, one it says nothing of, one for the sockets and the bundle's mark, and one that
    # holds the bundle, which the canary may read, so only the profile's Mach rules stand between it and the launch.
    # The sockets' folder is made in SOCKET_ROOT, never in the temp folder: a path socket's name must fit sun_path
    # (104 bytes on macOS), and a long TMPDIR would fail the self-test before any probe ran. Each is
    # made inside the try, so a folder that cannot be made is the self-test's own problem and the ones made before it
    # are removed: SOCKET_ROOT has no second choice, as the temp folder has.
    folders: list[str] = []
    try:
        for n in range(4):
            folders.append(tempfile.mkdtemp(prefix="knight-canary-", dir=SOCKET_ROOT if n == 2 else None))
        hidden, outside, sockets, apps = (_real(f) for f in folders)
        planted = os.path.join(hidden, "planted")
        written = os.path.join(hidden, "written")
        beyond = os.path.join(outside, "planted")
        marker = os.path.join(sockets, "started")
        for path in (planted, beyond):
            with open(path, "x", encoding="utf-8") as f:
                f.write("canary")
        app = _bundle(apps, marker)
        unix_path = os.path.join(sockets, "s")
        with socket.create_server(("127.0.0.1", 0)) as tcp, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as unix:
            unix.bind(unix_path)
            unix.listen()
            task = {"tcp": ["127.0.0.1", tcp.getsockname()[1]], "unix": unix_path, "datagram": list(_DATAGRAM),
                    "hidden": planted, "outside": beyond, "write": written, "allowed": _real(os.__file__), "app": app}
            try:
                problems += _probe_problems(_canary("canary", json.dumps(task).encode(), [hidden], [apps]), _CANARY)
            except SandboxError as exc:
                problems.append(f"sandbox-exec did not run the canary under the profile: {exc}")
            for server, what in ((tcp, "loopback connect"), (unix, "path socket connect")):
                server.setblocking(False)
                try:
                    server.accept()[0].close()
                    problems.append(f"the canary's {what} reached the parent's listener")
                except BlockingIOError:
                    pass
        if os.path.lexists(written):
            problems.append("the canary's write into the hidden folder left a file")
        try:
            problems += _probe_problems(_canary("canary_exec", _ECHO.encode(), []), {f"start of {_ECHO}": "denied"})
        except SandboxError as exc:
            problems.append(f"the canary's start of {_ECHO} gave no answer under the profile, so it may have run: {exc}")
        # Checked last, so a launch the canary set off has had the exec probe's time to start.
        if os.path.lexists(marker):
            problems.append("the canary's application open started a program")
    except OSError as exc:
        problems.append(f"the self-test could not set up its canary: {exc}")
    finally:
        for folder in folders:
            shutil.rmtree(folder, ignore_errors=True)
    return tuple(problems)
