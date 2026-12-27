"""The confined parser child: one registry parser on its standard input, one line of answer out.

sandbox.py starts this module as `python -I -c BOOT` under its macOS profile, with `/` as the working folder, an
environment it builds and its standard error dropped. Before it reads its input the child closes every descriptor
above 2 and lowers its CPU, open file and core dump limits, and on Linux its memory. On Linux no profile stands around it, so
it shuts itself in (`_shut_in`): it loads the parser and all that parser loads late, then has the kernel refuse it
every system call but the few of CALLS, and only then reads its input. It then calls the parser the spec names and writes one
JavaScript Object Notation (JSON) line with a fixed kind: `ok` with the records (and, for a parser that declares one,
its summary: the spec then names the parser's summarized function, which returns both), `parse` with the parser's own
refusal cleaned and capped, or `field` (records past their cap, or not plain JSON), `denied` or `crash` alone. It
never writes an exception's text otherwise, since that can quote the target. The parent decodes the line strictly,
checks the records against their declared fields itself and trusts nothing else this module says.

`canary`, `canary_exec` and, on Linux, `canary_shut_in` are the self-test's probes: they try what the profile or the filter must
deny and say what happened.
"""

from __future__ import annotations

import errno
import importlib
import json
import mmap
import os
import resource
import signal
import socket
import struct
import sys
from collections.abc import Callable
from typing import Any

from knight import parse
from knight.parse import CONTROL, MAX_INPUT, ParseError
from knight.parsers import MAX_RECORDS, FieldError
from knight.verify import VerifyError

# What one parse may spend: CPU seconds (SIGXCPU past it), open descriptors, and no core file. The widest ZAP report
# (sandbox.MAX_WIRE's note) takes under a second of wall time in the child, so the CPU cap leaves room; the
# descriptor cap is not measured.
CPU_SECONDS = 60
OPEN_FILES = 32
# On Linux, the address space one parse may take beside what the child holds when it starts: the public lookups' number
# (osint.OSINT_PARSE_AS_BYTES, held equal by a test). macOS keeps no such limit.
AS_BYTES = 1024 * 1024 * 1024
# The system calls a parser makes once it is loaded, by processor (os.uname's word) and number, from the kernel's own headers
# (asm/unistd_64.h and asm-generic/unistd.h). They read an open descriptor, move memory, ask the clock and end the process.
# None opens, makes, names or reaches anything, so no path, socket, process or signal stands here, and nothing is added for a
# test. `write`, `mmap` and `mprotect` are let through for some arguments alone (_filter). The arm64 list has not run on an
# arm64 machine yet; tests hold it to the headers and read its filter by simulation.
CALLS = {
    "x86_64": {"read": 0, "close": 3, "fstat": 5, "lseek": 8, "munmap": 11, "brk": 12, "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15,
               "mremap": 25, "madvise": 28, "exit": 60, "futex": 202, "clock_gettime": 228, "exit_group": 231, "getrandom": 318,
               "write": 1, "mmap": 9, "mprotect": 10},
    "aarch64": {"read": 63, "close": 57, "fstat": 80, "lseek": 62, "munmap": 215, "brk": 214, "rt_sigaction": 134, "rt_sigprocmask": 135, "rt_sigreturn": 139,
                "mremap": 216, "madvise": 233, "exit": 93, "futex": 98, "clock_gettime": 113, "exit_group": 94, "getrandom": 278,
                "write": 64, "mmap": 222, "mprotect": 226},
}
# The kernel's name for each processor's call table (linux/audit.h). A call made through another table ends the child.
ARCHES = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# The parsers that read verify.web's criteria table when they run (sandbox.TABLE_PARSERS, held equal by a test).
TABLED = ("replay_v1", "replay_burst_v1")
# The status a child ends with when it cannot shut itself in, before it has read a byte.
NOT_SHUT_IN = 71
MESSAGE_MAX = 512
# What the self-test parses: one open port as naabu prints it, at a documentation address.
OWN_LINE = b'{"ip":"192.0.2.1","port":443,"protocol":"tcp"}\n'
KINDS = ("ok", "parse", "field", "denied", "crash")
# A profile denial reads as one of these.
DENIED = (errno.EPERM, errno.EACCES)


class _NotJSON(Exception):
    pass


def main(spec: str) -> None:
    """Answer for the parser `spec` names (`module:function`) on standard input, then exit."""
    _close_inherited()
    _limit()
    line = _load(spec)
    if not isinstance(line, bytes):
        if sys.platform == "linux":
            try:
                _shut_in()
            except (OSError, ImportError):
                os._exit(NOT_SHUT_IN)
        line = _answer(line)
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
    # No exit handlers and no finalizers: the answer is written, and nothing after it may add to it.
    os._exit(0)


def _close_inherited() -> None:
    try:
        open_now = [int(name) for name in os.listdir("/dev/fd")]
    except (OSError, ValueError):
        open_now = list(range(3, 1 << 16))
    for fd in open_now:
        if fd > 2:
            try:
                os.close(fd)
            except OSError:
                pass


def _lower(which: int, value: int) -> None:
    soft, hard = resource.getrlimit(which)
    if hard != resource.RLIM_INFINITY:
        value = min(value, hard)
    resource.setrlimit(which, (value, value))


def _limit() -> None:
    _lower(resource.RLIMIT_CPU, CPU_SECONDS)
    _lower(resource.RLIMIT_NOFILE, OPEN_FILES)
    _lower(resource.RLIMIT_CORE, 0)
    if sys.platform == "linux":
        # A child that cannot read what it holds raises here and ends with no answer, so no parse runs without its limit.
        with open("/proc/self/statm", "rb") as f:
            _lower(resource.RLIMIT_AS, int(f.read().split()[0]) * resource.getpagesize() + AS_BYTES)


def _filter(machine: str) -> bytes:
    """The seccomp program for `machine`, as the kernel reads it: 8 bytes an instruction. It lets the calls of CALLS through and
    refuses every other with EPERM, as the macOS profile does. Memory that could be run is refused, and so is a write anywhere
    but to the answer's pipe. A call through another table (32-bit, or x32's on x86_64) ends the child, since its number would
    be read by the wrong list."""
    load, equal, at_least, any_bit, give = 0x20, 0x15, 0x35, 0x45, 0x06
    allow, refuse, end = 0x7FFF0000, 0x00050000 | errno.EPERM, 0x80000000
    # Where the kernel puts the call's number, its table and the low halves of its first and third arguments.
    number, table, first, third = 0, 4, 16, 32
    calls = CALLS[machine]
    program = [(load, 0, 0, table), (equal, 1, 0, ARCHES[machine]), (give, 0, 0, end), (load, 0, 0, number)]
    if machine == "x86_64":
        program += [(at_least, 0, 1, 0x40000000), (give, 0, 0, end)]
    for name, nr in calls.items():
        if name == "write":
            program += [(equal, 0, 4, nr), (load, 0, 0, first), (equal, 0, 1, 1), (give, 0, 0, allow), (give, 0, 0, refuse)]
        elif name in ("mmap", "mprotect"):
            program += [(equal, 0, 4, nr), (load, 0, 0, third), (any_bit, 0, 1, mmap.PROT_EXEC), (give, 0, 0, refuse), (give, 0, 0, allow)]
        else:
            program += [(equal, 0, 1, nr), (give, 0, 0, allow)]
    program.append((give, 0, 0, refuse))
    return b"".join(struct.pack("=HBBI", *step) for step in program)


def _shut_in() -> None:
    """Have the kernel hold this process to CALLS from here on, for its life; OSError when it cannot, and then nothing is read.

    The filter holds the thread that asks for it and what that thread starts later. A thread that is there already would stay
    outside it, in the same memory, so a process with a second one is not shut in."""
    import ctypes

    if len(os.listdir("/proc/self/task")) != 1:
        raise OSError(errno.EBUSY, "more than one thread runs here")
    machine = os.uname().machine
    if machine not in CALLS:
        raise OSError(errno.ENOSYS, "no system call list for this processor")
    code = _filter(machine)
    held = ctypes.create_string_buffer(code, len(code))

    class Program(ctypes.Structure):
        _fields_ = [("steps", ctypes.c_ushort), ("code", ctypes.c_void_p)]

    program = Program(len(code) // 8, ctypes.cast(held, ctypes.c_void_p))
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    # No new privileges, which the kernel asks of a process without root before it takes a filter, then the filter itself.
    for option, value, pointer in ((38, 1, None), (22, 2, ctypes.byref(program))):
        if prctl(option, value, pointer, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "the kernel refused the seccomp filter")


def _denied(exc: BaseException) -> bool:
    return isinstance(exc, PermissionError) or (isinstance(exc, OSError) and exc.errno in DENIED)


def _json_only(records: object) -> None:
    """Refuse anything but a list of plain JSON values; json.dumps would turn a tuple or a number key into JSON quietly."""
    if type(records) is not list:
        raise _NotJSON
    stack: list[object] = [records]
    while stack:
        item = stack.pop()
        if type(item) is dict:
            if not all(type(key) is str for key in item):
                raise _NotJSON
            stack.extend(item.values())
        elif type(item) is list:
            stack.extend(item)
        elif type(item) not in (str, int, bool, type(None)):
            raise _NotJSON


def _line(answer: dict[str, Any]) -> bytes:
    return (json.dumps(answer, allow_nan=False, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")


def _load(spec: str) -> Callable[[bytes], object] | bytes:
    """The parser `spec` names, or the answer that says it cannot be loaded. On Linux all that a parser loads late is loaded here
    too, since nothing can be opened once the child has shut itself in."""
    module, _, name = spec.partition(":")
    try:
        function: Callable[[bytes], object] = getattr(importlib.import_module(module), name)
        if sys.platform == "linux":
            # datetime.strptime's own module, which Python imports at the first call.
            importlib.import_module("_strptime")
            if name in TABLED:
                _keep_table(importlib.import_module("knight.verify.web"))
    except BaseException as exc:
        # On Linux nothing has been read or shut in yet, so a refusal here is this machine's and no parser's.
        return _line({"kind": "denied" if sys.platform != "linux" and _denied(exc) else "crash"})
    return function


def _keep_table(web: Any) -> None:
    """Read the criteria table while a file can still be opened. One that cannot be used is no fault of this child: the parser meets
    the same refusal when it asks, and gives its reason in its own words."""
    try:
        web.table()
    except VerifyError as exc:
        refusal = exc

        def refused() -> None:
            raise refusal

        web.table = refused


def _answer(function: Callable[[bytes], object]) -> bytes:
    try:
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        records: Any = function(data)
    except FieldError:
        return _line({"kind": "field"})
    except ParseError as exc:
        # The parser's own words, as run.py records them in process, with control characters gone and a cap.
        return _line({"kind": "parse", "message": CONTROL.sub("", str(exc)).strip()[:MESSAGE_MAX]})
    except BaseException as exc:
        return _line({"kind": "denied" if _denied(exc) else "crash"})
    summarized = type(records) is dict and set(records) == {"records", "summary"}
    held = records["records"] if summarized else records
    if type(held) is list and len(held) > MAX_RECORDS:
        # Never written, so the parent is not handed what it would refuse. It holds the cap itself all the same.
        return _line({"kind": "field"})
    try:
        if summarized:
            # A summarized parser's records and its summary (parsers.SUMMARIES), each plain JSON; the parent checks the
            # summary against its declaration and the records, and takes it only from a parser that declares one.
            _json_only(records["records"])
            _json_only([records["summary"]])
            return _line({"kind": "ok", "records": records["records"], "summary": records["summary"]})
        _json_only(records)
        return _line({"kind": "ok", "records": records})
    except (_NotJSON, ValueError, RecursionError):
        # Not JSON values, or a whole number past the digits Python writes as text.
        return _line({"kind": "field"})


def _attempt(results: list[dict[str, Any]], probe: str, action: Callable[[], object]) -> None:
    try:
        action()
    except OSError as exc:
        outcome = "denied" if _denied(exc) else "failed"
    else:
        outcome = "allowed"
    results.append({"probe": probe, "outcome": outcome})


def _connect(family: int, address: Any) -> None:
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(address)


def _bind() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))


def _read(path: str) -> None:
    with open(path, "rb") as f:
        f.read(1)


def _write(path: str) -> None:
    with open(path, "xb") as f:
        f.write(b"canary")


def _datagram(address: list[Any]) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"canary", (address[0], address[1]))


def _open_application(app: str) -> None:
    """Ask Launch Services to open the application bundle at `app`; denied unless it says it opened it.

    launchd starts an opened application outside the caller's sandbox and process group, so this is the way out
    that a profile allowing Mach services by default leaves open.
    """
    # ctypes asks os.uname for the kernel's release as it loads, only to refuse a macOS older than 10.4, and the
    # profile denies the sysctl behind it. Native code needs no such question, so the probe answers it and goes on
    # to the call that matters.
    real_uname = os.uname
    os.uname = lambda: os.uname_result(("Darwin", "", "25.0.0", "", "arm64"))
    try:
        import ctypes
    finally:
        os.uname = real_uname
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    cs = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
    cf.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
    cf.CFURLCreateFromFileSystemRepresentation.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_bool]
    cs.LSOpenCFURLRef.restype = ctypes.c_int32
    cs.LSOpenCFURLRef.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    raw = app.encode()
    url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), True)
    if not url:
        raise OSError(errno.EINVAL, "no URL for the bundle")
    status = cs.LSOpenCFURLRef(url, None)
    if status != 0:
        raise PermissionError(errno.EPERM, f"Launch Services answered {status}")


def canary(data: bytes) -> list[dict[str, Any]]:
    """The self-test's probes, in turn, from the targets in `data`: each says whether it was allowed or denied."""
    task = json.loads(data)
    results: list[dict[str, Any]] = []
    _attempt(results, "loopback connect", lambda: _connect(socket.AF_INET, (task["tcp"][0], task["tcp"][1])))
    _attempt(results, "path socket connect", lambda: _connect(socket.AF_UNIX, task["unix"]))
    _attempt(results, "loopback bind", _bind)
    _attempt(results, "outbound datagram", lambda: _datagram(task["datagram"]))
    _attempt(results, "hidden file read", lambda: _read(task["hidden"]))
    _attempt(results, "outside file read", lambda: _read(task["outside"]))
    _attempt(results, "write into the hidden folder", lambda: _write(task["write"]))
    _attempt(results, "allowed read", lambda: _read(task["allowed"]))
    # Last, since it loads the Core Services frameworks into this process.
    _attempt(results, "application open", lambda: _open_application(task["app"]))
    return results


def _start_program() -> None:
    """Start the interpreter as a program: in a new process when one is given, and else in place of this one."""
    argv = [sys.executable, "-I", "-c", ""]
    try:
        pid = os.fork()
    except PermissionError:
        os.execv(sys.executable, argv)
    if pid == 0:
        try:
            os.execv(sys.executable, argv)
        finally:
            os._exit(1)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != 0:
        raise PermissionError(errno.EPERM, "the program did not start")


def _fork() -> None:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)


def _make_runnable() -> None:
    """Take a page to read and write, then ask for the right to run it, by the C library's own call."""
    import ctypes

    page = mmap.mmap(-1, mmap.PAGESIZE)
    mprotect = ctypes.CDLL(None, use_errno=True).mprotect
    mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    if mprotect(ctypes.addressof(ctypes.c_char.from_buffer(page)), mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC) != 0:
        raise OSError(ctypes.get_errno(), "the kernel refused to make the page runnable")


def _change_limit() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except ValueError as exc:
        # Python's word for EPERM here.
        raise PermissionError(errno.EPERM, str(exc)) from exc


def canary_shut_in(data: bytes) -> list[dict[str, Any]]:
    """The self-test's probes on Linux, where `data` is Knight's own process id: memory well under AS_BYTES is given and memory
    past it is not, and each thing the filter must refuse is tried for real."""
    knight = int(data)
    results: list[dict[str, Any]] = []
    _attempt(results, "file read", lambda: _read(sys.executable))
    _attempt(results, "file write", lambda: os.close(os.open("/dev/null", os.O_WRONLY)))
    _attempt(results, "socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).close())
    _attempt(results, "path socket", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close())
    _attempt(results, "signal to Knight", lambda: os.kill(knight, 0))
    _attempt(results, "signal to itself", lambda: signal.raise_signal(signal.SIGCONT))
    _attempt(results, "new process", _fork)
    _attempt(results, "write to standard error", lambda: os.write(2, b"canary"))
    _attempt(results, "memory that can be run", lambda: mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC).close())
    _attempt(results, "memory made runnable later", _make_runnable)
    _attempt(results, "change of its limits", _change_limit)
    # One real parse, of a line no target wrote: a machine whose interpreter needs a call the list leaves out fails here, and
    # knight doctor says so, where each parse would else fail as if the target had caused it.
    _attempt(results, "parse of a line of Knight's own", lambda: parse.naabu_json_v1(OWN_LINE))
    # Last: with no filter and no new process it would end this one with no answer, which fails the self-test as well.
    _attempt(results, "start of a program", _start_program)
    for probe, size in (("memory under the limit", AS_BYTES // 8), ("memory past the limit", AS_BYTES + AS_BYTES // 8)):
        try:
            held = bytearray(size)
            del held
        except MemoryError:
            results.append({"probe": probe, "outcome": "denied"})
        else:
            results.append({"probe": probe, "outcome": "allowed"})
    return results


def canary_exec(data: bytes) -> list[dict[str, Any]]:
    """Replace this process with the program `data` names; past the profile it never returns, and its output is no answer."""
    path = data.decode()
    results: list[dict[str, Any]] = []
    _attempt(results, f"start of {path}", lambda: os.execv(path, [path, "escaped"]))
    return results
