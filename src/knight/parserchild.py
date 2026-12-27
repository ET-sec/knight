"""The confined parser child: one registry parser on its standard input, one line of answer out.

sandbox.py starts this module as `python -I -c BOOT` under its macOS profile, with `/` as the working folder, an
environment it builds and its standard error dropped. Before it reads its input the child closes every descriptor
above 2 and lowers its CPU, open file and core dump limits, and on Linux, where no profile stands around it, its memory. It then calls the parser the spec names and writes one
JavaScript Object Notation (JSON) line with a fixed kind: `ok` with the records (and, for a parser that declares one,
its summary: the spec then names the parser's summarized function, which returns both), `parse` with the parser's own
refusal cleaned and capped, or `field` (records past their cap, or not plain JSON), `denied` or `crash` alone. It
never writes an exception's text otherwise, since that can quote the target. The parent decodes the line strictly,
checks the records against their declared fields itself and trusts nothing else this module says.

`canary` and `canary_exec` are the self-test's probes: they try what the profile must deny and say what happened.
"""

from __future__ import annotations

import errno
import importlib
import json
import os
import resource
import socket
import sys
from collections.abc import Callable
from typing import Any

from knight.parse import CONTROL, MAX_INPUT, ParseError
from knight.parsers import MAX_RECORDS, FieldError

# What one parse may spend: CPU seconds (SIGXCPU past it), open descriptors, and no core file. The widest ZAP report
# (sandbox.MAX_WIRE's note) takes under a second of wall time in the child, so the CPU cap leaves room; the
# descriptor cap is not measured.
CPU_SECONDS = 60
OPEN_FILES = 32
# On Linux, the address space one parse may take beside what the child holds when it starts: the public lookups' number
# (osint.OSINT_PARSE_AS_BYTES, held equal by a test). macOS keeps no such limit.
AS_BYTES = 1024 * 1024 * 1024
MESSAGE_MAX = 512
KINDS = ("ok", "parse", "field", "denied", "crash")
# A profile denial reads as one of these.
DENIED = (errno.EPERM, errno.EACCES)


class _NotJSON(Exception):
    pass


def main(spec: str) -> None:
    """Answer for the parser `spec` names (`module:function`) on standard input, then exit."""
    _close_inherited()
    _limit()
    line = _answer(spec)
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


def _answer(spec: str) -> bytes:
    module, _, name = spec.partition(":")
    try:
        function: Callable[[bytes], object] = getattr(importlib.import_module(module), name)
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


def canary_limits(data: bytes) -> list[dict[str, Any]]:
    """The self-test's probes where the child has limits and no profile: memory well under AS_BYTES is given, and memory past it is not."""
    results: list[dict[str, Any]] = []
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
