"""Parsers that try what the parser sandbox forbids, for tests/test_sandbox.py.

Each is a top-level function `(data: bytes) -> list[dict]`, so the sandbox can name it by module and function, and
each takes its target from its input bytes, never from the environment, which the confined child does not inherit.
Called in the test's own process, each one succeeds: that is the control for every denial.
"""
import os
import socket
import time


def probe_connect(data: bytes) -> list[dict]:
    """Connect over TCP to the `host:port` in the input."""
    host, _, port = data.decode().rpartition(":")
    with socket.create_connection((host, int(port)), timeout=5):
        pass
    return [{"result": "connected"}]


def probe_bind(data: bytes) -> list[dict]:
    """Bind a TCP socket to the address in the input, on a port the system picks."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((data.decode(), 0))
    return [{"result": "bound"}]


def probe_unix(data: bytes) -> list[dict]:
    """Connect to the path socket the input names."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(data.decode())
    return [{"result": "connected"}]


def probe_read(data: bytes) -> list[dict]:
    """Read the file the input names and return what it holds, its whitespace run together."""
    with open(data.decode(), encoding="utf-8") as f:
        return [{"result": " ".join(f.read().split())}]


def probe_write(data: bytes) -> list[dict]:
    """Create the file the input names."""
    with open(data.decode(), "x", encoding="utf-8") as f:
        f.write("written")
    return [{"result": "written"}]


def probe_exec(data: bytes) -> list[dict]:
    """Replace this process with the program the input names, which prints `escaped`."""
    path = data.decode()
    os.execv(path, [path, "escaped"])
    return [{"result": "not reached"}]


def probe_env(data: bytes) -> list[dict]:
    """The names of every environment variable this process has."""
    return [{"names": sorted(os.environ)}]


def probe_big(data: bytes) -> list[dict]:
    """As many records as the input's first number says, each holding as many characters as its second."""
    count, width = data.split()
    return [{"result": "x" * int(width)} for _ in range(int(count))]


def probe_sleep(data: bytes) -> list[dict]:
    """Work for the seconds the input says, then answer nothing. It asks the clock and never sleeps, since no parser does."""
    end = time.monotonic() + float(data)
    while time.monotonic() < end:
        pass
    return []


def probe_lie(data: bytes) -> list[dict]:
    """A record with a field its declaration does not name."""
    return [{"result": "fine", "extra": "undeclared"}]


def probe_fork(data: bytes) -> list[dict]:
    """Fork, and in the new process exit at once; the parent waits for it."""
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)
    return [{"result": "forked"}]


def probe_launch(data: bytes) -> list[dict]:
    """Ask Launch Services to open the application bundle the input names, as a parser running native code could.

    launchd starts an opened application, outside the caller's process group and outside its sandbox, so this is the
    way out of the parser sandbox that worked under an older profile. The result is the call's status: 0 opened.
    """
    return [{"result": str(launch_status(data.decode()))}]


def launch_status(app: str) -> int:
    """LSOpenCFURLRef's status for the bundle at `app`: 0 when Launch Services opened it."""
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
        raise OSError("no URL for the bundle")
    try:
        return int(cs.LSOpenCFURLRef(url, None))
    finally:
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease(url)


def probe_crash(data: bytes) -> list[dict]:
    """Fail with an error that quotes the input, as a parser that hits a bug on hostile output could."""
    raise RuntimeError(f"cannot read {data.decode()}")


def probe_tuple(data: bytes) -> list[dict]:
    """A record whose list field holds a tuple, which json.dumps would quietly write as a list."""
    return [{"result": ("a", "b")}]


def probe_stderr(data: bytes) -> list[dict]:
    """Write the input to standard error, on descriptor 2 itself, then answer as a well-behaved probe would."""
    os.write(2, data)
    return [{"result": "written"}]


def probe_memory(data: bytes) -> list[dict]:
    """Take memory without end, a chunk at a time and each byte written, as a parser that multiplies its input does."""
    held = []
    while True:
        held.append(bytearray(b"x") * (16 * 1024 * 1024))


def probe_take(data: bytes) -> list[dict]:
    """Take as many bytes as the input says at once and say that they were given."""
    return [{"result": str(len(bytearray(int(data))))}]


def probe_signal(data: bytes) -> list[dict]:
    """Send no signal, only the question whether one could be sent, to the process the input names."""
    os.kill(int(data), 0)
    return [{"result": "sent"}]


def probe_late(data: bytes) -> list[dict]:
    """Load a module when it is called, as a parser with an import inside a function does."""
    from sandbox_fixtures import this_module_is_loaded_late  # noqa: F401
    return [{"result": "loaded"}]


def probe_foreign(data: bytes) -> list[dict]:
    """Ask the kernel for this process's id through x32's call table, which no parser of Knight's uses."""
    import ctypes
    return [{"result": str(ctypes.CDLL(None).syscall(0x40000000 + 39) > 0)}]


def probe_runnable(data: bytes) -> list[dict]:
    """Take memory that could be run."""
    import mmap
    mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC).close()
    return [{"result": "given"}]


def probe_flood(data: bytes) -> list[dict]:
    """Write to standard output, on descriptor 1 itself, without end: a parser that never exits and never stops writing."""
    chunk = b"x" * 65536
    while True:
        os.write(1, chunk)
