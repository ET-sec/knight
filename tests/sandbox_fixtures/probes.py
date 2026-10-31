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
    """As many records as the input says, each holding 200 characters."""
    return [{"result": "x" * 200} for _ in range(int(data))]


def probe_sleep(data: bytes) -> list[dict]:
    """Sleep for the seconds the input says, then answer nothing."""
    time.sleep(float(data))
    return []


def probe_lie(data: bytes) -> list[dict]:
    """A record with a field its declaration does not name."""
    return [{"result": "fine", "extra": "undeclared"}]
