"""A real knightd that a test runs as a child process, on the test's own Knight home: `python knightd_child.py MODE LOG`.

tests/test_knightd_crash.py starts it with tests/childenv.py `child_env`, so the child imports
tests/noanchor/sitecustomize.py and reads no anchor. Before knightd starts, this module does in the child what
tests/conftest.py does in a test's own process, since none of conftest runs here:

- `anchor.ENFORCE` is off, as conftest's `_no_anchor` sets it, since the pump runs calls.
- `queuestore.TMUTIL` and `keystore.TMUTIL` are None, so nothing reaches Time Machine, and `keystore.configured`
  raises, so no key custody is ever asked for.
- `doh.https`, `doh.https_at`, `providers.send`, `audit.sweep`, `audit.stop_containers` and `guard.drop_all` raise,
  and the container backend is tests/fakebackend.py's, so the child reaches no resolver, model, daemon or guard.
- `osint.execute` raises, and `run.execute` is the stub MODE names. Each call the stub sees is written to LOG, one
  call id a line, before anything else, so the test reads which calls started:
  - `hold`: the call never returns; the worker that took it waits until the process ends.
  - `done`: the call returns done at once.
  - `hold-ping` and `done-ping`: the same stubs, with the dead man's switch pinging every `PING_SECONDS` through a
    stub sender (deadman.py). The stub writes each ping to LOG.pings, the `time.time()` it was sent and its event, one
    a line, and never opens a connection; the address is never written.

Then it runs `knightd.main`, and leaves with its exit status. A thread watches the parent: when the process that
started the child goes away (a pytest worker killed before its block could reap the child), the child's parent pid
changes and the child leaves at once with status ORPHANED, so no knightd outlives the test run.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from typing import Any

import pytest

import fakebackend
from knight import anchor, audit, deadman, doh, guard, keystore, knightd, osint, providers, queuestore, run

MODES = ("hold", "done", "hold-ping", "done-ping")
PING = "-ping"
# The dead man's switch interval in a ping mode, scaled down from deadman.PING_SECONDS, and knightd's poll with it,
# so each ping comes within POLL_SECONDS after its interval and the gap bounds keep their slack on a loaded machine.
PING_SECONDS = 1.0
POLL_SECONDS = 0.05
# The exit status of a child whose parent went away, and how often the watcher looks.
ORPHANED = 75
WATCH_SECONDS = 0.2


def refuse(what: str) -> Any:
    def refused(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError(f"the knightd test child reaches no {what}")

    return refused


def stub(mode: str, log: str) -> Any:
    lock = threading.Lock()
    never = threading.Event()

    def execute(c: dict[str, Any], *args: Any, **kwargs: Any) -> run.Result:
        line = f"{kwargs.get('call_id')}\n".encode("ascii")
        with lock:
            fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
        if mode == "hold":
            never.wait()
        return run.Result("done", dict(c))

    return execute


def pinger(log: str) -> Any:
    """deadman.https_sender's stand-in: its sender writes the ping to `log` and sends nothing anywhere."""
    lock = threading.Lock()

    def https_sender(cafile: Any = None) -> Any:
        def send(url: str, body: bytes) -> None:
            line = f"{time.time():.6f} {json.loads(body)['event']}\n".encode("ascii")
            with lock:
                fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    os.write(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)

        return send

    return https_sender


def watch_parent(parent: int) -> None:
    """Leave the process at once, with ORPHANED, when its parent pid stops being `parent`."""

    def watch() -> None:
        while os.getppid() == parent:
            time.sleep(WATCH_SECONDS)
        os._exit(ORPHANED)

    threading.Thread(target=watch, name="knightd-child-parent", daemon=True).start()


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in MODES:
        print(f"usage: knightd_child.py {{{'|'.join(MODES)}}} LOG", file=sys.stderr)
        return 64
    mode, log = argv
    watch_parent(os.getppid())
    anchor.ENFORCE = False
    queuestore.TMUTIL = None
    keystore.TMUTIL = None
    keystore.configured = refuse("key custody")
    doh.https = refuse("DNS over HTTPS resolver")
    doh.https_at = refuse("owner's served file")
    providers.send = refuse("model provider")
    audit.sweep = refuse("daemon sweep")
    audit.stop_containers = refuse("container stop")
    guard.drop_all = refuse("guard")
    osint.execute = refuse("osint lookup")
    run.execute = stub(mode.removesuffix(PING), log)
    if mode.endswith(PING):
        deadman.PING_SECONDS = PING_SECONDS
        knightd.POLL_SECONDS = POLL_SECONDS
        deadman.https_sender = pinger(f"{log}.pings")
    # Kept for the life of the process: the patches it holds are never undone.
    fakebackend.install(pytest.MonkeyPatch(), fakebackend.FakeBackend())
    return knightd.main([])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
