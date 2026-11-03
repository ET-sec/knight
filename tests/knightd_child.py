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

Then it runs `knightd.main`, and leaves with its exit status.
"""

from __future__ import annotations

import os
import sys
import threading
from typing import Any

import pytest

import fakebackend
from knight import anchor, audit, doh, guard, keystore, knightd, osint, providers, queuestore, run

MODES = ("hold", "done")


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


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in MODES:
        print(f"usage: knightd_child.py {{{'|'.join(MODES)}}} LOG", file=sys.stderr)
        return 64
    mode, log = argv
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
    run.execute = stub(mode, log)
    # Kept for the life of the process: the patches it holds are never undone.
    fakebackend.install(pytest.MonkeyPatch(), fakebackend.FakeBackend())
    return knightd.main([])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
