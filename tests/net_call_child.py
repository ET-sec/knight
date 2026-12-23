"""A later `knight run` on knight-net's stand-in daemon, run by a test as a new program: `python net_call_child.py OPA SCOPE PUB CALL [DAEMON_ID [PER_TARGET]]`.

tests/test_run.py starts it with tests/childenv.py `child_env`, on the test's own Knight home and with LIMA_HOME set
to the test's folder, so the child imports tests/noanchor/sitecustomize.py, reads no anchor and finds knight-net's
socket where the test made it. It is a fresh interpreter, never a fork: it holds nothing of the test's first call
and knows of it only what that call left on disk, the stamp and the audit chain, as a later `knight run` would.

Before the call, this module does in the child what tests/conftest.py and test_run.py's `home`, `_two_daemons` and
`_net_rows` do in a test's own process, since none of them runs here:

- `anchor.ENFORCE` is off, `keystore.configured` gives file custody, and `keystore.TMUTIL` and `queuestore.TMUTIL`
  are None, so no key custody is asked for and nothing reaches Time Machine.
- `doh.https`, `doh.https_at`, `providers.send`, `audit.sweep` and `audit.stop_containers` raise, and `guard.drop_all`
  drops nothing, as `home` has it. The container backend is tests/fakebackend.py's: the lanes daemon, and knight-net's
  as daemon DAEMON_ID (`net-1` when none is given, a new id for a recreated daemon) at its socket under LIMA_HOME.
  So the child reaches no resolver, model, daemon or guard.
- knight-net's shared folder is under the test's Knight home, never the operator's ~/.knight/knight-net.
- knight-net's rows pass and the platform reads as macOS, every parse runs in this process
  (tests/inprocess_sandbox.py), and `opa.path` names OPA, the parent's checked copy.

Then it runs `knight run --call`, or with PER_TARGET `knight run --calls` on the same file at that many calls per
target and as many workers, since only a batch takes a per target limit and it is no more than the workers, and prints one JSON line: the file knight was
imported from, the exit status, what the command printed, and the profile of each tool the stand-in knight-net ran.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

import fakebackend
import inprocess_sandbox
import knight
from knight import anchor, audit, cli, confine, daemons, doh, guard, keystore, opa, paths, providers, queuestore, run, sandbox

ROOT = Path(__file__).resolve().parent.parent
ZAP_JUICE_SHOP = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
# The lab names the stand-in daemons answer, as test_run.py's two target tests give them.
NAMES = {"juice-shop.lab.test": "172.18.0.2", "dvwa.lab.test": "172.18.0.3"}


def refuse(what: str) -> Any:
    def refused(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError(f"the knight-net test child reaches no {what}")

    return refused


def main(argv: list[str]) -> int:
    if not 4 <= len(argv) <= 6:
        print("usage: net_call_child.py OPA SCOPE PUB CALL [DAEMON_ID [PER_TARGET]]", file=sys.stderr)
        return 64
    opa_copy, scope_file, pub, call_file = argv[:4]
    daemon_id = argv[4] if len(argv) > 4 else "net-1"
    calls = ["--calls", call_file, "--per-target", argv[5], "--workers", argv[5]] if len(argv) > 5 else ["--call", call_file]
    anchor.ENFORCE = False
    queuestore.TMUTIL = None
    keystore.TMUTIL = None
    keystore.configured = lambda ask=None: keystore.FileCustody()
    doh.https = refuse("DNS over HTTPS resolver")
    doh.https_at = refuse("owner's served file")
    providers.send = refuse("model provider")
    audit.sweep = refuse("daemon sweep")
    audit.stop_containers = refuse("container stop")
    guard.drop_all = lambda engagement, **_: []
    daemons.knight_re = lambda: None
    run.on_macos = lambda: True
    # knight-net's shared folder is under $HOME whatever KNIGHT_HOME says, and this child's
    # environment names no HOME, so it is stood in under the test's Knight home, as tests/conftest.py does in a test.
    paths.net_shared_dir = lambda: Path(os.environ["KNIGHT_HOME"]) / "knight-net-shared"
    confine.net_problems = lambda: []
    opa.path = lambda: Path(opa_copy)
    sandbox.backend = inprocess_sandbox.backend
    sock = Path(os.environ["LIMA_HOME"]) / "knight-net" / "sock" / "docker.sock"
    lanes = fakebackend.FakeBackend(names=NAMES)
    net = fakebackend.FakeBackend(names=NAMES, daemon=daemons.Daemon("knight-net", f"unix://{sock}"), daemon_id=daemon_id)
    for fake in (lanes, net):
        fake.answers = {"zap.baseline": lambda r: ZAP_JUICE_SHOP.read_bytes()}
    # Kept for the life of the process: the patches it holds are never undone.
    fakebackend.install(pytest.MonkeyPatch(), lanes, net)
    daemons.lanes = lambda path=None: lanes.daemon
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["run", "--scope", scope_file, "--pub", pub, *calls])
    print(json.dumps({"knight": knight.__file__, "code": code, "stdout": out.getvalue(), "stderr": err.getvalue(),
                      "ran": [r.profile_id for r in net.tools]}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
