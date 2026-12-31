"""Every test runs against its own temporary Knight home, and no test reaches a model or a Docker daemon.

Tests that need a home of their own still set KNIGHT_HOME; this only makes
sure no test, by mistake, writes to the operator's real ~/.knight (audit
chain, approval ledger, runs or evidence).

The advisor's one way out, `knight.providers.send`, is replaced in every test
by a function that fails the test, so no test can call Ollama, Anthropic or
anything else on the network. A test that needs a model reply sets its own
fake transport with recorded replies. ANTHROPIC_API_KEY is removed too, so a
key in the developer's shell never reaches a test.

A halt, a lane stop and a revoked proof list and kill containers through
`audit.sweep`, which a halt calls itself and `audit.stop_containers` calls
for the other two; a guard drop goes through `guard.drop_all`, and the drop
of one call's own guard before its removal (container.Docker._guard_end)
through `guard.drop_one`. All four fail the test unless it stubs them, so a
unit test that halts cannot kill containers on the developer's Docker or on
CI's. The stopped pass that
follows a sweep (`audit._sweep_stopped`) is not stubbed: it asks only the
daemons the sweep's rows name, so a stub of `audit.sweep` must return no row
that names a real socket (the stubs here return no row at all). A test whose halt is about
the halt file and the chain asks for `idle_daemons`: the real sweep runs,
and every daemon it reaches answers with nothing running, without a docker
command. A test that fakes the docker command line under them, or puts
tests/fakebackend.py behind the backend seam, asks for
`real_stop_containers` (the sweep with it), `real_sweep`, `real_drop_all`
or `real_drop_one` to run the real code against its fake.

Every docker command names its daemon (src/knight/daemons.py). In unit
tests the lanes daemon is TEST_DAEMON, a socket that does not exist, so a
command that slipped past a fake reaches no daemon at all, and knight-re and
knight-net are absent. `confine.net_problems`, the check a knight-net call
makes before it runs, and `confine.re_problems`, an artifact call's, each
fail the test unless the test stands it in. A test of
how the daemons are named asks for `real_lanes`, `real_knight_re` or
`real_knight_net`, and a test of the check itself asks for
`real_net_problems` or `real_re_problems` and stands in every reader under it. knight-net has no
Mac-side generation (run.net_generation, which reads the operator's home); a
test of where it is read asks for `real_net_generation`. Nothing answers the
connect probe of the relay's port (confine.relay_port_answers); a test of the
probe asks for `real_relay_port_answers`. Every call asks its daemon who it is (container.Docker's
`identity`, a `docker info`); the test daemon answers with TEST_IDENTITY, a
rootful Docker Engine 28 daemon with the id `test-daemon`, without a docker
command, so a fake docker command line never sees the question. A test of
how the answer
is read asks for `real_identity`. A build of one of Knight's own images runs
through `images._run_build`, which starts it with subprocess.Popen; in unit
tests `_builds_through_run` puts one subprocess.run in its place, which the
tests' fakes of the docker command line answer, and a test of how a build is
run and cut asks for `real_run_build`. Exploit or capture class work asks for
`rootless_daemon`. A live test reaches its daemon on purpose, so in a live
session (KNIGHT_LAB_TESTS=1, KNIGHT_RE_TESTS=1 or KNIGHT_NET_TESTS=1) every
guard here stands aside for it, and only for it: a test is live when its own
or its module's skipif marker opts in with `KNIGHT_LAB_TESTS=1`,
`KNIGHT_RE_TESTS=1` or `KNIGHT_NET_TESTS=1`, as every live test's does. The CI lab job runs whole files in a live session,
and their unit tests keep the test daemon and the halt stubs there too.

Knight runs only the OPA it installed and checked by hash (src/knight/opa.py),
so the tests do too. Once per session `_session_opa` looks at
`KNIGHT_TEST_OPA` alone when it is set, or else at
`~/.knight/bin/opa-<VERSION>` and then the `opa` on PATH, the only place the
tests read PATH for OPA. The first whose SHA-256 is a release asset in
opa.py's table and whose `version` matches is copied owner-only into a
session folder, and `_installed_opa` points every test's `opa.path` at the
copy, so opa.verified runs unchanged on it, whoever owns the original. A
test that needs the binary is marked with tests/opabin.py `needs_opa`: it
skips when none was found, and fails under `CI`. A `KNIGHT_TEST_OPA` set to a
path with no file there, or to a file that is not that release binary by its
SHA-256 or its version, stops the session before collection, with pytest's
usage error (`_named_opa_problem`, read when the session starts): every
such test would skip and the run
would read green. Set but empty, it names no OPA on
purpose, and the session runs. A test of where the binary lives asks for
`real_opa_path`.

Knight's DNS over HTTPS client, `knight.doh.https`, fails every test the
same way, so no unit test sends a name, real or fake, to a public resolver:
a test that needs answers passes a fakedns World's fetch, and a test of the
HTTPS client itself asks for `real_https` and talks to a TLS server on this
machine. Only the tests in tests/test_doh_live.py, run with
KNIGHT_LIVE_DNS=1, reach the real client, each through its own skipif
marker. `knight.doh.https_at`, which dials one address for an owner's served Records and evidence are sealed to the engagement's key (records.py), and
an engagement's key needs its custody kind. Knight's default is passphrase
custody, which asks the operator; a test has no terminal, so a home whose
knight.toml names no `[evidence] custody` gets file custody instead, a
key encryption key under the test's own home. A test that writes a custody
kind to knight.toml gets that kind, built from the passphrase source its
caller passes, as Knight builds it. The terminal prompt
(keystore.passphrase_prompt) answers TEST_PASSPHRASE, so a caller that asks
the person gets the test passphrase and a caller that names a file
descriptor gets what that descriptor holds; REAL_PASSPHRASE_PROMPT is the
real prompt, for its own test. A test of the default kind asks for
`real_configured`. A letter mode scope refuses file custody, so
tests/sealed.py makes a letter mode engagement's key under passphrase
custody, as the operator would before its first run. The unwrapped keys records.py keeps for the process
are forgotten after every test.
file, fails every test the same way, live DNS tests included, unless the
test asks for `real_https`.

No test reads this machine's root-owned anchor, /etc/knight/anchor.toml
(src/knight/anchor.py): `_no_anchor` points `anchor.anchor_path` at a file
that does not exist, so installing one on the machine changes no test. It
also ends the anchor's root check, which walks every folder above the file,
at pytest's base temporary folder, so a test's own folder can stand in for
/etc/knight; tests/anchorfix.py writes such a stand-in. A Python a test
spawns starts fresh, so it is given tests/childenv.py `child_env`, whose
PYTHONPATH makes the child import tests/noanchor/sitecustomize.py and set
the same seams before it reads anything. It turns
`anchor.ENFORCE` off too, so `knight run` takes calls with no anchor
installed, as every test that runs a call needs.
The one exception is tests/test_anchor_real.py with KNIGHT_REAL_ANCHOR_TESTS=1,
which only CI's policy job sets after it installs a real anchor.

A tool parser runs through knight.sandbox, which starts a child
for every parse, confined on macOS and on Linux. `_inprocess_sandbox` puts the stand-in in
tests/inprocess_sandbox.py in place of `sandbox.backend`, so every parse runs
in the test's own process and a run record says `parser_sandbox: none`. A
test of the sandbox itself, or of a call parsed in it, asks for
`real_sandbox`.

No test reaches this machine's real Knight state. `_armed_tripwire`
arms tests/realknight.py's audit hook around every test: it asks for no other
fixture and its name sorts first, and pytest sets up one conftest's autouse
fixtures of a scope in name order, so it is set up before monkeypatch and
every other function fixture and torn down after them. An open, a listing, a
write, a move or a remove under /etc/knight or a real home's .knight, a
sqlite3 connect or an AF_UNIX socket there, is refused before it happens and
fails the test. `_seams_stand` tears down before monkeypatch undoes the seams,
and fails a test that ends with KNIGHT_HOME unset or under a watched folder,
or with the anchor back at its real path. `_no_admin_file` points
`passkey.admin_path` at a file in the test's private home that does not
exist, so no test checks for or reads /etc/knight/knight.toml;
`_private_vm_state` points `paths.vm_state`, the folder vm/knight-re.sh keeps
in the real home whatever KNIGHT_HOME says, at a folder of the test's own,
which REAL_VM_STATE names for its own test, and the seam check fails a test
that ends with it back. The one exception is a live test of knight-re that asks
for `real_vm_state` (`vm_folder_of`): it gets that one folder, to read and to
write, and both checks leave that folder, and nothing else, alone;
REAL_ADMIN_PATH is the real function, for its own test. A Python a test
spawns with tests/childenv.py `child_env` gets the same admin_path from
tests/noanchor/sitecustomize.py; the tripwire does not watch it. tests/test_anchor_real.py
under KNIGHT_REAL_ANCHOR_TESTS=1 reads the real anchor on purpose, so the
tripwire and the seam check stand aside for it. All of this holds for
function fixtures only: a module or session fixture is set up before them
and torn down after them, outside the private home, the anchor seams and
the tripwire, so one that reaches a Knight home sets its own, as
tests/live/test_ipv6_live.py `families` does.

In CI each unit test shard sets KNIGHT_SHARD_COUNT=1, and tests/shardcount.py, which `pytest_configure` below
registers, then counts the tests the shard ran and times each module; without it nothing is registered.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

import knight


def _knight_from_this_tree() -> tuple[Path, Path, int, bool]:
    """Refuse the session unless knight was imported from this tree's own src. With a shared virtual environment, an
    editable install's .pth puts another checkout's src on sys.path, and a run that does not set `PYTHONPATH` to this
    tree's src then tests that other tree and says nothing (pipeline-rules rule 66). It runs before anything else
    here imports from knight, so a stale tree that lacks a module this file needs is named, not an ImportError.

    Only a tree with a knight of its own (src/knight) is held to it: a copy of this file in a scratch folder with no
    src, as tests/test_shardcount.py makes, tests whatever knight its `PYTHONPATH` names. CI and every runner here set
    `PYTHONPATH` to the tree's src, and no job installs Knight itself, so nothing else imports knight from elsewhere.

    It returns what it read: the knight it found, the src it held it to, the process it ran in, and whether it held."""
    # Both sides resolved whole, so a src that is itself a symlink compares as the folder it names.
    want = (Path(__file__).resolve().parent.parent / "src").resolve()
    if knight.__file__ is None:
        raise pytest.UsageError(f"knight imported as a namespace package from {list(knight.__path__)}, not from {want}")
    got = Path(knight.__file__).resolve()
    held = (want / "knight").is_dir()
    if held and want not in got.parents:
        raise pytest.UsageError(f"knight imported from {got}, not from this tree's {want}: set PYTHONPATH={want}")
    return got, want, os.getpid(), held


IMPORT_GUARD = _knight_from_this_tree()


@pytest.fixture(scope="session")
def knight_import_guard() -> tuple[Path, Path, int, bool]:
    """What the import guard read when this process imported this file: in an xdist worker, the worker's own."""
    return IMPORT_GUARD

from knight import anchor, audit, confine, container, daemons, doh, guard, images, keystore, mode, opa, passkey, paths, providers, records  # noqa: E402,I001

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inprocess_sandbox  # noqa: E402
import labimages  # noqa: E402
import livelab  # noqa: E402
import realknight  # noqa: E402
import shardcount  # noqa: E402
from knight import run  # noqa: E402

from knight import sandbox  # noqa: E402

REAL_STOP_CONTAINERS = audit.stop_containers
REAL_SWEEP = audit.sweep
REAL_DROP_ALL = guard.drop_all
REAL_DROP_ONE = guard.drop_one
REAL_CONFIGURED = keystore.configured
REAL_PASSPHRASE_PROMPT = keystore.passphrase_prompt
TEST_PASSPHRASE = b"knight test passphrase"
REAL_LANES = daemons.lanes
REAL_KNIGHT_RE = daemons.knight_re
REAL_KNIGHT_NET = daemons.knight_net
REAL_NET_PROBLEMS = confine.net_problems
REAL_RE_PROBLEMS = confine.re_problems
REAL_RELAY_PORT_ANSWERS = confine.relay_port_answers if hasattr(confine, "relay_port_answers") else None
REAL_NET_GENERATION = run.net_generation
# getattr: this file must load on a tree that does not have the folder yet.
REAL_NET_SHARED_DIR = getattr(paths, "net_shared_dir", None)
REAL_RUN_BUILD = images._run_build
REAL_IDENTITY = container.Docker.identity
REAL_HTTPS = doh.https
REAL_HTTPS_AT = doh.https_at
REAL_HTTPS_RESOLVER = doh.https_resolver
REAL_OPA_PATH = opa.path
REAL_SANDBOX_BACKEND = sandbox.backend
REAL_ADMIN_PATH = passkey.admin_path
REAL_VM_STATE = paths.vm_state
TEST_DAEMON = daemons.Daemon("test", "unix:///knight-test/docker.sock")
# What the test daemon says about itself: rootful, as Docker Desktop is, so exploit and capture class work is refused on it.
TEST_IDENTITY = {"name": TEST_DAEMON.name, "host": TEST_DAEMON.host, "id": "test-daemon", "rootless": False, "userns": False, "version": "28.5.1"}
LIVE_SWITCHES = ("KNIGHT_LAB_TESTS", "KNIGHT_RE_TESTS", "KNIGHT_NET_TESTS")
LIVE = any(os.environ.get(name) == "1" for name in LIVE_SWITCHES)
LIVE_DNS = "KNIGHT_LIVE_DNS"
REAL_ANCHOR = "KNIGHT_REAL_ANCHOR_TESTS"
# Every test runs under umask 022, the mask the locked whole suite on the build box sets. At
# the shell's default 002 the files a test writes come out group writable, and Knight rightly refuses a stand-in
# administrator's file or anchor folder like that, so a one-test rerun failed where the whole suite passed (four tests
# on 2026-11-14 looked broken on main for it). Set when this file is imported: in the main process and in every xdist
# worker, before any test or fixture writes a file.
UMASK = 0o022
os.umask(UMASK)


# Each CI shard counts the tests it ran and times each module (tests/shardcount.py), only with KNIGHT_SHARD_COUNT=1.
pytest_configure = shardcount.pytest_configure


def live_test(node) -> bool:
    """Whether this test reaches a daemon on purpose: a live session, and a skipif marker of its own or its module's that opts in.

    Read per test, never per session, so a unit test in a file that also holds live tests keeps every guard below.
    """
    return LIVE and any(any(f"{name}=1" in str(m.kwargs.get("reason", "")) for name in LIVE_SWITCHES) for m in node.iter_markers("skipif"))


def vm_folder_of(node) -> tuple[str, ...]:
    """The one folder of the real ~/.knight a test may open, `knight-re`, where the VM's script keeps its files, or nothing.

    A call on a binary opens the VM's generation file and writes the engagement's stamp beside it, so a live test that runs such
    calls needs the real one: a private copy would leave the machine with no mark of what it has served. It is given to a test
    that asks for the `real_vm_state` fixture under a skipif marker of KNIGHT_RE_TESTS=1, with the switch set. The rest of
    ~/.knight stays watched for it as for every test.
    """
    if os.environ.get("KNIGHT_RE_TESTS") != "1" or "real_vm_state" not in node.fixturenames:
        return ()
    return (str(REAL_VM_STATE()),) if any("KNIGHT_RE_TESTS=1" in str(m.kwargs.get("reason", "")) for m in node.iter_markers("skipif")) else ()


def live_dns_test(node) -> bool:
    """Whether this test asks public resolvers on purpose: KNIGHT_LIVE_DNS=1, a test in tests/test_doh_live.py, and its own skipif marker opting in.

    Read per test, so a unit test that sends a fake name can never reach a real resolver, even in a live session.
    """
    if os.environ.get(LIVE_DNS) != "1" or node.path.name != "test_doh_live.py":
        return False
    return any(f"{LIVE_DNS}=1" in str(m.kwargs.get("reason", "")) for m in node.iter_markers("skipif"))


def _no_network(method, url, headers, body, timeout):
    raise AssertionError(f"a test reached for the network: {method} {url}")


def _unstubbed(module, name, what="a Docker daemon", hint="stub it, ask for idle_daemons, or ask for real_{name} and fake the docker command line"):
    def refuse(*args, **kwargs):
        # pytest.fail raises past `except Exception`, so a batch or a lane stop that catches errors cannot hide it.
        pytest.fail(f"a test reached for {what} through {module}.{name}{args!r}; {hint.format(name=name)}")

    return refuse


@pytest.fixture
def threads_end_with_their_test():
    """Every thread a test starts is joined before the next test begins. A test that stalls a worker (a daemon sweep,
    a lookup) and releases it in `finally` used to return while that thread still had work to do, and the late work
    landed in whatever fakes the next test had installed: test_audit's identity-timeout test failed that way only when
    it ran right after the stalled-daemon test. A test file opts in with
    `pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")`; the fixture tears down before monkeypatch,
    so a late thread still meets the finishing test's fakes. Every thread is joined before any is reported, so one
    hung thread cannot leave another free to run into the next test."""
    before = set(threading.enumerate())
    yield
    started = set(threading.enumerate()) - before
    for thread in started:
        thread.join(15)
    left = sorted(thread.name for thread in started if thread.is_alive())
    assert not left, f"threads still running 15 seconds after their test ended: {', '.join(left)}"


@pytest.fixture(autouse=True)
def _private_knight_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("knight-home")))


@pytest.fixture(autouse=True)
def _private_net_shared_dir(tmp_path_factory, monkeypatch):
    """knight-net's shared folder (paths.net_shared_dir: its generation, marks and route lock) is under $HOME whatever
    KNIGHT_HOME says, so every test stands in a folder of its own: none reaches the real one."""
    shared = tmp_path_factory.mktemp("knight-net-shared")
    monkeypatch.setattr(paths, "net_shared_dir", lambda: shared, raising=False)


@pytest.fixture
def real_net_shared_dir(monkeypatch):
    """The real paths.net_shared_dir, for a test of where it is, under a HOME of its own."""
    monkeypatch.setattr(paths, "net_shared_dir", REAL_NET_SHARED_DIR)


@pytest.fixture(autouse=True)
def _private_vm_state(tmp_path_factory, monkeypatch):
    state = tmp_path_factory.mktemp("vm-state") / "knight-re"
    monkeypatch.setattr(paths, "vm_state", lambda: state)


@pytest.fixture
def real_vm_state(request, monkeypatch):
    """The VM's own folder, for a live test of knight-re that runs real calls (`vm_folder_of`)."""
    if not vm_folder_of(request.node):
        pytest.fail("the VM's own folder is for a live test of knight-re, with KNIGHT_RE_TESTS=1 set and in its marker")
    monkeypatch.setattr(paths, "vm_state", REAL_VM_STATE)


def real_anchor_test(node) -> bool:
    """Whether this test reads the real root-owned anchor on purpose: KNIGHT_REAL_ANCHOR_TESTS=1 and a test in tests/test_anchor_real.py.

    Only CI's policy job sets the switch, after it installs an anchor with the runner's sudo (step 3B/3).
    """
    return os.environ.get(REAL_ANCHOR) == "1" and node.path.name == "test_anchor_real.py"


@pytest.fixture(autouse=True)
def _armed_tripwire(request):
    """The outermost function fixture: the name sorts first and it asks for no other fixture (docstring above)."""
    if real_anchor_test(request.node):
        yield
        return
    with realknight.untouched(realknight.REAL_ROOTS, vm_folder_of(request.node)):
        yield


@pytest.fixture(autouse=True)
def _seams_stand(_private_knight_home, _no_anchor, request):
    """Set up after the private home and the anchor seams, so it tears down before monkeypatch undoes them."""
    yield
    if not real_anchor_test(request.node):
        realknight.check_seams(realknight.REAL_ROOTS, vm_folder_of(request.node))


@pytest.fixture(autouse=True)
def _no_admin_file(_private_knight_home, monkeypatch):
    admin = Path(os.environ["KNIGHT_HOME"]) / "admin" / "knight.toml"
    monkeypatch.setattr(passkey, "admin_path", lambda: admin)


@pytest.fixture(autouse=True)
def _no_anchor(request, tmp_path_factory, monkeypatch):
    if real_anchor_test(request.node):
        return
    base = tmp_path_factory.getbasetemp()
    monkeypatch.setattr(anchor, "anchor_path", lambda: base / "no-anchor" / "anchor.toml")
    monkeypatch.setattr(anchor, "STOP_AT", base)
    # knight run refuses every call with no anchor installed (step 3B/7); the tests that run calls install none.
    # tests/test_anchor.py turns it back on for the tests of that refusal.
    monkeypatch.setattr(anchor, "ENFORCE", False)


@pytest.fixture(autouse=True)
def _no_model_calls(monkeypatch):
    monkeypatch.setattr(providers, "send", _no_network)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def _no_daemon_reached(request, monkeypatch):
    if live_test(request.node):
        return
    monkeypatch.setattr(audit, "stop_containers", _unstubbed("audit", "stop_containers"))
    monkeypatch.setattr(audit, "sweep", _unstubbed("audit", "sweep"))
    monkeypatch.setattr(guard, "drop_all", _unstubbed("guard", "drop_all"))
    monkeypatch.setattr(guard, "drop_one", _unstubbed("guard", "drop_one"))


@pytest.fixture(autouse=True)
def _test_daemon(request, monkeypatch):
    if live_test(request.node):
        return
    monkeypatch.setattr(daemons, "lanes", lambda path=None: TEST_DAEMON)
    monkeypatch.setattr(daemons, "knight_re", lambda: None)
    monkeypatch.setattr(daemons, "knight_net", lambda: None)
    monkeypatch.setattr(run, "net_generation", lambda: None)
    # The connect probe of the relay's port on this machine's addresses: nothing answers.
    monkeypatch.setattr(confine, "relay_port_answers", lambda skip_loopback, port=confine.RELAY_PORT: [], raising=False)
    # A knight-net call's own check reads limactl, lsof, pgrep and the guest's docker info; a test names its rows.
    monkeypatch.setattr(confine, "net_problems", _unstubbed("confine", "net_problems", what="knight-net's VM and its daemon",
                                                            hint="stand it in, or ask for real_{name} and stand in every reader under it"))
    monkeypatch.setattr(confine, "re_problems", _unstubbed("confine", "re_problems", what="knight-re's VM and its daemon",
                                                           hint="stand it in, or ask for real_{name} and stand in every reader under it"))
    monkeypatch.setattr(container.Docker, "identity", _identity(rootless=False))


def _build_through_run(argv, *, timeout, env, until=None):
    """The build runner every unit test meets: one subprocess.run, which the tests' fakes of the docker command line
    answer, so a build a fake does not take reaches TEST_DAEMON's missing socket and never a real daemon."""
    return subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, check=False, env=env, start_new_session=True)


@pytest.fixture(autouse=True)
def _builds_through_run(request, monkeypatch):
    if live_test(request.node):
        return
    monkeypatch.setattr(images, "_run_build", _build_through_run)


@pytest.fixture
def real_run_build(monkeypatch):
    """The real images._run_build, which starts the build with subprocess.Popen, for a test of how a build is run and cut."""
    monkeypatch.setattr(images, "_run_build", REAL_RUN_BUILD)


@pytest.fixture(autouse=True)
def _no_resolver_reached(request, monkeypatch):
    # No live test dials an owner's server, so this guard stands for every test.
    monkeypatch.setattr(doh, "https_at", _unstubbed("doh", "https_at", what="an owner's served file at an address", hint="pass a fakedns World's prover, whose fetch_at answers from its served files, or ask for real_https to test the client against a local TLS server"))
    if live_dns_test(request.node):
        return
    monkeypatch.setattr(doh, "https", _unstubbed("doh", "https", what="a DNS over HTTPS resolver", hint="pass a fakedns World's fetch, or ask for real_https to test the client against a local TLS server"))
    monkeypatch.setattr(doh, "https_resolver", _unstubbed("doh", "https_resolver", what="a DNS over HTTPS resolver Knight ships", hint="pass a fakedns World's fetch, or ask for real_https to test the client against a local TLS server"))


def _file_custody_by_default(ask=None):
    path = records.home() / "knight.toml"
    if not (path.exists() and "custody" in path.read_text(encoding="utf-8")):
        return keystore.FileCustody()
    return REAL_CONFIGURED(ask)


def _test_prompt() -> keystore.Ask:
    """The terminal prompt as a test answers it: TEST_PASSPHRASE, with no terminal asked."""
    return lambda new: TEST_PASSPHRASE


@pytest.fixture(autouse=True)
def _test_custody(monkeypatch):
    monkeypatch.setattr(keystore, "configured", _file_custody_by_default)
    monkeypatch.setattr(keystore, "passphrase_prompt", _test_prompt)
    # Making a key runs tmutil addexclusion on macOS; no test reaches the machine's Time Machine, and one that checks
    # the exclusion points TMUTIL at a fake.
    monkeypatch.setattr(keystore, "TMUTIL", None)
    yield
    records.forget()


@pytest.fixture
def real_configured(monkeypatch):
    monkeypatch.setattr(keystore, "configured", REAL_CONFIGURED)


@pytest.fixture
def unbuilt_editions_allowed(monkeypatch):
    """Lets a test read team or enterprise from a settings file. The edition rules keep their tests while the editions have no code (MODE-01)."""
    monkeypatch.setattr(mode, "BUILT", mode.MODES)


def _opa_candidates() -> list[tuple[str, Path]]:
    """Where a test session may take its OPA from, in order.

    `KNIGHT_TEST_OPA`, when set, is the only one, and set but empty it names none, so a session that set it never
    falls back to ~/.knight/bin or PATH.
    """
    named = os.environ.get("KNIGHT_TEST_OPA")
    if named is not None:
        return [("KNIGHT_TEST_OPA", Path(named))] if named else []
    found = [("~/.knight/bin", Path.home() / ".knight" / "bin" / f"opa-{opa.VERSION}")]
    on_path = shutil.which("opa")
    if on_path:
        found.append(("PATH", Path(on_path)))
    return found


def _named_opa_problem() -> str | None:
    """Why the session must not start when `KNIGHT_TEST_OPA` names no release binary the session takes, or None.

    Such a session found no OPA, so every test marked needs_opa skipped and the run read green: a path with no file
    there, or a file that is not the release binary, which `_first_release_opa`
    checks by its SHA-256 and its version as the session's fixture does, in a folder of its own that is then removed.
    Set but empty, the variable names no OPA on purpose, and that session runs.
    """
    named = os.environ.get("KNIGHT_TEST_OPA")
    if not named:
        return None
    fix = f"name the OPA {opa.VERSION} release binary, as ~/.knight/bin/opa-{opa.VERSION} after knight opa install"
    if not Path(named).is_file():
        return (f"KNIGHT_TEST_OPA names {named}, and there is no file there, so every test that needs OPA would skip "
                f"and the run would read green; {fix}")
    with tempfile.TemporaryDirectory(prefix="knight-opa-check-") as into:
        taken, why = _first_release_opa([("KNIGHT_TEST_OPA", Path(named))], lambda: Path(into))
    if taken is None:
        return (f"KNIGHT_TEST_OPA names {named}, which is no OPA {opa.VERSION} release binary ({why}), so every test "
                f"that needs OPA would skip and the run would read green; {fix}")
    return None


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session):
    """Stops the session before collection, and before any xdist worker starts, when `KNIGHT_TEST_OPA` names no file
    or a file that is not the OPA release binary. Then, with KNIGHT_LAB_TESTS=1, the runner's free disk at the session's
    start, and at its end by a cleanup (tests/livelab.py report_disk).

    Its own hook, never pytest_configure, which this module binds to tests/shardcount.py's for CI's shard count. A
    module holds one function of a name, so the disk report is the second step of this one and no second
    pytest_sessionstart: a second definition would replace this one, and the OPA check
    with it."""
    if (problem := _named_opa_problem()) is not None:
        raise pytest.UsageError(problem)
    livelab.report_disk(session.config)


@pytest.fixture(scope="session")
def _session_opa(tmp_path_factory) -> tuple[Path | None, str]:
    """An owner-only copy of the first release binary of opa.VERSION found, or None and why none was."""
    return _first_release_opa(_opa_candidates(), lambda: tmp_path_factory.mktemp("opa-bin"))


def _first_release_opa(candidates: list[tuple[str, Path]], folder: Callable[[], Path]) -> tuple[Path | None, str]:
    """An owner-only copy, in a fresh `folder()`, of the first of `candidates` that is a release binary of opa.VERSION."""
    why = []
    for where, candidate in candidates:
        try:
            data = candidate.read_bytes()
        except OSError as exc:
            why.append(f"{where} {candidate}: {exc.strerror or exc}")
            continue
        sha = hashlib.sha256(data).hexdigest()
        if opa.asset_for(sha) is None:
            why.append(f"{where} {candidate}: SHA-256 {sha} is no OPA {opa.VERSION} release asset for {opa.platform_name()}")
            continue
        into = folder()
        into.chmod(0o700)
        copy = into / f"opa-{opa.VERSION}"
        copy.write_bytes(data)
        copy.chmod(0o700)
        try:
            proc = subprocess.run([str(copy), "version"], capture_output=True, text=True, timeout=opa.VERSION_SECONDS,
                                  check=False, env={})
        except (OSError, subprocess.TimeoutExpired) as exc:
            # As opa._version_problem does: a binary that cannot run is a reason, and the next candidate is tried.
            why.append(f"{where} {candidate}: version did not run: {exc}")
            continue
        if f"Version: {opa.VERSION}" not in proc.stdout.splitlines():
            why.append(f"{where} {candidate}: does not report Version: {opa.VERSION}")
            continue
        return copy, ""
    return None, "; ".join(why) or "none found"


@pytest.fixture(autouse=True)
def _installed_opa(monkeypatch, _session_opa):
    """Every test's installed OPA is the session's checked copy; with none, opa.path stays in the test's private home."""
    copy, _ = _session_opa
    if copy is not None:
        monkeypatch.setattr(opa, "path", lambda: copy)


@pytest.fixture
def verified_opa(_session_opa) -> Path:
    """The session's checked OPA, for a test marked tests/opabin.py `needs_opa`; skip without one, and fail under CI."""
    copy, why = _session_opa
    if copy is None:
        message = f"no OPA {opa.VERSION} release binary for this session ({why}); set KNIGHT_TEST_OPA to one, or run knight opa install"
        if os.environ.get("CI"):
            pytest.fail(message)
        pytest.skip(message)
    return copy


@pytest.fixture
def real_opa_path(monkeypatch):
    """The real opa.path, under the test's private KNIGHT_HOME, for a test of where Knight installs and finds its OPA."""
    monkeypatch.setattr(opa, "path", REAL_OPA_PATH)


def _identity(rootless):
    # The daemon a Docker backend was built on, as the test daemon would describe it; no docker info runs.
    return lambda self: {**TEST_IDENTITY, "name": self.daemon.name, "host": self.daemon.host, "rootless": rootless}


@pytest.fixture
def real_sweep(monkeypatch):
    """The real audit.sweep, for a test that fakes the docker command line or the backend under it."""
    monkeypatch.setattr(audit, "sweep", REAL_SWEEP)


@pytest.fixture
def real_stop_containers(monkeypatch, real_sweep):
    """The real audit.stop_containers and the sweep under it, for a test that fakes the docker command line or the backend under them."""
    monkeypatch.setattr(audit, "stop_containers", REAL_STOP_CONTAINERS)


@pytest.fixture
def idle_daemons(monkeypatch, real_stop_containers):
    """Every daemon a halt or a lane stop reaches answers at once with nothing running, and no docker command runs.

    For a test whose halt is about the halt file, the chain and what it closes: the real sweep runs over the
    daemons it finds, each answering who it is as the test daemon does, so the halt is complete and records them.
    """
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    monkeypatch.setattr(container.Docker, "drop_guards", lambda self, engagement: [])
    monkeypatch.setattr(container.Docker, "kill", lambda self, engagement, lane=None: [])
    monkeypatch.setattr(container.Docker, "remove_created", lambda self, engagement, lane=None: [])
    monkeypatch.setattr(container.Docker, "labelled_stopped", lambda self, engagement, lane=None: daemons.Labelled({}))


@pytest.fixture
def real_drop_all(monkeypatch):
    """The real guard.drop_all, for a test that fakes the docker command line under it."""
    monkeypatch.setattr(guard, "drop_all", REAL_DROP_ALL)


@pytest.fixture
def real_drop_one(monkeypatch):
    """The real guard.drop_one, for a test that fakes the docker command line under it."""
    monkeypatch.setattr(guard, "drop_one", REAL_DROP_ONE)


@pytest.fixture
def real_lanes(monkeypatch):
    """The real daemons.lanes, for a test of how the lanes daemon is read from knight.toml and the docker command line."""
    monkeypatch.setattr(daemons, "lanes", REAL_LANES)


@pytest.fixture
def real_knight_re(monkeypatch):
    """The real daemons.knight_re, for a test of where knight-re's socket is found."""
    monkeypatch.setattr(daemons, "knight_re", REAL_KNIGHT_RE)


@pytest.fixture
def real_knight_net(monkeypatch):
    """The real daemons.knight_net, for a test of where knight-net's socket is found, under a LIMA_HOME of its own."""
    monkeypatch.setattr(daemons, "knight_net", REAL_KNIGHT_NET)


@pytest.fixture
def real_net_generation(monkeypatch):
    """The real run.net_generation, for a test of where knight-net's generation is read, under a HOME of its own."""
    monkeypatch.setattr(run, "net_generation", REAL_NET_GENERATION)


@pytest.fixture
def real_relay_port_answers(monkeypatch):
    """The real confine.relay_port_answers, for a test of the connect probe, which stands in this machine's addresses."""
    monkeypatch.setattr(confine, "relay_port_answers", REAL_RELAY_PORT_ANSWERS)


@pytest.fixture
def real_net_problems(monkeypatch):
    """The real confine.net_problems, for a test that stands in every confine reader under it."""
    monkeypatch.setattr(confine, "net_problems", REAL_NET_PROBLEMS)


@pytest.fixture
def real_re_problems(monkeypatch):
    """The real confine.re_problems, for a test that stands in every confine reader under it."""
    monkeypatch.setattr(confine, "re_problems", REAL_RE_PROBLEMS)


@pytest.fixture
def real_identity(monkeypatch):
    """The real container.Docker.identity, for a test that fakes the docker info it reads."""
    monkeypatch.setattr(container.Docker, "identity", REAL_IDENTITY)


@pytest.fixture
def real_https(monkeypatch):
    """The real doh.https, doh.https_at and doh.https_resolver, for a test of the HTTPS client itself against a TLS
    server on this machine."""
    monkeypatch.setattr(doh, "https", REAL_HTTPS)
    monkeypatch.setattr(doh, "https_at", REAL_HTTPS_AT)
    monkeypatch.setattr(doh, "https_resolver", REAL_HTTPS_RESOLVER)


@pytest.fixture(autouse=True)
def _inprocess_sandbox(monkeypatch):
    """Every parse runs in the test's own process through the stand-in, unless the test asks for real_sandbox."""
    monkeypatch.setattr(sandbox, "backend", inprocess_sandbox.backend)


@pytest.fixture
def real_sandbox(monkeypatch):
    """The real sandbox.backend, for a test of the parser sandbox or of a call parsed in it: on macOS a confined child.

    The self-test's answer is cached for the process, and one taken under the stand-in says no backend exists, so the
    cache is cleared on the way in and on the way out: the test meets the real self-test, and no later test meets its answer.
    """
    sandbox._selftest.cache_clear()
    monkeypatch.setattr(sandbox, "backend", REAL_SANDBOX_BACKEND)
    yield
    sandbox._selftest.cache_clear()


@pytest.fixture
def rootless_daemon(monkeypatch):
    """The test daemon reports a rootless runtime, so exploit and capture class work may run on it (decision 0007)."""
    monkeypatch.setattr(container.Docker, "identity", _identity(rootless=True))


@pytest.fixture(autouse=True, scope="session")
def _lab_lock():
    """With live lab tests on, hold the shared lab lock for the whole session (tests/livelab.py)."""
    if not livelab.ENABLED:
        yield
        return
    with livelab.hold():
        yield


@pytest.fixture(autouse=True, scope="session")
def _lab_images_asked_last():
    """What a file's own fixtures asked for as they were torn down, once its last test had been judged (tests/labimages.py)."""
    yield
    if said := labimages.judge():
        pytest.fail("; ".join(said), pytrace=False)


@pytest.fixture(autouse=True)
def _lab_images(request):
    """Fail a live lab test that asked for a tool its file does not name, whatever it made of the answer (tests/labimages.py)."""
    yield
    if livelab.lab_test(request.node) and (said := labimages.judge()):
        pytest.fail("; ".join(said), pytrace=False)


def pytest_collection_modifyitems(config, items):
    """The test that takes the lab down runs after every other test of the session, and the live lab tests are noted with
    their files, so that the one install builds what those files name (tests/labimages.py)."""
    labimages.collected(items, livelab.lab_test)
    last = [i for i in items if i.name == livelab.LAB_DOWN_TEST]
    items[:] = [i for i in items if i.name != livelab.LAB_DOWN_TEST] + last
