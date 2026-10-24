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
`audit.stop_containers` and `guard.drop_all`. Both fail the test unless it
stubs them, so a unit test that halts cannot kill containers on the
developer's Docker or on CI's. A test that fakes the docker command line
under them, or puts tests/fakebackend.py behind the backend seam, asks for
`real_stop_containers` or `real_drop_all` to run the real code against its
fake.

Every docker command names its daemon (src/knight/daemons.py). In unit
tests the lanes daemon is TEST_DAEMON, a socket that does not exist, so a
command that slipped past a fake reaches no daemon at all, and knight-re is
absent. A test of how the daemons are named asks for `real_lanes` or
`real_knight_re`. Live tests (KNIGHT_LAB_TESTS=1 or KNIGHT_RE_TESTS=1)
reach their daemon on purpose, so both guards stand aside for them.
"""

import os
import sys
from pathlib import Path

import pytest

from knight import audit, daemons, guard, providers

sys.path.insert(0, str(Path(__file__).resolve().parent))
import livelab  # noqa: E402

REAL_STOP_CONTAINERS = audit.stop_containers
REAL_DROP_ALL = guard.drop_all
REAL_LANES = daemons.lanes
REAL_KNIGHT_RE = daemons.knight_re
TEST_DAEMON = daemons.Daemon("test", "unix:///knight-test/docker.sock")
LIVE = os.environ.get("KNIGHT_LAB_TESTS") == "1" or os.environ.get("KNIGHT_RE_TESTS") == "1"


def _no_network(method, url, headers, body, timeout):
    raise AssertionError(f"a test reached for the network: {method} {url}")


def _unstubbed(module, name):
    def refuse(*args, **kwargs):
        # pytest.fail raises past `except Exception`, so a batch or a lane stop that catches errors cannot hide it.
        pytest.fail(f"a test reached for a Docker daemon through {module}.{name}{args!r}; stub it, or ask for real_{name} and fake the docker command line")

    return refuse


@pytest.fixture(autouse=True)
def _private_knight_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("knight-home")))


@pytest.fixture(autouse=True)
def _no_model_calls(monkeypatch):
    monkeypatch.setattr(providers, "send", _no_network)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def _no_daemon_reached(monkeypatch):
    if LIVE:
        return
    monkeypatch.setattr(audit, "stop_containers", _unstubbed("audit", "stop_containers"))
    monkeypatch.setattr(guard, "drop_all", _unstubbed("guard", "drop_all"))


@pytest.fixture(autouse=True)
def _test_daemon(monkeypatch):
    if LIVE:
        return
    monkeypatch.setattr(daemons, "lanes", lambda path=None: TEST_DAEMON)
    monkeypatch.setattr(daemons, "knight_re", lambda: None)


@pytest.fixture
def real_stop_containers(monkeypatch):
    """The real audit.stop_containers, for a test that fakes the docker command line or the backend under it."""
    monkeypatch.setattr(audit, "stop_containers", REAL_STOP_CONTAINERS)


@pytest.fixture
def real_drop_all(monkeypatch):
    """The real guard.drop_all, for a test that fakes the docker command line under it."""
    monkeypatch.setattr(guard, "drop_all", REAL_DROP_ALL)


@pytest.fixture
def real_lanes(monkeypatch):
    """The real daemons.lanes, for a test of how the lanes daemon is read from knight.toml and the docker command line."""
    monkeypatch.setattr(daemons, "lanes", REAL_LANES)


@pytest.fixture
def real_knight_re(monkeypatch):
    """The real daemons.knight_re, for a test of where knight-re's socket is found."""
    monkeypatch.setattr(daemons, "knight_re", REAL_KNIGHT_RE)


@pytest.fixture(autouse=True, scope="session")
def _lab_lock():
    """With live lab tests on, hold the shared lab lock for the whole session (tests/livelab.py)."""
    if not livelab.ENABLED:
        yield
        return
    with livelab.hold():
        yield


def pytest_collection_modifyitems(config, items):
    """The test that takes the lab down runs after every other test of the session."""
    last = [i for i in items if i.name == livelab.LAB_DOWN_TEST]
    items[:] = [i for i in items if i.name != livelab.LAB_DOWN_TEST] + last
