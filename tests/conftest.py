"""Every test runs against its own temporary Knight home, and no test reaches a model.

Tests that need a home of their own still set KNIGHT_HOME; this only makes
sure no test, by mistake, writes to the operator's real ~/.knight (audit
chain, approval ledger, runs or evidence).

The advisor's one way out, `knight.providers.send`, is replaced in every test
by a function that fails the test, so no test can call Ollama, Anthropic or
anything else on the network. A test that needs a model reply sets its own
fake transport with recorded replies. ANTHROPIC_API_KEY is removed too, so a
key in the developer's shell never reaches a test.
"""

import sys
from pathlib import Path

import pytest

from knight import providers

sys.path.insert(0, str(Path(__file__).resolve().parent))
import livelab  # noqa: E402


def _no_network(method, url, headers, body, timeout):
    raise AssertionError(f"a test reached for the network: {method} {url}")


@pytest.fixture(autouse=True)
def _private_knight_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("knight-home")))


@pytest.fixture(autouse=True)
def _no_model_calls(monkeypatch):
    monkeypatch.setattr(providers, "send", _no_network)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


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
