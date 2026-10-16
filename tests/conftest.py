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

import pytest

from knight import providers


def _no_network(method, url, headers, body, timeout):
    raise AssertionError(f"a test reached for the network: {method} {url}")


@pytest.fixture(autouse=True)
def _private_knight_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("knight-home")))


@pytest.fixture(autouse=True)
def _no_model_calls(monkeypatch):
    monkeypatch.setattr(providers, "send", _no_network)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
