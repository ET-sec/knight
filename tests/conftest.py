"""Every test runs against its own temporary Knight home.

Tests that need a home of their own still set KNIGHT_HOME; this only makes
sure no test, by mistake, writes to the operator's real ~/.knight (audit
chain, approval ledger, runs or evidence).
"""

import pytest


@pytest.fixture(autouse=True)
def _private_knight_home(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path_factory.mktemp("knight-home")))
