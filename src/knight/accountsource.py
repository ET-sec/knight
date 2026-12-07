"""The start of the sealed source name every test account's credential is kept under.

A leaf: it imports nothing of Knight's, so scope.py reads the prefix here without loading accounts.py, which loads the
audit chain, the broker, the key store and the record store, and through them the evidence store the campaign
supervisor never loads (tests/test_campaign_supervisor.py). accounts.PREFIX is this object.
"""

from __future__ import annotations

PREFIX = "acct-"
