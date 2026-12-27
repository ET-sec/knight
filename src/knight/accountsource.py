"""The start of the sealed source name every test account's credential is kept under, the number that locks it, and the
shape of the marker a two-account read looks for.

A leaf: it imports nothing of Knight's, so scope.py reads the prefix here without loading accounts.py, which loads the
audit chain, the broker, the key store and the record store, and through them the evidence store the campaign
supervisor never loads (tests/test_campaign_supervisor.py). accounts.PREFIX is this object.
"""

from __future__ import annotations

PREFIX = "acct-"
# An accounts entry's lockout_after is the client's own number: how many failed sign-ins lock the account. Knight stops one
# before it (accounts._locked). LOCKOUT_DEFAULT stands when the entry names none. An account
# that locks at its first failed sign-in is never signed in to, so LOCKOUT_MIN is 2. config/schemas/scope.schema.json holds the
# same bounds, held equal by tests/test_scope.py.
LOCKOUT_MIN, LOCKOUT_DEFAULT, LOCKOUT_MAX = 2, 3, 10
# The one shape of that marker, as text: profile.MARKER compiles it, and scope.py reads it here, since profile.py loads the parsers.
MARKER = r"[A-Za-z0-9_-]{8,64}"
# The input a list call (the sign-in tool's swaplist profile) names its objects by, and the one method it reads with.
LIST_INPUT = "objects"
LIST_METHOD = "GET"


def single_reads(inputs: object) -> list[dict[str, object]]:
    """The inputs a swap call would name for each object of a list call's `inputs`, in the call's own order, so whoever holds
    or judges a swap call holds each object of a list the same way. Empty for inputs that name no list of objects in the
    profile's form, which every caller refuses or files nothing from."""
    listed = inputs.get(LIST_INPUT) if isinstance(inputs, dict) else None
    if not isinstance(inputs, dict) or not isinstance(listed, list):
        return []
    if not all(isinstance(one, dict) and sorted(one) == ["marker", "object"] and all(isinstance(v, str) for v in one.values()) for one in listed):
        return []
    rest = {key: value for key, value in inputs.items() if key != LIST_INPUT}
    return [{**rest, "method": LIST_METHOD, "object": one["object"], "marker": one["marker"]} for one in listed]


def lockout_after(entry: object) -> int | None:
    """An accounts entry's lockout_after: LOCKOUT_DEFAULT when it names none, None for one that is no whole number from
    LOCKOUT_MIN to LOCKOUT_MAX."""
    held = entry.get("lockout_after", LOCKOUT_DEFAULT) if isinstance(entry, dict) else None
    return held if type(held) is int and LOCKOUT_MIN <= held <= LOCKOUT_MAX else None
