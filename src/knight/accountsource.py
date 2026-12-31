"""The start of the sealed source name every test account's credential is kept under, the number that locks it, the
shape of the marker a two-account read looks for, and what such a read's record shows of its two sessions.

A leaf: it imports nothing of Knight's, so scope.py reads the prefix here without loading accounts.py, which loads the
audit chain, the broker, the key store and the record store, and through them the evidence store the campaign
supervisor never loads (tests/test_campaign_supervisor.py). accounts.PREFIX is this object.
"""

from __future__ import annotations

PREFIX = "acct-"
# The account route's table: each profile that takes a test account's sealed credential
# on its standard input, as (lane, tool, catalog profile, the kind of credential it opens). accounts.PROFILES is its rows
# without the kind; profile.py opens the account slots for these profiles alone, and scripts/check_repo.py
# STDIN_KEY_PROFILES names each, held equal by tests/test_profile.py. A row's kind is the one kind accounts.resolve
# opens for it.
ROUTES: tuple[tuple[str, str, str, str], ...] = (("web", "signin", "account", "password"), ("web", "signin", "swap", "password"),
                                                 ("web", "signin", "seed", "password"), ("web", "signin", "swaplist", "password"),
                                                 ("web", "signin", "upgrade", "password"),
                                                 ("web", "playwright", "workflow", "password"), ("web", "playwright", "variant", "password"),
                                                 ("emulate", "invoke-atomic", "run", "ssh_key"),
                                                 ("emulate", "caldera-import", "import", "caldera_key"),
                                                 ("cloud-audit", "github-org", "settings", "cloud_token"),
                                                 ("cloud-audit", "github-org", "repositories", "cloud_token"))
# The one reader of a cloud_token, as (lane, tool, catalog profile, the provider it reads):
# github-org, Knight's own, whose two profiles each read the token once on their standard input as caldera-import reads its
# key, by their rows of ROUTES. Somebody else's cloud tool, as Prowler is, never holds the token (decision D12), so it has a row in neither
# table. accounts.open_cloud alone reads this one.
CLOUD_READERS: tuple[tuple[str, str, str, str], ...] = (("cloud-audit", "github-org", "settings", "github"),
                                                        ("cloud-audit", "github-org", "repositories", "github"))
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
# Who makes each read of a two-account read's round, how many checks of both sessions its record holds, one before the reads
# and one after them (parse.SWAP_CHECKS), and the statuses that refuse a read. The judge (verify/access.py) and the
# planner's graph (graph.py) read them here, since the graph imports no module that gives a verdict.
WHO = ("owner", "actor", "none")
CHECKS = 2
REFUSED = (401, 403, 404)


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


def served(status: object) -> bool:
    """Whether a read's status is a 2xx."""
    return isinstance(status, int) and 200 <= status <= 299


def signed_in(record: dict[str, object]) -> bool | None:
    """Whether the record's checks show both sessions signed in before the reads and after them: a 2xx for each and none for
    a request with no session, a null status among them showing nothing. None for a record of an image from before the
    checks, which holds no such key."""
    if "checks" not in record:
        return None
    checks = record["checks"]
    return (isinstance(checks, list) and len(checks) == CHECKS
            and all(isinstance(c, dict) and sorted(c) == sorted(WHO) and all(type(c[w]) is int for w in WHO)
                    and served(c["owner"]) and served(c["actor"]) and not served(c["none"]) for c in checks))


def lockout_after(entry: object) -> int | None:
    """An accounts entry's lockout_after: LOCKOUT_DEFAULT when it names none, None for one that is no whole number from
    LOCKOUT_MIN to LOCKOUT_MAX."""
    held = entry.get("lockout_after", LOCKOUT_DEFAULT) if isinstance(entry, dict) else None
    return held if type(held) is int and LOCKOUT_MIN <= held <= LOCKOUT_MAX else None
