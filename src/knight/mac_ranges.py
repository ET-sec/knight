"""The never-connect rows that hold on macOS alone, and the platform they turn on.

They stand apart from addresses.py on purpose: the rule sets freeze that module by its hash (rules/__init__.py), so an
edit to it refuses every plan. No rule reads these rows. `never_kind` here is the one the run loop, the authorization
checks and the administrator's ranges ask; it asks addresses.never_kind first.
"""

from __future__ import annotations

import ipaddress
import sys
from typing import Any

from knight import addresses

# On a Mac every lanes daemon is a Linux VM, and Colima's is Lima's, whose user-mode network maps 192.168.5.2
# (host.lima.internal) to the Mac's own loopback (docs/research/06-build-review.md, sandbox/vm/probes/no-route.sh). No
# interface of the Mac shows that network, so authorize.host_networks never lists it, and a scope that covers it would
# open the operator's own services. On Linux 192.168.5.0/24 is a common office network, and a client's reach there is
# never cut in silence, so these rows are read on macOS alone (never_kind's `platform`). The gate holds the same rows
# as mac_never_connect_ranges and turns them on by input.host_platform, which gate.ask writes from host_platform() on
# every call, after the caller's fields.
MAC_NEVER_V4: tuple[tuple[addresses.Network, str], ...] = tuple((ipaddress.ip_network(n), kind) for n, kind in (
    ("192.168.5.0/24", "Lima's user-mode network, which on a Colima daemon reaches this Mac's own loopback"),
))
# The value of sys.platform on macOS, the one platform MAC_NEVER_V4 holds on.
MAC_PLATFORM = "darwin"


def host_platform() -> str:
    """The platform the harness runs on, as sys.platform names it: the one value the rows of MAC_NEVER_V4 turn on."""
    return sys.platform


def never_kind(value: Any, platform: str | None = None) -> str | None:
    """What an address no target off the lab can be is (addresses.never_kind), the rows of MAC_NEVER_V4 with it, or None.

    `platform` is the platform asked about, as sys.platform names it, this one's (host_platform) when None: on macOS
    the rows of MAC_NEVER_V4 count too, as the gate's mac_never_connect_ranges do when gate.ask says darwin.
    """
    kind = addresses.never_kind(value)
    if kind is not None or (host_platform() if platform is None else platform) != MAC_PLATFORM:
        return kind
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return None
    return next((k for net, k in MAC_NEVER_V4 if ip.version == net.version and ip in net), None)
