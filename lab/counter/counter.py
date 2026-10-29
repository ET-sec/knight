#!/usr/local/bin/python
"""The lab's counting service, for the live crash point tests (tests/live/test_crash_points_live.py).

It listens on TCP port 8080 at counter.lab.test, inside the internal lab network, and prints one line to stdout
the moment it accepts a connection from another address:

    FIRE <UTC time> <source address> <source port>

then closes it without a reply. Every Knight call runs its tool inside a guard of its own, so each tool run is one
source address; a test that reads these lines with docker logs counts how often a planned job really fired.
Connections from loopback are the compose healthcheck and print nothing.

Standard library only, no state on disk.
"""

from __future__ import annotations

import asyncio
import ipaddress
import sys
from datetime import UTC, datetime
from typing import Any

PORT = 8080


def line(address: str, port: int, when: datetime) -> str | None:
    """The FIRE line for one accepted connection, or None for one from loopback."""
    if ipaddress.ip_address(address).is_loopback:
        return None
    return f"FIRE {when.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%S.%fZ')} {address} {port}"


async def accepted(reader: Any, writer: Any) -> None:
    """Print the connection's line, if it has one, and close it."""
    peer = writer.get_extra_info("peername")
    said = line(peer[0], peer[1], datetime.now(UTC)) if peer else None
    if said:
        print(said, flush=True)
    writer.close()
    await writer.wait_closed()


async def serve(port: int = PORT, host: str = "0.0.0.0") -> None:
    """Accept connections on every address of the container, which sits on the internal lab network only."""
    server = await asyncio.start_server(accepted, host, port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve(int(sys.argv[1]) if len(sys.argv) > 1 else PORT))
