#!/usr/local/bin/python
"""The entry of Knight's MCP fuzz image: Knight's own Model Context Protocol (MCP) client, run against one server.

It takes five typed arguments, each exactly once: --scheme (http), --address (an IP address in its canonical form,
the one the gate approved), --port (1 to 65535), --path (the scope schema's endpoint path) and --rate (the signed
scope's limits.requests_per_second_per_target, a whole number from 1 to 10000, which spaces every request the client
sends). It may also take one
--run, a word of RUNS, with the flags that run takes and no other: --run definitions takes --relists, a whole number
from 3 to 5, --run authorization may take --foreign-server, the id of another in-scope MCP server, and --run protocol
and --run origin take none. Anything else, a repeated argument or a missing one is refused with fixed words before
any connection, and the refusal echoes no value it was given.

With no --run it opens one session (initialize, then the initialized notification), sends each of the four list
methods once, and prints one JSON Lines record per list. --run definitions runs checks.definitions instead: the tools
listed --relists times in one session and once in a fresh one, and each other list once in each, with one record per
list and one check record each for the stability of the tools in a session and across sessions. --run authorization
runs checks.authorization: the no-token request, the protected resource metadata read on the same address and port
only, a metadata record per URL by hash and host class, and five check records, the query-token one skipped when the
run holds no token. With --foreign-server it first reads one token frame from the raw file of standard input, with no
read-ahead buffer (checks.TokenFrame, a frame it refuses in fixed words before any connection) and runs checks.audience: three initialize requests, with no
token, a garbage one and the frame's, and their three check records. The authorization run then hands the frame's
token to the query-token check, which sends nothing when the request with no token was taken or got no status, and
the frame is zeroed once that run ends, whatever happened. --run
protocol runs checks.protocol: one session, the probes of its closed table, and one
check record per protocol check word. --run origin runs checks.origin: three initialize requests with no token, one
with no Origin, one with a foreign Origin and one with a foreign Host, and one check record each. Every way, the last record is the server record. A record holds the values
it was given, counts, SHA-256 hashes, status codes and closed words; no reply body and no header value is printed.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from typing import Any, NamedTuple

import checks
import client

FLAGS = ("--scheme", "--address", "--port", "--path", "--rate")
# Each run --run may name, and the flags it takes besides the four.
RUNS = {"definitions": ("--relists",), "authorization": (), "protocol": (), "origin": ()}
# The flags a run may take besides those: the authorization run of the audience profile names the other in-scope
# server whose token it presents.
OPTIONAL = {"authorization": ("--foreign-server",)}
EXTRA = ("--run", *sorted({flag for flags in (*RUNS.values(), *OPTIONAL.values()) for flag in flags}))
# The scope entry's target, at most once with any run: an https run must take it, since the certificate is checked
# against it.
NAME_FLAG = "--server-name"
RELISTS = re.compile(r"[0-9]")
# An MCP server id, as profile.MCP_SERVER_ID holds it: the harness resolves the id from the signed scope, and the image
# takes no other text in its place.
SERVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
RATE = re.compile(r"[1-9][0-9]{0,4}")
# The longest IPv6 address text, with an IPv4 tail.
MAX_ADDRESS = 45

SHAPE = ("the image takes --scheme, --address, --port, --path and --rate, each once, at most one --server-name, and at "
         "most one --run with the flags of its own, and nothing else")
RUN_WORDS = "the run must be one the image names: " + ", ".join(RUNS)
RELISTS_WORDS = "relists must be a whole number from 3 to 5"
FOREIGN_WORDS = ("the foreign server must be an MCP server id: a letter or digit, then up to 127 letters, digits, dots, "
                 "dashes or underscores")
SCHEME = "the scheme must be http or https"
SERVER_NAME_WORDS = ("the server name must be the scope entry's target, a host name in lower case or an IP address in "
                     "its canonical form, and an https run must take one")
ADDRESS = "the address must be an IP address in its canonical form, with no zone"
PORT_WORDS = "the port must be a whole number from 1 to 65535"
PATH_WORDS = "the path must be an endpoint path of at most 256 characters"
RATE_WORDS = "the rate must be a whole number from 1 to 10000"
REFUSALS = (SHAPE, SCHEME, SERVER_NAME_WORDS, ADDRESS, PORT_WORDS, PATH_WORDS, RATE_WORDS, RUN_WORDS, RELISTS_WORDS,
            FOREIGN_WORDS, checks.FRAME_WORDS)
FAILED = "fuzz: failed: "


class Refused(Exception):
    """An argument list the image does not take; its message is one of REFUSALS."""


class Target(NamedTuple):
    scheme: str
    address: str
    port: int
    path: str
    run: str | None
    relists: int | None
    rate: int
    foreign: str | None = None
    # The scope entry's target, which an https run checks the certificate against; None when none was given.
    name: str | None = None


def arguments(argv: list[str]) -> Target:
    if len(argv) % 2:
        raise Refused(SHAPE)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        if flag not in (*FLAGS, *EXTRA, NAME_FLAG) or flag in given:
            raise Refused(SHAPE)
        given[flag] = value
    run = given.get("--run")
    if run is not None and run not in RUNS:
        raise Refused(RUN_WORDS)
    needed = {*FLAGS, *(() if run is None else ("--run", *RUNS[run]))}
    if not needed <= set(given) or set(given) - needed - set(OPTIONAL.get(run or "", ())) - {NAME_FLAG}:
        raise Refused(SHAPE)
    if given["--scheme"] not in client.SCHEMES:
        raise Refused(SCHEME)
    name = given.get(NAME_FLAG)
    if (name is None and given["--scheme"] == "https") or (name is not None and not client.server_name(name)):
        raise Refused(SERVER_NAME_WORDS)
    address = given["--address"]
    if len(address) > MAX_ADDRESS or "%" in address:
        raise Refused(ADDRESS)
    try:
        canonical = str(ipaddress.ip_address(address))
    except ValueError:
        raise Refused(ADDRESS) from None
    if canonical != address:
        raise Refused(ADDRESS)
    port = given["--port"]
    if not PORT.fullmatch(port) or int(port) > 65535:
        raise Refused(PORT_WORDS)
    path = given["--path"]
    if len(path) > client.MAX_PATH or not client.PATH.fullmatch(path):
        raise Refused(PATH_WORDS)
    rate = given["--rate"]
    if not RATE.fullmatch(rate) or not client.MIN_RATE <= int(rate) <= client.MAX_RATE:
        raise Refused(RATE_WORDS)
    relists = None
    if run == "definitions":
        text = given["--relists"]
        if not RELISTS.fullmatch(text) or int(text) not in checks.RELISTS:
            raise Refused(RELISTS_WORDS)
        relists = int(text)
    foreign = given.get("--foreign-server")
    if foreign is not None and SERVER_ID.fullmatch(foreign) is None:
        raise Refused(FOREIGN_WORDS)
    return Target(given["--scheme"], address, int(port), path, run, relists, int(rate), foreign, name)


def emit(record: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def server(mcp: client.Client) -> dict[str, Any]:
    """The server record: the run's server and counts, and over https the peer facts its handshakes gave
    (Client.tls_facts) at its end; an http run's record keeps the keys it always had."""
    record = {
        "record": "server",
        "scheme": mcp.scheme,
        "address": mcp.address,
        "port": mcp.port,
        "path": mcp.path,
        "protocol_version": mcp.protocol_version,
        "sessions": mcp.sessions,
        "requests": mcp.requests,
        "server_requests_refused": mcp.server_requests_refused,
        "capabilities_declared": sorted(client.CAPABILITIES),
    }
    if mcp.scheme == "https":
        record.update(mcp.tls_facts())
    return record


def main(argv: list[str]) -> int:
    try:
        target = arguments(argv)
    except Refused as refused:
        sys.stderr.write(f"fuzz: refused: {refused}\n")
        return 2
    # The token frame is read only for a run that names the foreign server, after every argument is checked and
    # before any connection. It is read from the raw file under standard input's buffer: a buffered reader would copy
    # the token into a buffer of its own that zero() never clears, and each raw read takes only the bytes it asks for.
    frame: checks.TokenFrame | None = None
    try:
        if target.foreign is not None:
            frame = checks.TokenFrame.read(sys.stdin.buffer.raw)
    except checks.FrameRefused as refused:
        sys.stderr.write(f"fuzz: refused: {refused}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    try:
        mcp = client.Client(target.scheme, target.address, target.port, target.path, rate=target.rate,
                            name=target.name)
        # Only --run definitions sets relists.
        if target.relists is not None:
            for record in checks.definitions(mcp, target.relists):
                emit(record)
        elif target.run == "authorization":
            token, opened = None, None
            if frame is not None:
                found = checks.audience(mcp, frame)
                for record in found:
                    emit(record)
                # The request with no token was taken, or got no status, or the audience run wrote no record of it:
                # the query check could show nothing, so it sends nothing. The authorization run sets challenge_open
                # itself when its own request is taken.
                bare = [r for r in found if r["check"] == checks.NO_TOKEN]
                # A page counts as taken here too: it asks for no token, so it shows nothing of one.
                if any(r["http_status"] is not None and 200 <= r["http_status"] < 300 for r in bare):
                    opened = checks.OPEN
                elif not bare or any(r["http_status"] is None for r in bare):
                    opened = checks.NO_TOKEN_UNKNOWN
                # A token the audience check did not send, since the server did not refuse a garbage one, is not sent
                # by the query check either: the query check is skipped with no_token.
                token = frame.token if checks.sent_foreign(found) else None
            for record in checks.authorization(mcp, token, opened):
                emit(record)
        elif target.run == "protocol":
            for record in checks.protocol(mcp):
                emit(record)
        elif target.run == "origin":
            for record in checks.origin(mcp):
                emit(record)
        else:
            session = mcp.session()
            for method in client.LISTS:
                emit(checks.listed(session.number, session.list(method)))
        emit(server(mcp))
    except Exception as exc:
        # A fault prints its type only, never a message a reply could have filled.
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    finally:
        if frame is not None:
            frame.zero()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
