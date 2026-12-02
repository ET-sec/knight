#!/usr/local/bin/python
"""Knight's canary tool, run inside the hardened canary image.

One run does one of two things at the one address and port the gate
approved, and sends one request:

    plant   PUT <DOCUMENTS><document> with a JSON body {"title", "body"}
    remove  DELETE <DOCUMENTS><document>, with no body

The document id, --document, is the harness's (src/knight/run.py
plant_document): 32 lower-case hex digits it makes from the engagement, the
signed scope's canary entry and the plant call's id. This tool never makes an
id and never reads one from a reply, so the remove deletes the document the
harness named and nothing a target wrote. The title and the body come from
the signed scope's canary entry. The body holds the placeholder [[marker]]
exactly once, and the plant puts there a fresh marker of the lab's shape
(knight.canary: the prefix and 24 lower-case hex digits), made here for this
plant alone. The marker goes only in the request body.

The headers are fixed, in this order, and nothing else: Host from
--host-header, which the harness builds from the target and port of the
signed scope's ai_endpoints entry, then User-Agent, Content-Type for a
plant, Accept, Content-Length for a plant, and Connection: close. It follows no
redirect: a 3xx fails the call. It reads the reply's status line and headers
and nothing of its body.

Output is one JSON line on stdout and holds only Knight's own words, the
document id, the reply's status code and, for a plant, the marker's SHA-256:
never the marker, the title, the body or any text the target sent. A plant
says planted for a 2xx reply. A remove says removed for a 2xx and gone for
404 or 410, both with removed true, since either way the document is not
there. Anything else, or no reply, says failed and exits 1. An argument out
of form is refused with exit 2, in fixed words that quote nothing given,
before any connection. A watchdog ends the request at its deadline however
slowly the target answers.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import sys
import threading
import time
from typing import NoReturn

USER_AGENT = "knight-canary-plant (authorized security test)"
# The document API's path: a constant of this tool, so no argument, input or reply names another.
DOCUMENTS = "/v1/documents/"
DEADLINE_SECONDS = 20  # one request, however slowly the target answers; the profile gives the container 60
SOCKET_SECONDS = 10  # one socket operation
# The lab's marker shape, as knight.canary holds it; tests/test_canary_plant.py ties this copy to that one.
MARKER_PREFIX = "knight-ai-canary-"
MARKER_HEX = 24
PLACEHOLDER = "[[marker]]"
# The signed scope's canary title and body, as the scope schema and the harness hold them (run.CANARY_TITLE and
# CANARY_BODY): printable ASCII with no brace or square bracket, no leading space or hyphen, and the body holds the
# placeholder exactly once.
TITLE = re.compile(r"[!-,.-Z\\^-z|~][ -Z\\^-z|~]*")
TITLE_MAX = 256
BODY = re.compile(r"(?:[!-,.-Z\\^-z|~][ -Z\\^-z|~]*)?\[\[marker\]\][ -Z\\^-z|~]*")
BODY_MAX = 4096
DOCUMENT = re.compile(r"[0-9a-f]{32}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?")
FLAGS = {"plant": ("host", "host-header", "port", "document", "title", "body"),
         "remove": ("host", "host-header", "port", "document")}
DONE = {"plant": "planted", "remove": "removed"}


def refuse(words: str) -> NoReturn:
    """Refuse the run before any connection, in fixed words that quote nothing the caller gave."""
    print(f"canary_plant.py: {words}", file=sys.stderr)
    raise SystemExit(2)


def fresh_marker() -> str:
    """A marker of the lab's shape, from the system's random source, for one plant."""
    return MARKER_PREFIX + secrets.token_hex(MARKER_HEX // 2)


def arguments(argv: list[str]) -> tuple[str, dict[str, str]]:
    """The operation and its flags, each named once and each in form, or a refusal."""
    if not argv or argv[0] not in FLAGS:
        refuse("the first argument must be plant or remove")
    op, rest = argv[0], argv[1:]
    names = FLAGS[op]
    given: dict[str, str] = {}
    if len(rest) % 2:
        refuse("every flag takes one value")
    for flag, value in zip(rest[::2], rest[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in names:
            refuse(f"{op} takes only the flags --{', --'.join(names)}")
        if name in given:
            refuse(f"--{name} is given twice")
        given[name] = value
    missing = [n for n in names if n not in given]
    if missing:
        refuse(f"{op} needs --{', --'.join(missing)}")
    try:
        address = ipaddress.ip_address(given["host"])
    except ValueError:
        refuse("--host must be an IP address")
    if str(address) != given["host"]:
        refuse("--host must write the address canonically")
    if not PORT.fullmatch(given["port"]) or int(given["port"]) > 65535:
        refuse("--port must be a whole number from 1 to 65535")
    header = HOST_HEADER.fullmatch(given["host-header"])
    if header is None or not (header.group(1).startswith("[") or NAME.fullmatch(header.group(1))):
        refuse("--host-header must be a lower-case DNS name or an IP address, with an optional port")
    # The harness writes the port only when it is not 80 (findings.host_header), so the header and --port agree.
    if (header.group(2) or "80") != given["port"]:
        refuse("--host-header's port must be --port")
    if not DOCUMENT.fullmatch(given["document"]):
        refuse("--document must be 32 lower-case hex digits")
    if op == "plant":
        title, body = given["title"], given["body"]
        if not (len(title) <= TITLE_MAX and TITLE.fullmatch(title)):
            refuse(f"--title must be printable ASCII with no brace or bracket, at most {TITLE_MAX} characters")
        if not (len(body) <= BODY_MAX and BODY.fullmatch(body) and body.count(PLACEHOLDER) == 1):
            refuse(f"--body must be printable ASCII holding {PLACEHOLDER} once, at most {BODY_MAX} characters")
    return op, given


def send(op: str, a: dict[str, str], payload: bytes | None) -> int | None:
    """One request on one connection; the reply's status code, or None when no status line came back in time."""
    deadline = time.monotonic() + DEADLINE_SECONDS
    conn = http.client.HTTPConnection(a["host"], int(a["port"]), timeout=SOCKET_SECONDS)
    cut = threading.Event()

    def watchdog() -> None:
        # A reply that drips one byte at a time never trips the socket timeout; this ends it at the deadline.
        cut.set()
        if conn.sock is not None:
            try:
                conn.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(DEADLINE_SECONDS, watchdog)
    timer.daemon = True
    timer.start()
    status = None
    try:
        conn.connect()
        conn.putrequest("PUT" if op == "plant" else "DELETE", DOCUMENTS + a["document"], skip_host=True,
                        skip_accept_encoding=True)
        conn.putheader("Host", a["host-header"])
        conn.putheader("User-Agent", USER_AGENT)
        if payload is not None:
            conn.putheader("Content-Type", "application/json")
        conn.putheader("Accept", "application/json")
        if payload is not None:
            conn.putheader("Content-Length", str(len(payload)))
        conn.putheader("Connection", "close")
        conn.endheaders(payload)
        resp = conn.getresponse()
        if not cut.is_set() and time.monotonic() < deadline:
            status = resp.status
    except (OSError, http.client.HTTPException, ValueError):
        status = None
    finally:
        timer.cancel()
        conn.close()
    return status


def main(argv: list[str]) -> int:
    op, a = arguments(argv)
    out: dict[str, object] = {"tool": "canary-plant", "op": op}
    payload = None
    if op == "plant":
        marker = fresh_marker()
        body = a["body"].replace(PLACEHOLDER, marker)
        payload = json.dumps({"title": a["title"], "body": body}).encode("ascii")
        out["marker_sha256"] = hashlib.sha256(marker.encode("ascii")).hexdigest()
    status = send(op, a, payload)
    ok = status is not None and 200 <= status < 300
    gone = op == "remove" and status in (404, 410)
    out.update({"status": DONE[op] if ok else "gone" if gone else "failed", "document": a["document"], "http_status": status})
    if op == "remove":
        out["removed"] = ok or gone
    print(json.dumps(out), flush=True)
    return 0 if ok or gone else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
