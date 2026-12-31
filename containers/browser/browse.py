#!/usr/bin/python3 -I
"""Knight's browser, run inside the hardened browser image.

It drives one headless Chromium against one origin: the address the gate
approved, on one port, under the in-scope name. Chromium resolves that name
to that address and nothing else (--host-resolver-rules), and a request
handler aborts every request whose scheme, host or port is not the
approved one. The layers that keep a page from making the browser reach
anywhere else are these, each set at launch or on the browser's own DevTools
session, where page script cannot reach them:

- Chromium's proxy rules send every URL but the origin's own scheme, name and
  port to a proxy whose name never resolves. So no WebSocket leaves the browser
  from any page, frame or worker, and each attempt the browser records is
  counted in refused.socket. WebRTC's connections to a relay server over TCP
  and TLS, and WebTransport's QUIC, fail at that proxy too, except to the
  origin's own port on an https origin (below).
- Shared workers are switched off, QUIC is off for http and https requests,
  WebRTC sends no UDP that does not go through a proxy, and there is none, and
  fetchLater is switched off.
- A target tripwire: any target the browser makes outside the kinds in TARGETS
  refuses the capture. A worklet is one.
- A request ledger: every http and https request of every target is paused at
  the browser, counted toward MAX_REQUESTS and failed unless it goes to the
  origin. Each one the browser continues goes into the ledger by its method, its
  URL and the SHA-256 of its body. The ledger and the HTTP Archive (HAR) are
  compared by count on that key, so a request the HAR holds fewer times than the
  browser sent it, such as a sendBeacon or keepalive body sent as the page goes,
  refuses the capture. A HAR entry the browser failed as blocked never left and
  credits nothing, and a body the HAR cannot hold as text credits nothing.

A refused capture writes no HAR, names its reason in the summary and exits 4,
and so does a HAR over MAX_HAR, after the same check, a temporary folder too
full to hold the trace or the HAR (tmp_full), and a watchdog that fires before
the profile's timeout whatever Playwright is doing. The egress guard outside
the container stays the outer wall.

A job in which no open step's navigation got a reply from the target is
refused as target_unreached and exits 4: a closed port, an address with no
route, and a listener that takes the connection and never answers. Reached is
judged on the navigation's own response, what goto returns or a response to
the main frame's navigation from the origin while an open step runs, never on
a subresource's and never on a failure text. A 404, a 500 and a redirect the
target sent are reached, and so is a page whose scripts fail; a step that
fails after a reply stays exit 0 with failed_step and what it has. This is the
one refusal that still writes its HAR, the failed entry with its error text
and timing, read, checked, stripped and held under MAX_HAR as any capture is,
so the failed call keeps it as evidence. The first reason given is the one
the summary names, in this order: a target outside TARGETS, as the browser
makes it; tmp_full; socket_connected and request_unrecorded from the compare;
har_over_max; and target_unreached last. So every other reason wins over
target_unreached and writes no HAR. A listener that never answers is bounded
by the step: STEP_SECONDS, 30 s, for the goto, after the browser starts,
about 44 s for the job in the image, and the profile's timeout of 600 s and
its watchdog at 590 s bound any job.

What the record proves: against a hostile page the browser's own record can be
made to miss requests the browser sent to the approved origin. The egress
guard holds every such request to the approved address and port, so a browse
of a hostile page proves only what it recorded: it cannot show that nothing
else was sent. Commit B of M3b checks the guard's own record against the
capture, which closes this, and it is a gate of M3b's close. Until then a page
can make the record call a request aborted that did leave, though its URL and
its body's hash and length are still recorded, and request headers are not in
the compare key.

What none of these stops, on an https origin: WebRTC's relay connections over
TCP and TLS to the origin's own port, which the egress guard lets through to
the approved address, and WebTransport's QUIC datagrams to the origin's port
number over UDP, which the guard drops, since it opens TCP alone. The record
holds neither (LIMITATIONS.md).

Chromium runs under its own sandbox: the launch sets chromium_sandbox=True
by name, since Playwright's default leaves it off, and no switch that turns
it off is passed. A renderer that a hostile page breaks still meets
Chromium's sandbox before the container's.

The job is a typed step list, a JSON array in the one --steps argument,
read and checked whole before the browser starts; stdin is never read. A
step is one of:

    {"type": "open", "path": "/login"}                     load a path of the origin
    {"type": "click", "role": "button", "name": "Log in"}  click by role and accessible name
    {"type": "capture"}                                    take a screenshot

and nothing else: no selector, no script, no typing, no file. Any other
step, key or value refuses the whole job before the browser starts.

Each job gets a fresh context that keeps nothing: no saved state goes in,
downloads and file choosers are refused, service workers are blocked,
permissions are denied, dialogs are dismissed and a page the site opens
itself is closed. Steps, page loads, screenshots, requests, the HTTP
Archive (HAR) and time are capped.

Output: the HAR on stdout, with no body in it. Each request body is read for
the compare and then taken out: its postData keeps its media type and, as
fields of its own, the SHA-256 and UTF-8 length of the body text in the HAR
(_sha256 and _size), the same bytes the compare hashed, and never its text or
its params. Every response body is omitted. On stderr, one JSON line
per screenshot and one for the trace, each holding only its SHA-256 and
byte length, then one summary line. The files themselves live in a
temporary folder that is removed before the script exits.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import errno
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

MAX_INPUT = 64 * 1024  # bytes of the step list in --steps (knight.profile.STEPS_MAX_BYTES)
MAX_STEPS = 32
MAX_PAGES = 16  # open steps in one job
MAX_CAPTURES = 8
MAX_REQUESTS = 512  # requests the handler sees in one job; past it every request is aborted
MAX_HAR = 16 * 1024 * 1024  # bytes of HAR written to stdout; a bigger one refuses the capture as har_over_max
MAX_PATH = 2048
MAX_NAME = 256
MAX_VALUE = 256  # characters of a fill step's value (knight.profile.STEPS_MAX_VALUE)
# Characters of a request body's media type the HAR keeps, the one string _bodies keeps that the page chose. RFC 6838
# caps a type and a subtype at 127 characters each, so 255 holds any type and subtype with the slash, and a form's
# boundary of up to 70 (RFC 2046) with room left for the rest of a usual value. A longer one is dropped whole, since a
# cut one would no longer be the type the page sent.
MAX_MIME = 255
STEP_SECONDS = 30
# Seconds a click waits, at most, for the answers to the requests it began, and the job at its end for every request still
# open, and how often it looks. Playwright's own click waits for a page the click opens and for nothing a script of the
# page sends, so without this the record held the answer to such a request or none, by how fast the machine was. A page
# that polls can hold each of these waits this long.
ANSWER_SECONDS = 5
ANSWER_LOOK_MS = 50
# How many looks in a row must find nothing open and nothing begun before a wait ends, half a second in all: a script may
# send a moment after the click, on a timer of its own. One that sends later than that is in the record or not, by chance.
QUIET_LOOKS = 10
# Seconds the job keeps before the profile's timeout: one step, closing the browser, the output and exit.
DEADLINE_MARGIN = 30
# Seconds before the profile's timeout at which the watchdog ends the job whatever Playwright is doing.
WATCHDOG_MARGIN = 10
MIN_TIMEOUT, MAX_TIMEOUT = 60, 3600
# Every connection Chromium's network stack makes goes to one proxy whose name can never resolve (.invalid, RFC 6761),
# which the resolver rule maps to nothing as well, except one URL the bypass rule names: the approved origin's scheme,
# name and port (launch_args). A bypass rule with a scheme matches that scheme alone, so ws and wss to the origin still
# go to the proxy and fail there, and no socket handshake leaves the browser. WebRTC's TCP and TLS connections to a
# relay server and WebTransport's QUIC ask the proxy rules for an https URL of the host and port they dial, so they
# fail at the proxy too, except to the origin's own port on an https origin, which is the bypass rule's own URL
# (LIMITATIONS.md).
PROXY_RULES = "socks5://ws-sink.invalid:9"
# fetchLater queues a request the browser sends later, on its own, and Playwright's HAR does not record it. The Blink
# feature switch removes the function from every page (window.fetchLater is undefined). The other channels
# that send after the page, sendBeacon and keepalive fetch, have no switch in this build, and the ledger counts them.
FETCH_LATER = "--disable-blink-features=FetchLaterAPI"
# The target kinds a capture may hold. A clean browse in this image reports only page targets to the browser's target
# discovery (builder/egress-evidence/egress-a/targets.json in the field guide), and a frame in a process of its own
# and a dedicated worker are the other two. Playwright's request handler covers pages and dedicated workers. Any other
# kind, shared_worker, service_worker or one never seen before, refuses the capture as target_<kind>.
TARGETS = frozenset({"page", "iframe", "worker"})
SOCKET_SCHEMES = ("ws", "wss")
REFUSED = 4  # the exit code of a refused capture or an overrun
TYPES = ("open", "click", "capture")
# The roles a click takes: controls a user clicks. A name is matched exactly, never as a selector.
ROLES = frozenset({"button", "checkbox", "link", "menuitem", "option", "radio", "switch", "tab"})
# A workflow's step list adds sign_in, which signs the test account in before any
# page opens, first and once, and fill, which types the step's own value into a field found by its role and its
# accessible name. read_steps takes them only when the caller asks for a workflow list; the browse mode never does, so
# a browse job, which changes no data, types nothing and signs nothing in.
WORKFLOW_TYPES = ("sign_in", "open", "click", "fill", "capture")
FILL_ROLES = frozenset({"combobox", "searchbox", "spinbutton", "textbox"})
HOST = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
DEFAULT_PORT = {"http": 80, "https": 443}
clock = time.monotonic
# The kernel's list of this container's IPv6 addresses, one a line; the fifth field holds the flags in hexadecimal. For a
# second or two after the container starts, the kernel tests that no other machine has the address, and the address carries
# the flag TENTATIVE meanwhile (IFA_F_TENTATIVE in linux/if_addr.h). When it becomes valid, Chromium takes the network as
# changed: it closes its connections and drops each request it is just starting, as net::ERR_NETWORK_CHANGED, so a page can
# stay without its style sheet or its data. On a network with no IPv6 no line carries the flag. An address that failed the
# test and stays in the list keeps the flag, with FAILED beside it (IFA_F_DADFAILED): it never becomes valid, so it is not
# waited for.
ADDRESSES = Path("/proc/net/if_inet6")
TENTATIVE, FAILED = 0x40, 0x08
# At most how many times the browser's start looks whether the test is over, and the seconds between two looks: about ten
# seconds in all, after which Chromium starts all the same.
SETTLE_LOOKS, SETTLE_PAUSE = 100, 0.1
# The failure text the HAR gives a request Chromium dropped because the network changed under it.
NETWORK_CHANGED = "net::ERR_NETWORK_CHANGED"


class Refused(Exception):
    """The job is refused before the browser starts."""


class Origin(NamedTuple):
    scheme: str
    host: str
    address: str
    port: int

    def _same(self, url: str, scheme: str) -> bool:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return False
        if parts.scheme != scheme or parts.username is not None or parts.password is not None:
            return False
        if (parts.hostname or "") != self.host:
            return False
        return (port if port is not None else DEFAULT_PORT[self.scheme]) == self.port

    def allows(self, url: str) -> bool:
        """Whether a request to `url` goes to this origin: its scheme, name and port, and no user in the address."""
        return self._same(url, self.scheme)

    def url(self, path: str) -> str:
        port = "" if self.port == DEFAULT_PORT[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{self.host}{port}{path}"


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise Refused(message)


class Once(argparse.Action):
    """An argument given at most once: a second one refuses the job, so the step list has one way in."""

    def __call__(self, parser: Any, namespace: Any, values: Any, option_string: Any = None) -> None:
        if getattr(namespace, self.dest, None) is not None:
            raise Refused(f"{option_string} is given more than once")
        setattr(namespace, self.dest, values)


def _arguments(argv: list[str]) -> argparse.Namespace:
    # No abbreviation, so each argument has the one spelling the profile writes.
    parser = Parser(prog="browse.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--address", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--scheme", choices=sorted(DEFAULT_PORT), required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--steps", required=True, action=Once)
    return parser.parse_args(argv)


def job_of(argv: list[str]) -> tuple[Origin, int, list[dict[str, str]]]:
    """The approved origin, the timeout and the checked step list `argv` names, the steps from its one --steps word."""
    a = _arguments(argv)
    origin, timeout = _origin(a)
    return origin, timeout, read_steps(os.fsencode(a.steps))


def origin_of(argv: list[str]) -> tuple[Origin, int]:
    return _origin(_arguments(argv))


def _origin(a: argparse.Namespace) -> tuple[Origin, int]:
    try:
        address = str(ipaddress.ip_address(a.address))
    except ValueError:
        raise Refused(f"--address {a.address!r} is not an IP address") from None
    host = a.host.lower()
    if not HOST.fullmatch(host):
        raise Refused(f"--host {a.host!r} is not a host name")
    if not 1 <= a.port <= 65535:
        raise Refused(f"--port {a.port} is not 1 to 65535")
    if not MIN_TIMEOUT <= a.timeout <= MAX_TIMEOUT:
        raise Refused(f"--timeout {a.timeout} is not {MIN_TIMEOUT} to {MAX_TIMEOUT} seconds")
    return Origin(scheme=a.scheme, host=host, address=address, port=a.port), a.timeout


def _path_ok(path: Any) -> bool:
    return (isinstance(path, str) and 1 <= len(path) <= MAX_PATH and path.startswith("/") and not path.startswith("//")
            and "\\" not in path and all(0x21 <= ord(c) <= 0x7E for c in path))


def _name_ok(name: Any) -> bool:
    return (isinstance(name, str) and 1 <= len(name) <= MAX_NAME
            and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in name))


def _value_ok(value: Any) -> bool:
    return (isinstance(value, str) and 1 <= len(value) <= MAX_VALUE
            and not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value))


def read_steps(raw: bytes, workflow: bool = False) -> list[dict[str, str]]:
    """The checked step list `raw` holds; raises Refused naming the first thing wrong with it. A workflow list takes
    WORKFLOW_TYPES, starts with its one sign_in step and opens a page next; any other takes TYPES and starts with an
    open. A fill's value is held here to its length and to no control character: its other rules (no token's shape,
    no payment card's) are the harness's, which signs the value into the call (knight.profile.steps_refusal)."""
    types = WORKFLOW_TYPES if workflow else TYPES
    if len(raw) > MAX_INPUT:
        raise Refused(f"the step list is over {MAX_INPUT} bytes")
    try:
        steps = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("the step list is not JSON") from None
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise Refused(f"the step list must be a JSON array of 1 to {MAX_STEPS} steps")
    for n, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            raise Refused(f"step {n}: each step must be a JSON object")
        kind = step.get("type")
        if kind not in types:
            raise Refused(f"step {n}: type {kind!r} is not one of {', '.join(types)}")
        if kind == "open":
            if set(step) != {"type", "path"}:
                raise Refused(f"step {n}: an open step holds type and path and nothing else")
            if not _path_ok(step["path"]):
                raise Refused(f"step {n}: path must start with one / and hold printable ASCII only, at most {MAX_PATH} characters")
        elif kind == "click":
            if set(step) != {"type", "role", "name"}:
                raise Refused(f"step {n}: a click step holds type, role and name and nothing else")
            if not isinstance(step["role"], str) or step["role"] not in ROLES:
                raise Refused(f"step {n}: role {step['role']!r} is not one a click takes")
            if not _name_ok(step["name"]):
                raise Refused(f"step {n}: name must be 1 to {MAX_NAME} characters with no control character")
        elif kind == "fill":
            if set(step) != {"type", "role", "name", "value"}:
                raise Refused(f"step {n}: a fill step holds type, role, name and value and nothing else")
            if not isinstance(step["role"], str) or step["role"] not in FILL_ROLES:
                raise Refused(f"step {n}: role {step['role']!r} is not one a fill takes")
            if not _name_ok(step["name"]):
                raise Refused(f"step {n}: name must be 1 to {MAX_NAME} characters with no control character")
            if not _value_ok(step["value"]):
                raise Refused(f"step {n}: value must be 1 to {MAX_VALUE} characters with no control character")
        elif set(step) != {"type"}:
            raise Refused(f"step {n}: a {kind} step holds type and nothing else")
    if workflow:
        if steps[0]["type"] != "sign_in":
            raise Refused("the first step must be sign_in")
        if sum(s["type"] == "sign_in" for s in steps) > 1:
            raise Refused("the step list signs in more than once")
        if len(steps) < 2 or steps[1]["type"] != "open":
            raise Refused("the second step must be open")
    elif steps[0]["type"] != "open":
        raise Refused("the first step must be open")
    if sum(s["type"] == "open" for s in steps) > MAX_PAGES:
        raise Refused(f"the step list opens more than {MAX_PAGES} pages")
    if sum(s["type"] == "capture" for s in steps) > MAX_CAPTURES:
        raise Refused(f"the step list captures more than {MAX_CAPTURES} screenshots")
    return steps


def launch_args(origin: Origin) -> list[str]:
    """Chromium's command line switches beyond Playwright's own: the in-scope name resolves to the approved address,
    and every other name to nothing; every URL but the origin's own scheme, name and port goes to a proxy that never
    resolves, loopback included; no shared worker; no QUIC; WebRTC sends no UDP that does not go through a proxy; and
    no fetchLater, which sends its request after the page is gone (FETCH_LATER)."""
    address = f"[{origin.address}]" if ":" in origin.address else origin.address
    return [f"--host-resolver-rules=MAP {origin.host} {address}, MAP * ~NOTFOUND",
            f"--proxy-server={PROXY_RULES}", f"--proxy-bypass-list=<-loopback>;{origin.scheme}://{origin.host}:{origin.port}",
            "--disable-shared-workers", "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            FETCH_LATER]


def settled() -> bool:
    """Waits until the kernel tests no address of this container, so that none becomes valid while a page loads. False when
    one was still tested at the last look, and Chromium starts all the same. A list that cannot be read, or whose
    first line is out of shape, is not waited for."""
    for look in range(SETTLE_LOOKS):
        try:
            fields = [line.split() for line in ADDRESSES.read_text(encoding="ascii").splitlines()]
            if not any(int(f[4], 16) & (TENTATIVE | FAILED) == TENTATIVE for f in fields):
                return True
        except (OSError, ValueError, IndexError):
            return True
        if look < SETTLE_LOOKS - 1:
            time.sleep(SETTLE_PAUSE)
    return False


def launch(chromium: Any, origin: Origin) -> Any:
    """The one way this script starts Chromium: after the wait for the container's addresses (settled), headless, under
    Chromium's own sandbox, with launch_args."""
    settled()
    return chromium.launch(headless=True, chromium_sandbox=True, args=launch_args(origin))


def context_options(har: Path) -> dict[str, Any]:
    """A fresh context's options: nothing saved goes in, nothing is downloaded, no service worker, no permission."""
    return {"accept_downloads": False, "service_workers": "block", "permissions": [],
            # The lab's own certificate is not one a public authority signs; the approved address is held by the
            # resolver rules and the request handler, as containers/crawler/ holds it.
            # Embedded, so the HAR holds each request body the ledger is matched on. Every body Playwright embeds,
            # request and response, is taken out before the HAR is written (_omit).
            "ignore_https_errors": True, "record_har_path": str(har), "record_har_content": "embed",
            "record_har_mode": "full"}


def digest(data: bytes) -> dict[str, Any]:
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


class Job:
    """One run of the steps on one page, with the counts of what was refused."""

    def __init__(self, origin: Origin, deadline: float) -> None:
        self.origin = origin
        self.deadline = deadline
        self.requests = 0
        self.refused = {"request": 0, "download": 0, "file_chooser": 0, "page": 0, "socket": 0}
        self.page: Any = None
        self.shots: list[bytes] = []
        self.refusal: str | None = None
        self.targets: dict[str, int] = {}
        # Every request any target made that the browser continued, as its own interceptor saw it: (method, SHA-256
        # of the URL, SHA-256 of the body), and the URL's first characters for the summary. A request it failed, off
        # the origin or past MAX_REQUESTS, never left, and is only counted.
        self.ledger: list[tuple[str, str, str, str]] = []
        self.ledger_count = 0
        self.unrecorded: list[list[str]] = []
        # Whether any open step's navigation got a response from the target (response, run), and whether an open
        # step's goto is running now.
        self.reached = False
        self.opening = False
        # The requests with no end yet, in the order they began, by the identity of Playwright's one object for each.
        self.waiting: dict[int, Any] = {}
        # How many requests began in all, and how many had no end when the last wait was over.
        self.begun = 0
        self.still_open = 0

    def route(self, route: Any) -> None:
        self.requests += 1
        if self.requests > MAX_REQUESTS or not self.origin.allows(route.request.url):
            self.refused["request"] += 1
            route.abort("blockedbyclient")
        else:
            route.continue_()

    def refuse(self, why: str) -> None:
        """Refuses the capture with the reason `why`; the first reason given is the one the summary names."""
        if self.refusal is None:
            self.refusal = why

    def target(self, params: Any) -> None:
        """A target the browser made (Target.targetCreated): any kind outside TARGETS refuses the capture."""
        kind = (params.get("targetInfo") or {}).get("type")
        kind = kind if isinstance(kind, str) and re.fullmatch(r"[a-z_]{1,32}", kind) else "unknown"
        self.targets[kind] = self.targets.get(kind, 0) + 1
        if kind not in TARGETS:
            self.refuse(f"target_{kind}")

    def paused(self, session: Any, params: Any) -> None:
        """A request of any target, paused at the browser (Fetch.requestPaused): counted toward MAX_REQUESTS for the
        whole job, failed unless it goes to the origin, and kept in the ledger when the browser continues it."""
        request = params.get("request") or {}
        method, url = str(request.get("method", "")), str(request.get("url", ""))
        self.ledger_count += 1
        if self.ledger_count > MAX_REQUESTS or not self.origin.allows(url):
            session.send("Fetch.failRequest", {"requestId": params["requestId"], "errorReason": "BlockedByClient"})
        else:
            self.ledger.append((method, _key(url), _sent(request), url[:200]))
            session.send("Fetch.continueRequest", {"requestId": params["requestId"]})

    def watch(self, browser: Any) -> None:
        """The browser-level DevTools session, opened before the context: target discovery and the request ledger."""
        session = browser.new_browser_cdp_session()
        session.on("Target.targetCreated", self.target)
        session.send("Target.setDiscoverTargets", {"discover": True})
        session.on("Fetch.requestPaused", lambda params: self.paused(session, params))
        session.send("Fetch.enable", {"patterns": [{"urlPattern": "*"}]})

    def checked(self, data: dict[str, Any]) -> bool:
        """Reads the HAR before it is written. A ws or wss entry the browser could not connect (status -1 or 0) is a
        recorded socket attempt: counted in refused.socket and dropped, so the parser never sees one. Any other socket
        entry refuses the capture as socket_connected. The ledger and the HAR are compared by count: each time the
        ledger holds a (method, URL, body) beyond the times the HAR holds it is an unrecorded request, and any refuses
        the capture as request_unrecorded. A body a page sends after it is gone, by sendBeacon or a keepalive fetch,
        to a URL the HAR already holds, is one more of that key in the ledger and none in the HAR. A HAR entry the
        browser failed as blocked (BLOCKED) never left and credits nothing, and neither does one whose body the HAR
        does not hold as text. Returns whether any entry was dropped."""
        entries = data["log"]["entries"]
        kept = []
        for entry in entries:
            if urlsplit(entry["request"]["url"]).scheme in SOCKET_SCHEMES:
                self.refused["socket"] += 1
                if entry["response"]["status"] not in (-1, 0):
                    self.refuse("socket_connected")
            else:
                kept.append(entry)
        recorded: Counter[tuple[str, str, str]] = Counter()
        for e in kept:
            body = _recorded(e["request"])
            if body is not None and not str((e.get("response") or {}).get("_failureText") or "").startswith(BLOCKED):
                recorded[(e["request"]["method"], _key(e["request"]["url"]), body)] += 1
        seen: Counter[tuple[str, str, str]] = Counter()
        self.unrecorded = []
        for method, key, body, shown in self.ledger:
            seen[(method, key, body)] += 1
            if seen[(method, key, body)] > recorded[(method, key, body)]:
                self.unrecorded.append([method, shown])
        if self.unrecorded:
            self.refuse("request_unrecorded")
        data["log"]["entries"] = kept
        return len(kept) != len(entries)

    def response(self, response: Any) -> None:
        """A response the page saw. One to the navigation of the page's main frame, from the origin, while an open
        step's goto runs, is a reply from the target: a 404, a 500 and a redirect are, and a subresource's or a child
        frame's response is not. Each hop of a redirect is a response of its own, so a redirect the target sent off
        the origin still counts, though the browser fails the hop it points to."""
        if self.reached or not self.opening:
            return
        try:
            if (response.frame is self.page.main_frame and response.request.is_navigation_request()
                    and self.origin.allows(response.url)):
                self.reached = True
        except Exception:  # a response whose frame is gone: not a reply this job can count
            pass

    def began(self, request: Any) -> None:
        self.waiting[id(request)] = request
        self.begun += 1

    def ended(self, request: Any) -> None:
        self.waiting.pop(id(request), None)

    def await_answers(self, before: dict[int, Any]) -> None:
        """Waits until every request but those of `before` has its answer or its failure and none has begun for QUIET_LOOKS
        looks: ANSWER_SECONDS at most, and never past the deadline. A redirect's next hop is a request of its own. A page
        that is gone is waited for no longer, and that fails no step."""
        end, quiet = min(clock() + ANSWER_SECONDS, self.deadline), 0
        while quiet < QUIET_LOOKS and clock() < end:
            begun = self.begun
            try:
                self.page.wait_for_timeout(ANSWER_LOOK_MS)
            except Exception:
                break
            still = any(before.get(key) is not request for key, request in self.waiting.items())
            quiet = 0 if still or self.begun != begun else quiet + 1

    def download(self, download: Any) -> None:
        self.refused["download"] += 1
        download.cancel()

    def file_chooser(self, chooser: Any) -> None:
        # Handled, so no chooser opens, and no file is ever set.
        self.refused["file_chooser"] += 1

    def popup(self, page: Any) -> None:
        if page is not self.page:
            self.refused["page"] += 1
            page.close()

    def wire(self, context: Any) -> None:
        context.set_default_timeout(STEP_SECONDS * 1000)
        context.route("**/*", self.route)
        context.on("request", self.began)
        context.on("requestfinished", self.ended)
        context.on("requestfailed", self.ended)
        self.page = context.new_page()
        context.on("page", self.popup)
        self.page.on("response", self.response)
        self.page.on("download", self.download)
        self.page.on("filechooser", self.file_chooser)
        self.page.on("dialog", lambda dialog: dialog.dismiss())

    def run(self, steps: list[dict[str, str]]) -> dict[str, Any]:
        summary: dict[str, Any] = {"steps": len(steps), "steps_run": 0, "stopped": None, "failed_step": None}
        for n, step in enumerate(steps, 1):
            ms = int(min(STEP_SECONDS, self.deadline - clock()) * 1000)
            if ms < 1000:
                summary["stopped"] = "deadline"
                break
            try:
                if step["type"] == "open":
                    url = self.origin.url(step["path"])
                    if not self.origin.allows(url):
                        raise Refused("the path leaves the origin")
                    # What goto returns is the navigation's own response; None, or an error before any response,
                    # is a navigation the target never answered, unless response saw a reply to it on the way.
                    self.opening = True
                    try:
                        answer = self.page.goto(url, timeout=ms, wait_until="load")
                    finally:
                        self.opening = False
                    if answer is not None:
                        self.reached = True
                elif step["type"] == "click":
                    before = dict(self.waiting)
                    self.page.get_by_role(step["role"], name=step["name"], exact=True).click(timeout=ms)
                    self.await_answers(before)
                else:
                    self.shots.append(self.page.screenshot(timeout=ms, type="png"))
            except Exception as exc:  # a step that fails ends the job, which still reports what it has
                summary["failed_step"] = {"step": n, "error": type(exc).__name__}
                break
            summary["steps_run"] += 1
        # A target that never answered an open step has had its whole wait there.
        if self.reached:
            self.await_answers({})
        self.still_open = len(self.waiting)
        return summary


def _key(url: str) -> str:
    """A request URL as the ledger and the HAR are matched on: its SHA-256, with any fragment left out, since a
    fragment never leaves the browser."""
    return hashlib.sha256(url.split("#", 1)[0].encode("utf-8", "surrogatepass")).hexdigest()


# The failure text the HAR gives a request the browser failed as blocked: browse.py's own failRequest and route abort.
# Such a request never left the browser.
BLOCKED = "net::ERR_BLOCKED_BY_CLIENT"
EMPTY = hashlib.sha256(b"").hexdigest()
# The body key of a request whose body the browser does not hand over whole. It is no SHA-256, so it matches no HAR
# entry, and the request refuses the capture unless it is never sent.
UNREAD = "unread"


def _sent(request: dict[str, Any]) -> str:
    """The SHA-256 of the body the browser sends with a paused request: its postDataEntries, each base64, joined. No
    body is the empty one. A body the browser says it has and does not give in full is UNREAD."""
    if not request.get("hasPostData"):
        return EMPTY
    entries = request.get("postDataEntries")
    if not isinstance(entries, list) or not entries:
        return UNREAD
    parts = []
    for entry in entries:
        part = entry.get("bytes") if isinstance(entry, dict) else None
        if not isinstance(part, str):
            return UNREAD
        try:
            parts.append(base64.b64decode(part, validate=True))
        except (binascii.Error, ValueError):
            return UNREAD
    return hashlib.sha256(b"".join(parts)).hexdigest()


def _recorded(request: dict[str, Any]) -> str | None:
    """The SHA-256 of the body a HAR entry records, its postData text in UTF-8. No postData is the empty body, and a
    postData with no text is None, which credits nothing. Playwright writes an empty text for a body it records as
    application/octet-stream and a lossy one for bytes that are not UTF-8, so neither matches the bytes sent."""
    post = request.get("postData")
    if post is None:
        return EMPTY
    text = post.get("text") if isinstance(post, dict) else None
    if not isinstance(text, str):
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _dropped(data: dict[str, Any]) -> int:
    """How many requests of the capture Chromium dropped because the network changed under it. Most never left; one already
    on its way may have arrived, so an entry with no reply says nothing of the target."""
    return sum(1 for e in data["log"]["entries"] if (e.get("response") or {}).get("_failureText") == NETWORK_CHANGED)


# The key of the HAR's log that says how far the job got (_told), in the capture itself, since Knight reads a tool's
# standard output and keeps its standard error unread. The parser takes it as the capture's summary.
TOLD = "_knight"


def _told(summary: dict[str, Any]) -> dict[str, Any]:
    """How far the job got, in numbers and one fixed word: the steps asked for, the steps run whole, why the next one did
    not run whole (`timeout`, `error` or `deadline`, or None when all did), the requests still open at the end, and those
    Chromium dropped because the network changed under it."""
    failed = summary["failed_step"]
    why = summary["stopped"] if failed is None else "timeout" if failed["error"] == "TimeoutError" else "error"
    return {"steps": summary["steps"], "steps_run": summary["steps_run"], "why": why, "pending": summary["pending"],
            "network_changed": summary["network_changed"]}


def _pending(data: dict[str, Any], still_open: int) -> int:
    """How many requests of the capture were still open when it ended: no answer, and no failure the browser names, or
    `still_open`, the job's own count, when that is more. The capture gives a reply its status when its head comes, so one
    whose body never ended reads as answered there. What this says is that no whole answer had come yet, never that the target
    gave none."""
    replies = [e.get("response") or {} for e in data["log"]["entries"]]
    unanswered = sum(1 for r in replies if r.get("status", -1) == -1 and "_failureText" not in r)
    return min(max(unanswered, still_open), len(replies) - _dropped(data))


def _omit(data: dict[str, Any]) -> None:
    """Takes every body out of the HAR before it is written, after the compare: each response content's text and
    encoding, any socket message an entry kept, and each request body (_bodies)."""
    for entry in data["log"]["entries"]:
        entry.pop("_webSocketMessages", None)
        response = entry.get("response")
        if isinstance(response, dict) and "content" in response:
            # A content of any shape but a mapping is written as an empty one, so no body goes out in a form this
            # does not know.
            if not isinstance(response["content"], dict):
                response["content"] = {}
            response["content"].pop("text", None)
            response["content"].pop("encoding", None)
    _bodies(data)


def _bodies(data: dict[str, Any]) -> None:
    """Replaces each request's postData with its media type and, as fields of their own, the SHA-256 and the UTF-8
    length of the body text in the HAR (_sha256 and _size), the same bytes the compare hashed (_recorded). For a body
    Playwright could not render as text, on an entry that was blocked or aborted, that text can differ from the bytes
    Chromium sent (LIMITATIONS.md). The text, the params and every other key go, so no part of a body the page sent is
    written. A postData with no text keeps a null hash and length, a postData of any shape but a mapping is written as
    an empty one, and a media type over MAX_MIME characters is dropped. The parser reads neither field, so its record
    of a request body is null."""
    for entry in data["log"]["entries"]:
        request = entry.get("request")
        if not isinstance(request, dict) or "postData" not in request:
            continue
        post = request["postData"]
        if not isinstance(post, dict):
            request["postData"] = {}
            continue
        text = post.get("text")
        body = text.encode("utf-8", "surrogatepass") if isinstance(text, str) else None
        mime = post.get("mimeType")
        kept: dict[str, Any] = {"mimeType": mime} if isinstance(mime, str) and len(mime) <= MAX_MIME else {}
        kept["_sha256"] = hashlib.sha256(body).hexdigest() if body is not None else None
        kept["_size"] = len(body) if body is not None else None
        request["postData"] = kept


def _full(exc: BaseException) -> bool:
    """Whether `exc` is the container's temporary folder out of room, as Python or Playwright's driver says it."""
    return (isinstance(exc, OSError) and exc.errno == errno.ENOSPC) or "ENOSPC" in str(exc)


def overrun(job: Job, err: Any) -> None:
    """The watchdog: the job passed its timeout less WATCHDOG_MARGIN. It writes the overrun summary and ends the
    process at once, whatever Playwright's dispatcher is doing. browse.py is the container's first process, so its
    exit ends Chromium with the container."""
    print(json.dumps({"summary": {"stopped": "overrun", "refused": job.refused, "refusal": "deadline_overrun"}}),
          file=err, flush=True)
    os._exit(REFUSED)


def browse(origin: Origin, timeout: int, steps: list[dict[str, str]], out: Any, err: Any) -> int:
    job = Job(origin, clock() + timeout - DEADLINE_MARGIN)
    watchdog = threading.Timer(timeout - WATCHDOG_MARGIN, overrun, args=(job, err))
    watchdog.daemon = True
    watchdog.start()
    try:
        return _browse(job, steps, out, err)
    finally:
        watchdog.cancel()


def _browse(job: Job, steps: list[dict[str, str]], out: Any, err: Any) -> int:
    from playwright.sync_api import sync_playwright

    origin = job.origin
    with tempfile.TemporaryDirectory(prefix="browse-") as folder:
        har, trace = Path(folder) / "browse.har", Path(folder) / "trace.zip"
        with sync_playwright() as playwright:
            try:
                browser = launch(playwright.chromium, origin)
            except Exception as exc:
                print(json.dumps({"failed": "the browser did not start", "error": type(exc).__name__}), file=err)
                return 3
            # A page can fill the container's temporary folder, and then the trace or the HAR does not fit. That
            # refuses the capture as tmp_full, with the summary, and any other error runs out as before.
            full = False
            try:
                job.watch(browser)
                context = browser.new_context(**context_options(har))
                context.tracing.start(screenshots=True, snapshots=True)
                job.wire(context)
                summary = job.run(steps)
                for close in (lambda: context.tracing.stop(path=str(trace)), context.close):
                    try:
                        close()
                    except Exception as exc:
                        if not _full(exc):
                            raise
                        full = True
            finally:
                try:
                    browser.close()
                except Exception as exc:
                    if not _full(exc):
                        raise
                    full = True
        for shot in job.shots:
            print(json.dumps(digest(shot)), file=err)
        text: str | None = None
        if full:
            job.refuse("tmp_full")
        else:
            print(json.dumps(digest(trace.read_bytes())), file=err)
            # A HAR over MAX_HAR is still read and checked against the ledger, so a request it does not hold is named
            # as in any other capture, and then it refuses the capture as har_over_max. The file is bounded by the
            # container's temporary folder, and the browser is closed by now. MAX_HAR is the size of the HAR as it
            # would be written, with every body out.
            data = json.loads(har.read_bytes().decode("utf-8"))
            job.checked(data)
            summary["network_changed"] = _dropped(data)
            summary["pending"] = _pending(data, job.still_open)
            _omit(data)
            data["log"][TOLD] = _told(summary)
            text = json.dumps(data)
            if len(text.encode()) > MAX_HAR:
                summary["har"] = f"over {MAX_HAR} bytes, not written"
                job.refuse("har_over_max")
        # Given last, so every other reason wins over it and keeps its own exit with no HAR.
        if not job.reached:
            job.refuse("target_unreached")
        code = 0
        summary["refused"] = job.refused
        summary["targets"] = job.targets
        summary["ledger"] = {"requests": job.ledger_count, "unrecorded": None if full else len(job.unrecorded),
                             "first": job.unrecorded[:3]}
        if job.refusal is not None:
            summary["refusal"] = job.refusal
            # target_unreached keeps its HAR as the evidence of the failed navigation: it was read, checked against
            # the ledger, stripped and held under MAX_HAR as any capture is. Every other refusal writes none.
            code, text = REFUSED, text if job.refusal == "target_unreached" else None
        if text is not None:
            out.write(text)
            out.flush()
        print(json.dumps({"summary": summary}), file=err)
    return code


def main(argv: list[str] | None = None) -> int:
    try:
        origin, timeout, steps = job_of(sys.argv[1:] if argv is None else argv)
    except Refused as exc:
        print(json.dumps({"refused": str(exc)}), file=sys.stderr)
        return 2
    return browse(origin, timeout, steps, sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
