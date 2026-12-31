"""The part of containers/browser/browse.py the signed-in workflow browser stands on: its origin and step list checks, its launch
switches, and its Job, which holds the request ledger, the target tripwire, the request cap and the compare with the
HTTP Archive (HAR).

Each statement below the imports is containers/browser/browse.py's, word for word, and tests/test_browser_signin.py fails when one
differs. Change it there first, then here. This image takes a copy, not the file, because containers/browser/browse.py turns
certificate checks off for its https targets, and no file of a folder whose tool carries a credential may do that
(scripts/check_repo.py check_tool_trust). So its context options and its one-value argument are not copied: workflow.py
has its own. Where the text says browse.py is the container's first process, here that is workflow.py.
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
