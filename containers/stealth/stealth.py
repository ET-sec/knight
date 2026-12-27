#!/usr/bin/python3 -I
"""Knight's disguised browser crawl, run inside the stealth image beside the browse profile's browse.py.

It opens the paths the operator typed on one origin, in order, in one headless Chromium driven through patchright, a
Playwright driver built to show fewer of an automated browser's signs, and writes one stealth_crawl_v1 line per path
and a summary (src/knight/parse.py). It follows no link, clicks nothing, types nothing and runs no script of Knight's in
the page. A page cannot make the browser open another path of the site: a load of a page at a path
other than the open page's own, by a redirect, a meta refresh, a page's script, a frame or a popup, and any redirect
hop to another path, is failed at the browser before it is sent and counted on the open page's line
(`untyped_refused`). A prefetch is refused and counted the same way: Chromium names a prefetch Fetch, and nothing
else so. What a page asks for beside itself, an image or a script's own request (which Chromium names XHR), still
leaves, and its address is the site's choice. A request of a kind outside PASSED, or of none, is failed before it is
sent too, and counted on the summary this prints on stderr (`kind_refused`). The catalog marks its profile disguised, so the gate runs it only on a
signature typed for that one call, never from a plan or a plan batch (policy/gate.rego, disguised_call).

It shares browse.py's walls, loaded from the file beside it, as containers/browser/apimap.py does: Chromium's own sandbox on by
name, the one-origin resolver rule, the target tripwire, the request cap, the watchdog and a fresh context that keeps
nothing. Every http URL goes to the recording relay beside the browser and every other scheme to browse.py's dead
proxy, so nothing goes direct (launch_args). An https origin is refused before the browser starts: the relay takes
http alone.

What it adds:
- The disguise, with no script in the page. browserforge, seeded by --seed, picks a desktop Chrome's user agent and
  client hints, screen, language and platform on the Python side alone (_browserforge_values); the user agent's Chrome
  version is set to the browser's own. They are set through the context's options and DevTools'
  Emulation.setUserAgentOverride on the page's own session. browserforge's injector, which writes a script into the
  page, is never imported, and no init script is ever added. What patchright itself does to a page is the package's.
- The read-back. Before the first page, every Chromium process under this one is read from /proc, and the job is
  refused when its command line turns the sandbox off, names a profile folder outside the job's temporary folder, loads
  an extension or opens a remote debugging port (read_back).
- The pacer. The browser-level pause handler that browse.py uses as its ledger continues no request to the origin
  sooner than one interval after the one before, at --rate requests a second, the call's share of the signed scope's
  rate: pages, scripts, images, API calls and a worker's fetches alike. A request whose turn would come past the job's
  deadline is failed, and the job stops as rate_deadline.

Input: --address, --host, --port, --scheme and --timeout as browse.py takes them, --rate, --seed (64 lower-case
hexadecimal digits) and --pages, one JSON array of 1 to MAX_PAGES distinct paths of the origin. stdin is never read.
Output: the lines on stdout; one summary line on stderr. A refused job prints nothing on stdout and exits 4; so does a
run in which no page opened (target_unreached), which still prints its lines. The title is read from the browser,
never from the page's own thread. A page the crawl cannot leave (its script holds its thread, its tab crashed or
closed itself, it never stands still, or the browser's driver gave no answer about it) gives up its tab: its line is
marked `held`, and when a path follows, a fresh page is opened for it. When no fresh page can be made, the crawl stops as page_held and
opens no more paths.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import random
import re
import shutil
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit


def _load_browse() -> Any:
    """browse.py: in the image, the file beside this one, which the build stages from containers/browser/ (images.STAGED); in the
    repository, containers/browser/browse.py. The image runs under python3 -I, so the one module this shares is loaded by its
    path and by nothing else."""
    here = Path(__file__).resolve().parent
    for path in (here / "browse.py", here.parent / "browser" / "browse.py"):
        if path.is_file():
            spec = importlib.util.spec_from_file_location("knight_browse", path)
            if spec is None or spec.loader is None:
                break
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ImportError("browse.py is neither beside stealth.py nor in browser/")


browse = _load_browse()

# parse.STEALTH_MAX_PAGES and parse.MAX_FIELD.
MAX_PAGES = 64
MAX_PAGE_PATH = 256
# The highest --rate a signed scope can give (run.SCOPE_RATE_MAX).
MAX_RATE = 10000
SEED = re.compile(r"[0-9a-f]{64}")
# Seconds a page may go on making requests after its load event before the next page opens.
SETTLE_SECONDS = 5
# Seconds the crawl waits for the browser's driver past the time it gave the driver itself, and for a call that takes no
# time of its own (Crawl.limited). When the relay's answer to a silent page came just as the page's own time ran out, it
# interrupted the way out to about:blank, and the close of the tab given up for it, which takes no time, never returned:
# the watchdog ended the job with every page lost.
ANSWER_SECONDS = 10
# The relay beside the browser, as containers/browser/apimap.py names it (relaycall.PORT).
RELAY = "127.0.0.1:3128"
PROXY_RULES = f"http={RELAY};socks={browse.PROXY_RULES}"
# patchright 1.64.4's own --disable-features list, in its order (chromiumSwitches in the wheel containers/stealth/requirements.txt
# pins). patchright puts a launch's switches after its own and Chromium keeps a switch's last value, so the one list
# here carries patchright's whole, or its names would be turned back on.
PATCHRIGHT_DISABLED = (
    "AvoidUnnecessaryBeforeUnloadCheckSync", "DestroyProfileOnBrowserClose", "DialMediaRouteProvider",
    "GlobalMediaControls", "HttpsUpgrades", "LensOverlay", "PaintHolding", "ThirdPartyStoragePartitioning",
    "BlockOriginHeaderModificationOnRedirect", "AvoidCorsURLLoaderRestartOnRedirect", "Translate", "AutoDeElevate",
    "OptimizationHints", "NetworkTimeServiceQuerying", "AimEnabled", "msForceBrowserSignIn",
    "msEdgeUpdateLaunchServicesPreferredVersion",
)
# The HTTPS-First features of the image's chrome-headless-shell, as containers/browser/apimap.py turns them off.
# No switch turns the browser's speculative loads off: at Chromium 156.0.8078.4, the revision
# patchright pins, speculation rules ship with no feature flag, and SpeculationRulesPrefetchFuture,
# SpeculationRulesPrefetchProxy, Prerender2 and NoStatePrefetch are no BASE_FEATURE in third_party/blink/common/
# features.cc, content/public/common/content_features.cc or chrome/common/chrome_features.cc at that tag, so naming
# them would be a no-op that reads as a wall. The relay's count is the wall (run.stealth_relay_check), and LIMITATIONS
# says so.
HTTPS_FIRST = ("HttpsFirstBalancedModeAutoEnable", "HttpsFirstBalancedModeAutoEnableDesktop",
               "HttpsFirstModeV2ForTypicallySecureUsers")
# patchright turns AutomationControlled off with --disable-blink-features and browse.py turns fetchLater off with the
# same switch; Chromium keeps its last value, so both go in one, or navigator.webdriver would be true again.
BLINK_DISABLED = ("AutomationControlled", "FetchLaterAPI")
# What the read-back refuses on a Chromium command line, each by its own word (read_back).
# Chromium takes a switch after one dash or two, so each pattern takes both.
# Each switch that takes a layer of Chromium's sandbox off is refused, the namespace and seccomp filter layers
# included.
SANDBOX_OFF = re.compile(r"--?(?:no-sandbox|disable-setuid-sandbox|disable-namespace-sandbox|disable-seccomp-filter-sandbox)(?:=|$)")
EXTENSION = re.compile(r"--?(?:load-extension|disable-extensions-except)(?:=|$)")
DEBUG_PORT = re.compile(r"--?remote-debugging-(?:port|address)(?:=|$)")
PROFILE = re.compile(r"--?user-data-dir=(.*)", re.S)
CHILD = re.compile(r"--?type=")
# Switches that move or drop the proxy rule launch_args sets, which HELD cannot see, since launch_args gives none of
# them: any of them, on any line, after one dash or two.
PROXY_OTHER = re.compile(r"--?(?:no-proxy-server|proxy-pac-url|proxy-auto-detect|host-rules)(?:=|$)")
# The switches launch_args rewrites, whose last value on the browser's own line Chromium keeps: each must be the value
# launch_args gave.
HELD = ("--proxy-server=", "--proxy-bypass-list=", "--host-resolver-rules=", "--disable-blink-features=",
        "--disable-features=")
PROC = Path("/proc")
# The time zones a fingerprint takes, one picked by the seed: browserforge picks none.
TIMEZONES = ("America/New_York", "America/Chicago", "America/Los_Angeles", "Europe/London", "Europe/Berlin")
STOPPED = "rate_deadline"
# The job's other two stop words, each recorded so a page left unopened never reads as a
# page that got no response: the read-only wall answered a navigation itself (a request that carried a cookie or a body,
# which the relay refuses; the jar is cleared before each request, so only a cookie that rode
# past the clear or a body reaches the wall), or the job reached browse.MAX_REQUESTS.
RELAY_REFUSED = "relay_refused"
REQUEST_CAP = "request_cap"
# A page the crawl could not leave gave up its tab and no fresh page could be made, wired and disguised
# in its place, so no path opens after it. The crawl writes every later path as never opened.
PAGE_HELD = "page_held"
sleep = time.sleep
# The kinds of request (DevTools'
# Network.ResourceType, as Chromium 156 names them in network_handler.cc ResourceTypeToString) the crawl lets leave. Any
# other kind, and a request that names none, is failed before it is sent. A script's fetch, an XMLHttpRequest and an
# event stream come as XHR. Other is listed: a worker's main script, a JSON module, a favicon, a web manifest and a file
# of speculation rules come as Other, so a page that needs a worker still draws, and a favicon leaves as in any
# visitor's browser. Ping stays: a beacon is a POST the relay's read-only wall refuses and the page's line counts
# (refused_requests), as LIMITATIONS says. TextTrack, EventSource and Manifest are DevTools' words this build may not
# use, and each is a GET a page asks for. Left out, each for its reason: Fetch and Prefetch, a prefetch, which
# goes_untyped refuses and counts as a page load to another path; WebSocket, since every ws URL is off the http origin
# and the read-only relay sends no upgrade; SignedExchange, another origin's page carried on this one;
# CSPViolationReport and Preflight, a POST and an `OPTIONS` request the read-only relay refuses and no page of the site needs.
PASSED = frozenset({"Document", "Stylesheet", "Image", "Media", "Font", "Script", "TextTrack", "XHR", "EventSource",
                    "Manifest", "Ping", "Other"})
# DevTools' word for a prefetch in Chromium 156 (request_conversion.cc makes it kPrefetch, which ResourceTypeToString
# writes as Fetch), and nothing else comes as it.
PREFETCH = frozenset({"Fetch", "Prefetch"})
# The characters is_typed reads out of an escape, as containers/crawler/crawl.py's requote does: letters, digits and -._~ alone, so
# an escaped / ? # & = ; or + stays another address than the character.
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
# The characters a browser may escape on its own as it sends a typed path, none of which splits a path or a query: each
# is read as its escape on both sides, so a typed path that holds one still matches the request the browser made of it.
BROWSER_ESCAPES = frozenset("\"'<>`{}|^")
HEX = frozenset("0123456789abcdefABCDEF")


class Refused(Exception):
    """The job is refused, in fixed words, before or as the browser starts."""


# --- input ---------------------------------------------------------------------------------------------------------


class Unanswered(Exception):
    """A call of the browser's driver that gave no answer in the time the crawl waits for it (Crawl.limited)."""


def _current() -> Any:
    """The greenlet that runs now: patchright's sync calls wait in it."""
    import greenlet

    return greenlet.getcurrent()


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = browse.Parser(prog="stealth.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--address", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--scheme", choices=sorted(browse.DEFAULT_PORT), required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--seed", required=True, action=browse.Once)
    parser.add_argument("--pages", required=True, action=browse.Once)
    return parser.parse_args(argv)


def dot_part(path: str) -> bool:
    """Whether a typed path's path part (before the first ? or # as written) holds a `.` or `..` segment, as written or
    under up to three rounds of percent-decoding of that part alone: a browser or a server may take
    such parts out, so the page opened would not be the one
    signed. profile.dot_part is the same rule, held to this one by tests/test_stealth_route.py."""
    # The path part is cut at the first ? or # once, as written, and only that part is decoded: a %3F or %23 the
    # decoding makes is part of the path a browser asks for, never a query.
    seen = re.split(r"[?#]", path, maxsplit=1)[0]
    for _ in range(4):
        if any(part in (".", "..") for part in seen.split("/")):
            return True
        decoded = unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True


def read_pages(raw: str) -> list[str]:
    """The checked page list --pages holds; raises browse.Refused naming the first thing wrong with it."""
    try:
        pages = json.loads(raw)
    except ValueError:
        raise browse.Refused("the page list is not JSON") from None
    if not isinstance(pages, list) or not 1 <= len(pages) <= MAX_PAGES:
        raise browse.Refused(f"the page list must be a JSON array of 1 to {MAX_PAGES} paths")
    for n, path in enumerate(pages, 1):
        if not browse._path_ok(path) or len(path) > MAX_PAGE_PATH:
            raise browse.Refused(f"page {n}: a path starts with one / and holds printable ASCII only, at most "
                                 f"{MAX_PAGE_PATH} characters")
        if dot_part(path):
            raise browse.Refused(f"page {n}: a path holds a . or .. part, which a browser or a server may take out")
    if len(set(pages)) != len(pages):
        raise browse.Refused("the page list names a path twice")
    return pages


def job_of(argv: list[str]) -> tuple[Any, int, int, int, list[str]]:
    """The approved origin, the timeout, the rate, the seed and the page list `argv` names."""
    a = _arguments(argv)
    origin, timeout = browse._origin(a)
    if origin.scheme != "http":
        raise browse.Refused("an https origin waits for the recording relay's TLS; the relay takes http alone")
    if not 1 <= a.rate <= MAX_RATE:
        raise browse.Refused(f"--rate {a.rate} is not 1 to {MAX_RATE} requests a second")
    if not SEED.fullmatch(a.seed):
        raise browse.Refused("--seed is not 64 lower-case hexadecimal digits")
    return origin, timeout, a.rate, int(a.seed, 16), read_pages(a.pages)


# --- the launch and the read-back ----------------------------------------------------------------------------------


def launch_args(origin: Any) -> list[str]:
    """browse.py's switches with the relay's rules in place of its own, as containers/browser/apimap.py rewrites them: every http
    URL to the relay, every other scheme to the dead proxy, and <-loopback> the bypass list's one entry, so nothing
    goes direct; the resolver rule's catch-all leaves out the relay's own address. Then one --disable-features list
    and one --disable-blink-features list. A base list without exactly one of each switch rewritten here is refused,
    so the launch fails rather than run with no proxy rule."""
    host = RELAY.rpartition(":")[0]
    blink = browse.FETCH_LATER
    mine = {"--proxy-server=": lambda arg: f"--proxy-server={PROXY_RULES}",
            "--proxy-bypass-list=": lambda arg: "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=": lambda arg: f"{arg}, EXCLUDE {host}"}
    base = browse.launch_args(origin)
    if sorted(p for arg in base for p in mine if arg.startswith(p)) != sorted(mine) or base.count(blink) != 1:
        raise RuntimeError("browse.py's launch switches do not hold one proxy rule, one bypass list, one resolver rule "
                           "and its blink switch")
    out = [next((mine[p](arg) for p in mine if arg.startswith(p)), arg) for arg in base if arg != blink]
    return [*out, "--disable-features=" + ",".join((*PATCHRIGHT_DISABLED, *HTTPS_FIRST)),
            "--disable-blink-features=" + ",".join(BLINK_DISABLED)]


def launch(chromium: Any, origin: Any) -> Any:
    """The one way this starts Chromium: after the wait for the container's addresses (browse.settled), headless with no
    channel, which is the image's chrome-headless-shell, under Chromium's own sandbox by name, with launch_args."""
    browse.settled()
    return chromium.launch(headless=True, chromium_sandbox=True, args=launch_args(origin))


def _children(root: int) -> set[int]:
    """Every process under `root`, read from PROC's stat files."""
    parents: dict[int, int] = {}
    for entry in PROC.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        # The name in parentheses can hold spaces and parentheses; the fields after its last ")" are fixed.
        fields = stat[stat.rfind(")") + 2:].split()
        if len(fields) > 1 and fields[1].isdigit():
            parents[int(entry.name)] = int(fields[1])
    found: set[int] = set()
    grew = True
    while grew:
        grew = False
        for pid, parent in parents.items():
            if pid not in found and (parent == root or parent in found):
                found.add(pid)
                grew = True
    return found


def _args(raw: bytes) -> list[str]:
    """A /proc cmdline as its words. Chromium rewrites a zygote child's title as one space-joined string with no NUL
    between its words (set_process_title_linux), so a line with no NUL inside it, its trailing NULs taken off, is split
    on spaces; any other line is split on NUL alone, so a word that holds a space stays one word."""
    body = raw.rstrip(b"\0")
    parts = body.split(b"\0") if b"\0" in body else body.split(b" ")
    return [a.decode("utf-8", "replace") for a in parts if a]


def _last(args: list[str], prefix: str) -> str | None:
    """The value Chromium keeps of a switch: its last one, after one dash or two."""
    found = None
    for arg in args:
        for spelling in (prefix, prefix[1:]):
            if arg.startswith(spelling):
                found = arg[len(spelling):]
    return found


def read_back(job_tmp: str, root: int | None = None, wanted: list[str] | None = None) -> list[str]:
    """The command lines of every Chromium process under this one, read from PROC, checked before the first page and
    again after the last one, while the page's renderers still run.

    Refused, each in its own fixed words: a switch that turns the sandbox off, a profile folder outside `job_tmp`, an
    extension loaded, a remote debugging port, each after one dash or two (A3); on the browser's own line, the one with
    no --type= switch, a line with no profile folder at all (profile_missing, A2) and, when `wanted` names launch_args'
    switches, a last value of a switch launch_args rewrites that is not the one it gave (switch_changed, A5).
    DevTools' Browser.getBrowserCommandLine needs --enable-automation, which patchright leaves out, so /proc is the way.
    Returns the reasons; none when every line is clean, and one when no Chromium process was found, so a read that saw
    nothing never passes. A switch that moves or drops the proxy rule (PROXY_OTHER) is refused as
    proxy_switch, and a line that is there but cannot be read as cmdline_unread."""
    reasons: list[str] = []
    seen = 0
    held = {prefix: _last(wanted, prefix) for prefix in HELD} if wanted is not None else {}
    for pid in sorted(_children(os.getpid() if root is None else root)):
        try:
            raw = (PROC / str(pid) / "cmdline").read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            continue  # a process that ended between the listing and the read: nothing of it is left to check
        except OSError:
            # A line that is there and cannot be read is never taken as clean.
            reasons.append("cmdline_unread")
            continue
        args = _args(raw)
        if not args or "chrom" not in Path(args[0]).name:
            continue
        seen += 1
        switches = args[1:]
        # The browser's own line: no --type= switch, and not the crash handler, which takes no profile of its own.
        browser = not any(CHILD.match(arg) for arg in switches) and "crashpad" not in Path(args[0]).name
        profiles = []
        for arg in switches:
            if SANDBOX_OFF.match(arg):
                reasons.append("sandbox_off")
            elif (match := PROFILE.match(arg)) is not None:
                profiles.append(match.group(1))
            elif EXTENSION.match(arg):
                reasons.append("extension")
            elif DEBUG_PORT.match(arg):
                reasons.append("debug_port")
            elif PROXY_OTHER.match(arg):
                reasons.append("proxy_switch")
        inside = os.path.realpath(job_tmp) + os.sep
        if any(not os.path.realpath(folder).startswith(inside) for folder in profiles):
            reasons.append("profile_outside")
        if browser and not profiles:
            reasons.append("profile_missing")
        if browser and any(_last(switches, prefix) != value for prefix, value in held.items()):
            reasons.append("switch_changed")
    if not seen:
        reasons.append("no_browser_read")
    return sorted(set(reasons))


# --- the fingerprint -----------------------------------------------------------------------------------------------


def _browserforge_values(seed: int) -> dict[str, Any]:
    """A desktop Chrome fingerprint from browserforge under `seed`, on the Python side alone, as plain values. The data
    is the pinned apify-fingerprint-datapoints package's, read from the image; nothing is fetched."""
    from browserforge.fingerprints import FingerprintGenerator

    random.seed(seed)
    fp = FingerprintGenerator(browser=("chrome",), os=("windows", "macos", "linux"), device=("desktop",)).generate()
    nav, screen = fp.navigator, fp.screen
    return {"user_agent": nav.userAgent, "client_hints": dict(nav.userAgentData or {}), "platform": nav.platform,
            "language": nav.language, "screen": {"width": int(screen.width), "height": int(screen.height)},
            "viewport": {"width": int(screen.availWidth), "height": int(screen.availHeight)},
            "device_scale_factor": float(screen.devicePixelRatio), "timezone": random.choice(TIMEZONES)}


def fingerprint(values: dict[str, Any], version: str) -> dict[str, Any]:
    """The values set on the browser: browserforge's, with every Chrome version in the user agent and the client hints
    made the browser's own `version`, so the two never disagree with the build that runs."""
    major = version.split(".", 1)[0]
    if not re.fullmatch(r"[0-9]{1,4}", major) or not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,6}){3}", version):
        raise Refused("the browser's version is not one a user agent carries")
    out = json.loads(json.dumps(values))
    out["user_agent"] = re.sub(r"Chrome/[0-9.]+", f"Chrome/{major}.0.0.0", out["user_agent"])
    hints = out["client_hints"]
    for key in ("brands", "fullVersionList"):
        for brand in hints.get(key) or []:
            if brand.get("brand") in ("Chromium", "Google Chrome"):
                brand["version"] = major if key == "brands" else version
    if "uaFullVersion" in hints:
        hints["uaFullVersion"] = version
    return out


def fingerprint_sha256(values: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def context_options(values: dict[str, Any]) -> dict[str, Any]:
    """A fresh context that keeps nothing, as browse.py's, with no HTTP Archive (the relay's record is what left),
    and the fingerprint's values that the context itself sets."""
    return {"accept_downloads": False, "service_workers": "block", "permissions": [], "ignore_https_errors": True,
            "user_agent": values["user_agent"], "viewport": values["viewport"], "screen": values["screen"],
            "device_scale_factor": values["device_scale_factor"], "locale": values["language"],
            "timezone_id": values["timezone"]}


def override(values: dict[str, Any]) -> dict[str, Any]:
    """Emulation.setUserAgentOverride's parameters: the user agent with its client hints, the language and platform."""
    hints = values["client_hints"]
    metadata = {"brands": hints.get("brands") or [], "fullVersionList": hints.get("fullVersionList") or [],
                "fullVersion": hints.get("uaFullVersion", ""), "platform": hints.get("platform", ""),
                "platformVersion": hints.get("platformVersion", ""), "architecture": hints.get("architecture", ""),
                "model": hints.get("model", ""), "mobile": bool(hints.get("mobile", False)),
                "bitness": hints.get("bitness", ""), "wow64": False}
    return {"userAgent": values["user_agent"], "acceptLanguage": values["language"], "platform": values["platform"],
            "userAgentMetadata": metadata}


# --- the crawl -----------------------------------------------------------------------------------------------------


class Crawl(browse.Job):
    """One run of the page list, with browse.Job's walls and the pacer in its pause handler."""

    def __init__(self, origin: Any, deadline: float, rate: int) -> None:
        super().__init__(origin, deadline)
        self.interval = 1.0 / rate
        self.next_slot: float | None = None
        # When the last request the pacer continued left, read after its Fetch.continueRequest returned (on
        # or None before the first.
        self.last_left: float | None = None
        self.current: str | None = None
        self.sent: dict[str, int] = {}
        self.unattributed = 0
        self.stopped: str | None = None
        # The status of the reply to the open page's navigation, kept as it comes, so a page that answered but did not
        # load in time keeps it.
        self.main_status: int | None = None
        self.main_url: str | None = None
        # The status of the relay's own fixed answer the open page's navigation got, or None: its
        # line says it was answered in the relay's shape, never that it went unanswered.
        self.page_shape: int | None = None
        # The browser contexts target discovery named for page targets, whose cookie jars are cleared before each
        # request continues, as containers/browser/apimap.py's Mapper clears them (reach 1).
        self.contexts: set[str] = set()
        # How many of each page's own requests the relay answered itself, such as a beacon the read-only wall refused:
        # the page keeps its title and still loads, and its line says the count.
        self.relay_answers: dict[str, int] = {}
        # Requests failed because no jar could be cleared before them.
        self.jar_failed = 0
        self.started = browse.clock()
        # The context, the page's own DevTools session (the title is read through it) and the
        # fingerprint's values, kept from disguise() so a page the crawl cannot leave can be replaced; and whether a
        # fresh page is being made now (renew), while the popup rule waits.
        self.context: Any = None
        self.cdp: Any = None
        self.values: dict[str, Any] = {}
        self.renewing = False
        # Per typed page, the requests to a path other than the open page's own that were failed
        # before they were sent (a page load at another path, or a redirect hop to another path), and those made with
        # no page open; and the requests of a kind outside PASSED, failed the same way.
        self.untyped: dict[str, int] = {}
        self.untyped_unattributed = 0
        self.kind_refused = 0
        # How many requests the pacer has sent, so a send made while this one's jar was cleared is seen.
        self.left_count = 0
        # The event loop patchright's sync calls wait on, set by _run, which limited() puts its timer in; and whether a
        # call on the open page gave no answer, so its tab is given up without asking it anything more.
        self.loop: Any = None
        self.unanswered = False
        # The given up tabs whose close gave no answer: the browser may list them still, and none is asked again.
        self.left_open: list[Any] = []
        # The id of the open page's tab, which Chromium gives the tab's own frame too, or None when it could not be read;
        # the ids of the tabs left behind; and how many requests of theirs were failed (_from_a_left_tab).
        self.tab: str | None = None
        self.left_tabs: set[str] = set()
        self.left_refused = 0
        # Set just before the pages' requests are counted for the last time: no request leaves after it, since a tab left
        # open would send one no line counts, and the harness refuses a crawl whose relay counted more than its lines say.
        self.over = False
        # The job's exit code once its output is written whole (_say), or None: from then on the watchdog ends it with that.
        self.said: int | None = None

    @contextmanager
    def limited(self, seconds: float = 0) -> Iterator[None]:
        """Holds the driver's calls made inside it to `seconds` and ANSWER_SECONDS more, and never past ANSWER_SECONDS after
        the job's deadline, though always one second, so a job past its deadline still closes before the watchdog. A
        call that has not returned by then raises Unanswered here. The timer runs in the driver's own loop, which goes on
        while a call waits, and raises in the greenlet that waits; patchright then drops the call, and its late answer."""
        waiting = _current()
        left = min(seconds, self.deadline - browse.clock()) + ANSWER_SECONDS
        timer = self.loop.call_later(max(1.0, left), waiting.throw, Unanswered)
        try:
            yield
        except Unanswered:
            self.unanswered = True
            raise
        finally:
            timer.cancel()

    def route(self, route: Any) -> None:
        """browse.Job's wall at the context, which also sets the cap's word, so the job stops at the cap whichever of
        its two handlers, this one or the pause handler, sees a request first."""
        super().route(route)
        if self.requests > browse.MAX_REQUESTS and self.stopped is None:
            self.stopped = REQUEST_CAP

    def target(self, params: Any) -> None:
        """browse.Job's tripwire, and the browser context of each page target, whose cookie jar is cleared before each
        request (reach 1)."""
        super().target(params)
        info = params.get("targetInfo") or {}
        context = info.get("browserContextId")
        if info.get("type") == "page" and isinstance(context, str) and context:
            self.contexts.add(context)

    def paused(self, session: Any, params: Any) -> None:
        """A request of any target: failed past MAX_REQUESTS, off the origin or once the job has stopped, and failed and
        counted when it is a load or a redirect hop to a path other than the open page's own (goes_untyped) or of a kind
        outside PASSED; else held until its turn at the rate and continued, or failed and the job
        stopped when its turn is past the deadline."""
        request = params.get("request") or {}
        url = str(request.get("url", ""))
        self.ledger_count += 1
        if self.ledger_count > browse.MAX_REQUESTS and self.stopped is None:
            self.stopped = REQUEST_CAP
        if self.ledger_count > browse.MAX_REQUESTS or not self.origin.allows(url) or self.stopped is not None or self.over:
            _fail(session, params)
            return
        if self._from_a_left_tab(params):
            _fail(session, params)
            return
        if self.goes_untyped(params, url):
            # Before the pacer, so it takes no turn, and never continued, so it is in no page's request count: it did
            # not leave. Counted under the page open now, so a page that tried to move says so on its own line.
            if self.current is None:
                self.untyped_unattributed += 1
            else:
                self.untyped[self.current] = self.untyped.get(self.current, 0) + 1
            _fail(session, params)
            return
        if params.get("resourceType") not in PASSED:
            # A kind a page load of this crawl has no need of, or one that names none: never sent, and counted on the
            # summary.
            self.kind_refused += 1
            _fail(session, params)
            return
        now = browse.clock()
        slot = now if self.next_slot is None else max(now, self.next_slot)
        if slot > self.deadline:
            self.stopped = STOPPED
            _fail(session, params)
            return
        if slot > now:
            sleep(slot - now)
        self.next_slot = slot + self.interval
        # The slot above is handed out before
        # the waiting calls below, and patchright's sync driver runs another paused request's handler inside each of
        # them (read in its _connection.py and _sync_base.py). So the pacer spaces the sends too: a request goes on no
        # sooner than one interval after the last one left. It waits first and clears the jar last, so no cookie a reply
        # sets while it waits rides on it; and when another request was sent while the jar was cleared, it waits and
        # clears again. One whose send would come past the deadline is failed and the job stopped, as above.
        while True:
            if self.last_left is not None:
                due, now = self.last_left + self.interval, browse.clock()
                if due > now:
                    if due > self.deadline:
                        self.stopped = self.stopped or STOPPED
                        _fail(session, params)
                        return
                    sleep(due - now)
            left = self.left_count
            # The jar is cleared before the request goes on, so a cookie a page set never rides on a later request and
            # the crawl goes on past a page that sets one (reach 1); with no jar it could clear, the
            # request is failed, never sent with the jar's cookies. The relay's read-only wall still refuses any cookie
            # that left.
            try:
                if not self.contexts:
                    raise LookupError("no jar known")
                for context in sorted(self.contexts):
                    session.send("Storage.clearCookies", {"browserContextId": context})
            except Exception:
                # No jar known, or a clear that failed (a context that closed): the request is failed, never sent with
                # a jar's cookies, and counted, so a crawl whose every clear fails says why on its summary.
                # The fail is guarded too: a request the page dropped is gone.
                self.jar_failed += 1
                _fail(session, params)
                return
            if self.left_count == left:
                break
        if self.stopped is not None or self.over:
            # Another request run inside a waiting call above set the stop word (the cap, the deadline or the relay's
            # refusal), or the pages were counted meanwhile: no request leaves once the job has stopped or is over.
            _fail(session, params)
            return
        if self._from_a_left_tab(params):  # its tab was given up while the pacer held it
            _fail(session, params)
            return
        # The page it belongs to is read before the send, so a crawl that moves on while the send waits never counts it
        # under the next page.
        page = self.current
        # The moment it leaves is written before the send, since a request run inside the send must see it,
        # and again once the send has returned, so a send that ran late moves the next turn with
        # it. A request the page dropped meanwhile costs one empty turn.
        self.left_count += 1
        self.last_left = browse.clock()
        self.next_slot = max(self.next_slot or self.last_left, self.last_left + self.interval)
        # Counted before the send, so one still on its way as the pages are counted is in its page's count, and taken back
        # when the send fails: a request a page drops while the pacer holds it is never counted for a load that did not
        # leave; what stays open is in LIMITATIONS.
        self._count(page, 1)
        try:
            session.send("Fetch.continueRequest", {"requestId": params["requestId"]})
        except Exception:  # a request the page dropped while the pacer held it never left: it is not counted
            self._count(page, -1)
            return
        self.last_left = browse.clock()
        self.next_slot = max(self.next_slot, self.last_left + self.interval)

    def _from_a_left_tab(self, params: Any) -> bool:
        """Whether the page of a tab left behind asks for this, by the frame the request names: it is then failed and
        counted on the summary, since the page open now never sent it. A frame or a worker inside such a tab has an id
        of its own and is not known by this."""
        if params.get("frameId") not in self.left_tabs:
            return False
        self.left_refused += 1
        return True

    def _count(self, page: str | None, n: int) -> None:
        """Adds `n` to the requests of `page`, or to those made with no page open."""
        if page is None:
            self.unattributed += n
        else:
            self.sent[page] = self.sent.get(page, 0) + n

    def response(self, response: Any) -> None:
        """browse.Job's mark of a reply from the target, which one of the relay's own fixed answers is not, as
        containers/browser/apimap.py's Mapper reads it: a run whose target is down never counts as reached."""
        try:
            if _relay_answered(response):
                # One of the open page's own requests the relay answered itself: counted on its line.
                if self.current is not None:
                    self.relay_answers[self.current] = self.relay_answers.get(self.current, 0) + 1
                return
        except Exception:  # a response whose fields cannot be read: not one this job can count
            return
        was = self.reached
        self.reached = False
        super().response(response)
        if self.reached and self.main_status is None and self._chain_is_typed(response):
            try:
                self.main_status = int(response.status)
                # The first reply's own address, which `moved` compares with (a Low).
                self.main_url = str(response.url)
            except Exception:  # a status that cannot be read: none kept
                pass
        self.reached = self.reached or was

    def _chain_is_typed(self, response: Any) -> bool:
        """Whether the reply's redirect chain began at the typed page's own address: a reply to a
        navigation the page before it started, still on its way when this page opened, is never taken for this one's."""
        try:
            first = response.request
            while getattr(first, "redirected_from", None) is not None:
                first = first.redirected_from
            began = getattr(first, "url", None) or response.url
            return self.is_typed(str(began))
        except Exception:  # a reply whose chain cannot be read: not one this page can count
            return False

    def is_typed(self, url: str) -> bool:
        """Whether `url` is the open page's own address, by its path and query as the browser spells them (%7E and ~ are
        one address, and so are " and %22), never by what a server may read out of an escape: /a%2Fb is not /a/b, and
        ?q=a%26b is not ?q=a&b. With no page open, no address is."""
        if self.current is None:
            return False
        typed = urlsplit(self.origin.url(self.current))
        now = urlsplit(url)
        return tuple(map(_spelled, (now.path, now.query))) == tuple(map(_spelled, (typed.path, typed.query)))

    def goes_untyped(self, params: Any, url: str) -> bool:
        """Whether a paused request of the origin would make the browser open a path other than the open page's own:
        a page load of any frame or popup (DevTools' resource type Document), by a redirect, a meta
        refresh, a page's script, a frame or window.open, or a redirect hop of any request (redirectedRequestId), whose
        address is not the open page's own. The open page's own load, and a hop back to it, pass. A prefetch (PREFETCH)
        is counted as such a load whatever its address: a page asks the browser to fetch it ahead, and no page needs it
        to draw. What the page asks for beside itself, a script's fetch among it, is not
        this."""
        if params.get("resourceType") in PREFETCH:
            return True
        hop = params.get("redirectedRequestId") is not None
        if params.get("resourceType") != "Document" and not hop:
            return False
        try:
            return not self.is_typed(url)
        except Exception:  # an address that cannot be read: not the open page's own
            return True

    def counted(self, lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The page lines with each page's requests read now, after the context has closed, so a request a page made
        as it closed is in its count and the total is never under what left, and with the relay's own
        answers to them read now too, so one that came after the line was written is counted."""
        return [{**line, "requests": self.sent.get(line["path"], 0),
                 "refused_requests": min(self.relay_answers.get(line["path"], 0), self.sent.get(line["path"], 0)),
                 "untyped_refused": self.untyped.get(line["path"], 0)}
                for line in lines]

    def disguise(self, context: Any, values: dict[str, Any]) -> None:
        """browse.Job's wiring, then the user agent override with its client hints on the page's own session, which is
        kept: the title is read through it."""
        self.context, self.values = context, values
        self.wire(context)
        self._disguise_page()

    def wire(self, context: Any) -> None:
        """browse.Job.wire, with the page's handlers in one place, _wire_page, so the first page and every fresh page
        take the same ones (11; tests/test_stealth.py holds them to browse.Job.wire's)."""
        context.set_default_timeout(browse.STEP_SECONDS * 1000)
        context.route("**/*", self.route)
        self.page = context.new_page()
        context.on("page", self.popup)
        self._wire_page(self.page)

    def _wire_page(self, page: Any) -> None:
        """The handlers browse.Job.wire sets on its page, the dialog's guarded."""
        page.on("response", self.response)
        page.on("download", self.download)
        page.on("filechooser", self.file_chooser)
        page.on("dialog", _dismiss)

    def download(self, download: Any) -> None:
        """browse.Job's refusal of a download, counted, its cancel guarded: Playwright raises a
        handler's error at the driver's next call, so a cancel that meets a closed page would fail that call."""
        try:
            super().download(download)
        except Exception:  # a download of a page that is gone
            pass

    def _disguise_page(self) -> None:
        """The page's own DevTools session, kept, the user agent override on it, and the id of the page's tab."""
        self.cdp = self.context.new_cdp_session(self.page)
        self.cdp.send("Emulation.setUserAgentOverride", override(self.values))
        self.tab = None
        try:
            self.tab = str(self.cdp.send("Target.getTargetInfo", {})["targetInfo"]["targetId"])
        except Unanswered:
            raise
        except Exception:  # an id that cannot be read: what this tab sends once it is left behind is counted as before
            pass

    def popup(self, page: Any) -> None:
        """browse.Job's popup rule, its close guarded (7), except while renew() makes a fresh page: renew() judges the
        context's pages once the fresh page is known, so the driver's own page is never closed as a popup."""
        if self.renewing:
            return
        try:
            super().popup(page)
        except Unanswered:  # its close gave no answer: renew() stops the crawl, since the popup may still send
            raise
        except Exception:  # a popup already gone
            pass

    def title_sha256(self) -> str | None:
        """The SHA-256 of the page's title, read from the browser and never from the page's own thread:
        the current entry of Page.getNavigationHistory on the page's own DevTools session, the title as
        the page set it, empty when it set none, as page.title() gave. It is still the page's own text, hashed as
        before. The image showed it answers at once on a held page. A title that cannot be read is
        None."""
        try:
            with self.limited():
                history = self.cdp.send("Page.getNavigationHistory", {})
            title = history["entries"][history["currentIndex"]]["title"]
        except Exception:  # a title that cannot be read: none kept
            return None
        return hashlib.sha256(str(title).encode("utf-8", "surrogatepass")).hexdigest()

    def open(self, path: str) -> tuple[int | None, bool, str | None]:
        """Opens one page: its status, whether it loaded in time, and the SHA-256 of its title. A page that answered
        but did not load in time keeps the status of its reply, not loaded and with no title; one
        the target never answered, the relay's own fixed answer included, has None, not loaded and None."""
        ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
        self.current = path
        self.sent.setdefault(path, 0)
        self.opening = True
        self.main_status, self.main_url, self.page_shape = None, None, None
        stopped_before = self.stopped
        try:
            with self.limited(ms / 1000):
                answer = self.page.goto(self.origin.url(path), timeout=ms, wait_until="load")
            if answer is not None and _relay_answered(answer):
                self.page_shape = int(answer.status)
                # The relay's own answer to a navigation is no reply. Only its 403, the read-only wall's answer to a
                # request that carried a cookie or a body, stops the job, in its own word.
                # A 502, a target the relay could not reach, leaves the next page to open, as before.
                if answer.status == 403:
                    self.stopped = self.stopped or RELAY_REFUSED
                answer = None
        except Exception:  # a load that fails or runs out of time; the next page still runs
            answer = None
        finally:
            self.opening = False
        if answer is None:
            return self.main_status, False, None
        self.reached = True
        if self.moved(path):
            # A page that redirected, or that a script moved, is another page: its own first reply is kept, and nothing
            # of where it went is recorded under the typed path.
            return self.main_status, False, None
        settle = int(min(SETTLE_SECONDS, self.deadline - browse.clock()) * 1000)
        if settle > 0:
            try:
                with self.limited(settle / 1000):
                    self.page.wait_for_load_state("networkidle", timeout=settle)
            except Exception:  # a page still busy when its time is up: the next page opens
                pass
        title = self.title_sha256()
        if self.moved(path):  # a script that moved the page while it settled
            return self.main_status, False, None
        if self.stopped is not None and stopped_before is None:
            # The page open when a stop word was set (its cap or its deadline met inside it) was cut off: it keeps its
            # status and is not read whole, not loaded and with no title.
            return int(answer.status), False, None
        return int(answer.status), True, title

    def moved(self, path: str) -> bool:
        """Whether the page now shows another address than its first reply's (the typed one as the browser sent it),
        by a redirect or a script (a Low); with no first reply read, the typed address is the one."""
        try:
            url = getattr(self.page, "url", None)
            if url is None:  # a stand-in page with no address of its own (the unit tests): not moved
                return False
            now = urlsplit(str(url))
        except Exception:  # a page whose address cannot be read: taken as moved, so nothing of it is kept
            return True
        typed = urlsplit(self.main_url or self.origin.url(path))
        return (now.path, now.query) != (typed.path, typed.query)

    def leave(self) -> bool:
        """Leaves the page for about:blank while it is still the current page, so a late request is counted under it.
        Returns whether the driver could not leave the page and gives up its tab: the navigation
        failed, so no next path is sure to open in that tab. A timeout counts only after a whole step, so an honest page
        near the job's deadline keeps its tab; any other failure counts at once: a tab that crashed, closed itself or
        never stands still. A page about which the driver gave no answer is given up unasked."""
        if self.unanswered:
            return True
        ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
        if ms < 1:
            return False
        try:
            with self.limited(ms / 1000):
                self.page.goto("about:blank", timeout=ms)
        except Exception as exc:  # held, crashed, closed or never still
            # A timeout, by its name: Playwright's TimeoutError and Python's own both carry it.
            return type(exc).__name__ != "TimeoutError" or ms >= browse.STEP_SECONDS * 1000
        return False

    def renew(self) -> None:
        """The page the crawl could not leave is closed and a fresh page opened in the same context, wired and disguised
        again, so the next path opens. When any of it fails, no fresh page stands disguised in its
        place, so the crawl stops as PAGE_HELD and opens no path after it. The close of the held page is
        limited, and the rest together (limited): a close that gives no answer leaves the tab behind, wired to nothing
        new, and a fresh page is opened all the same.
        When no fresh page came, a popup opened meanwhile stays open, uncounted, until the context's close; it sends
        nothing, since the stop word fails every request from then on."""
        held, self.renewing = self.page, True
        try:
            try:
                with self.limited():
                    held.close()
            except Unanswered:  # it may stand open still: left behind, and never taken for a popup below
                self.left_open.append(held)
                if self.tab is not None:
                    self.left_tabs.add(self.tab)
            except Exception:  # a tab the browser has let go already
                pass
            with self.limited():
                self.page = self.context.new_page()
                self.renewing = False
                # A popup that opened meanwhile meets browse.Job's rule now; the driver's own pages are passed over.
                for other in list(self.context.pages):
                    if other is not held and other not in self.left_open:
                        self.popup(other)
                self._wire_page(self.page)
                self._disguise_page()
            self.unanswered = False
        except Exception:  # no fresh page stands disguised: no path opens after this one
            self.stopped = self.stopped or PAGE_HELD
        finally:
            self.renewing = False

    def crawl(self, pages: list[str]) -> list[dict[str, Any]]:
        """Opens each listed page in order, and nothing else; the page lines, in the order the parser reads them."""
        lines = []
        for n, path in enumerate(pages, 1):
            if self.refusal is not None:
                # A job refused while it runs (a tripwire, a target of a kind `TARGETS` leaves out) opens no more pages:
                # nothing of it is written.
                break
            if self.stopped is None and self.deadline - browse.clock() < 1:
                self.stopped = STOPPED
            self.page_shape = None
            status, loaded, title = (None, False, None) if self.stopped is not None else self.open(path)
            shape = self.page_shape
            held = self.stopped is None and self.leave()
            lines.append({"kind": "page", "path": path, "status": status, "loaded": loaded, "held": held,
                          "relay_shape": shape, "title_sha256": title, "requests": self.sent.get(path, 0),
                          "refused_requests": min(self.relay_answers.get(path, 0), self.sent.get(path, 0)),
                          "untyped_refused": self.untyped.get(path, 0)})
            # A held last page is not replaced: no path follows it, and the context's close takes it.
            if held and n < len(pages):
                self.renew()
        return lines

    def summary(self, lines: list[dict[str, Any]], values: dict[str, Any]) -> dict[str, Any]:
        return {"kind": "summary", "pages": len(lines), "user_agent": values["user_agent"],
                "fingerprint_sha256": fingerprint_sha256(values), "requests": sum(line["requests"] for line in lines),
                "milliseconds": int((browse.clock() - self.started) * 1000), "stopped": self.stopped}


def _dismiss(dialog: Any) -> None:
    """Dismisses a dialog, guarded: one of a page already closed is gone."""
    try:
        dialog.dismiss()
    except Exception:
        pass


def _fail(session: Any, params: Any) -> None:
    """Fails one paused request, guarded: a request the page dropped, or a session that closed, is gone already, and the
    handler goes on."""
    try:
        session.send("Fetch.failRequest", {"requestId": params["requestId"], "errorReason": "BlockedByClient"})
    except Exception:
        pass


def _spelled(part: str) -> str:
    """A path or a query as is_typed compares it: an escape of a letter, a digit or -._~ read as the character, any
    other escape kept with its hex in capitals, and each character of BROWSER_ESCAPES written as its escape."""
    out: list[str] = []
    i = 0
    while i < len(part):
        c = part[i]
        if c == "%" and len(part) >= i + 3 and part[i + 1] in HEX and part[i + 2] in HEX:
            decoded = chr(int(part[i + 1:i + 3], 16))
            out.append(decoded if decoded in UNRESERVED else "%" + part[i + 1:i + 3].upper())
            i += 3
            continue
        out.append(f"%{ord(c):02X}" if c in BROWSER_ESCAPES else c)
        i += 1
    return "".join(out)


def _relay_answered(response: Any) -> bool:
    """Whether a response is one of the relay's own fixed answers, as containers/browser/apimap.py reads them."""
    answers = {400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway"}
    return (answers.get(response.status) == response.status_text
            and dict(response.headers) == {"content-length": "0", "connection": "close"})


def run(origin: Any, timeout: int, rate: int, seed: int, pages: list[str], out: Any, err: Any) -> int:
    job = Crawl(origin, browse.clock() + timeout - browse.DEADLINE_MARGIN, rate)
    watchdog = threading.Timer(timeout - browse.WATCHDOG_MARGIN, _overrun, args=(job, err))
    watchdog.daemon = True
    watchdog.start()
    job_tmp = tempfile.mkdtemp(prefix="stealth-")
    try:
        # patchright's driver makes its profile folder under the temporary folder it is given, which is this job's.
        os.environ["TMPDIR"] = job_tmp
        return _run(job, seed, pages, job_tmp, out, err)
    except Exception:
        # The driver failed as it ended, after the output was written whole: nothing it says changes the job's own code.
        if job.said is None:
            raise
        return job.said
    finally:
        watchdog.cancel()
        shutil.rmtree(job_tmp, ignore_errors=True)


def _overrun(job: Crawl, err: Any) -> None:
    """browse.overrun, but for a job whose output is written: only the browser or its driver has not closed, so it ends
    with the code it had, and nothing it read is lost."""
    if job.said is not None:
        os._exit(job.said)
    browse.overrun(job, err)


def _say(job: Crawl, lines: list[dict[str, Any]], values: dict[str, Any], refused: list[str], out: Any, err: Any) -> int:
    """Writes the job's lines and its summary, both flushed, and gives its exit code, kept in job.said."""
    if job.refusal is None and not job.reached:
        job.refuse("target_unreached")
    summary = {"stopped": job.stopped, "refused": job.refused, "targets": job.targets,
               "unattributed": job.unattributed, "jar_failed": job.jar_failed, "read_back": refused,
               "untyped_unattributed": job.untyped_unattributed, "kind_refused": job.kind_refused,
               "tabs_left_open": len(job.left_open), "left_tab_refused": job.left_refused}
    code = 0
    if job.refusal is not None:
        summary["refusal"] = job.refusal
        code = browse.REFUSED
    if job.refusal in (None, "target_unreached") and lines:
        out.write("".join(json.dumps(line) + "\n" for line in (*lines, job.summary(lines, values))))
        out.flush()
    print(json.dumps({"summary": summary}), file=err, flush=True)
    job.said = code
    return code


def _run(job: Crawl, seed: int, pages: list[str], job_tmp: str, out: Any, err: Any) -> int:
    from patchright.sync_api import sync_playwright

    with sync_playwright() as driver:
        job.loop = driver._loop
        try:
            browser = launch(driver.chromium, job.origin)
        except Exception as exc:
            print(json.dumps({"failed": "the browser did not start", "error": type(exc).__name__}), file=err)
            return 3
        lines: list[dict[str, Any]] = []
        values: dict[str, Any] = {}
        try:
            wanted = launch_args(job.origin)
            refused = read_back(job_tmp, wanted=wanted)
            if refused:
                job.refuse("command_line_" + refused[0])
            else:
                try:
                    values = fingerprint(_browserforge_values(seed), str(browser.version))
                except Refused:
                    job.refuse("browser_version")
            if job.refusal is None:
                job.watch(browser)
                context = browser.new_context(**context_options(values))
                job.disguise(context, values)
                lines = job.crawl(pages)
                # Again after the last page, while its renderers still run (A4); the first refusal is the one named.
                late = read_back(job_tmp, wanted=wanted)
                if late:
                    refused = late
                    job.refuse("command_line_" + late[0])
                # A close that fails, or one that gives no answer, leaves the lines whole.
                try:
                    with job.limited():
                        context.close()
                except Exception:
                    pass
                job.over = True
                lines = job.counted(lines)
            # Before the browser closes and the driver ends: neither has a limit that holds (the driver waits for its
            # browser for up to 30 seconds more), and nothing after this line can take the output away.
            code = _say(job, lines, values, refused, out, err)
        finally:
            try:
                with job.limited():
                    browser.close()
            except Exception:  # a browser already gone, or one that gave no answer
                pass
    return code


def main(argv: list[str] | None = None) -> int:
    try:
        origin, timeout, rate, seed, pages = job_of(sys.argv[1:] if argv is None else argv)
    except browse.Refused as exc:
        print(json.dumps({"refused": str(exc)}), file=sys.stderr)
        return 2
    return run(origin, timeout, rate, seed, pages, sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
