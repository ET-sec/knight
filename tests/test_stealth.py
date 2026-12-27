"""Knight's disguised browser crawl driver: containers/stealth/stealth.py, on fakes.

The driver shares browse.py's walls (loaded from containers/browser/ here, from beside it in the image) and adds the disguise
with no page script, the read-back of Chromium's command line from /proc, and the pacer in the browser-level pause
handler. Nothing here starts a browser: the live image tests (the sandbox, the seccomp profile, the read-back on the
real command line, the bot check page) run in a run of its own. Each test failed before the fix: there was no containers/stealth/.
"""

import ast
import hashlib
import importlib.util
import json
import random
import sys
import types
from pathlib import Path

import pytest

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "containers/stealth" / "stealth.py"


def load():
    """stealth.py, and browse.py through it, with no bytecode written: a __pycache__ in a build folder fails its hash."""
    spec = importlib.util.spec_from_file_location("knight_stealth_under_test", SOURCE)
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@pytest.fixture
def st(tmp_path):
    module = load()
    module.browse.ADDRESSES = tmp_path / "no list of addresses"  # never this machine's own, whose addresses come and go
    return module


ARGS = ["--address", "10.20.0.5", "--host", "shop.lab.test", "--port", "3000", "--scheme", "http", "--timeout", "600",
        "--rate", "5", "--seed", "ab" * 32, "--pages", '["/", "/login"]']


def args(**changes):
    out = list(ARGS)
    for key, value in changes.items():
        out[out.index(f"--{key}") + 1] = value
    return out


# --- input ---------------------------------------------------------------------------------------------------------


def test_a_job_reads_its_origin_rate_seed_and_page_list(st):
    origin, timeout, rate, seed, pages = st.job_of(ARGS)
    assert (origin.scheme, origin.host, origin.address, origin.port) == ("http", "shop.lab.test", "10.20.0.5", 3000)
    assert (timeout, rate, seed, pages) == (600, 5, int("ab" * 32, 16), ["/", "/login"])


@pytest.mark.parametrize("changes, words", [
    ({"scheme": "https"}, "https origin waits"),
    ({"rate": "0"}, "--rate 0"),
    ({"rate": "10001"}, "--rate 10001"),
    ({"seed": "AB" * 32}, "--seed"),
    ({"seed": "ab" * 31}, "--seed"),
    ({"pages": "[]"}, "1 to 64"),
    ({"pages": json.dumps([f"/p{i}" for i in range(65)])}, "1 to 64"),
    ({"pages": '["/", "/"]'}, "twice"),
    ({"pages": '["//evil.example/"]'}, "page 1"),
    ({"pages": '["http://evil.example/"]'}, "page 1"),
    ({"pages": '["/a b"]'}, "page 1"),
    ({"pages": "not json"}, "not JSON"),
])
def test_a_job_out_of_its_shape_is_refused_before_the_browser_starts(st, changes, words):
    with pytest.raises(st.browse.Refused, match=words):
        st.job_of(args(**changes))


def test_a_second_seed_or_page_list_is_refused(st):
    with pytest.raises(st.browse.Refused, match="more than once"):
        st.job_of([*ARGS, "--pages", '["/x"]'])
    with pytest.raises(st.browse.Refused, match="more than once"):
        st.job_of([*ARGS, "--seed", "cd" * 32])


# --- the launch ----------------------------------------------------------------------------------------------------


class FakeChromium:
    def __init__(self):
        self.calls = []

    def launch(self, **kwargs):
        self.calls.append(kwargs)
        return "browser"


def test_the_launch_names_the_sandbox_and_sends_every_url_to_the_relay_or_the_dead_proxy(st):
    origin = st.job_of(ARGS)[0]
    chromium = FakeChromium()
    assert st.launch(chromium, origin) == "browser"
    [call] = chromium.calls
    assert call["headless"] is True and call["chromium_sandbox"] is True
    switches = call["args"]
    assert f"--proxy-server=http=127.0.0.1:3128;socks={st.browse.PROXY_RULES}" in switches
    assert "--proxy-bypass-list=<-loopback>" in switches
    assert [s for s in switches if s.startswith("--host-resolver-rules=")] == [
        "--host-resolver-rules=MAP shop.lab.test 10.20.0.5, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]
    # One list of each kind Chromium keeps the last of: patchright's own features whole, and the automation sign off
    # beside browse.py's fetchLater.
    assert [s for s in switches if s.startswith("--disable-features=")] == [
        "--disable-features=" + ",".join((*st.PATCHRIGHT_DISABLED, *st.HTTPS_FIRST))]
    # No feature name that is not a switch at the pinned Chromium rides on the command line.
    assert not hasattr(st, "SPECULATION")
    assert [s for s in switches if s.startswith("--disable-blink-features=")] == [
        "--disable-blink-features=AutomationControlled,FetchLaterAPI"]
    assert not [s for s in switches if st.SANDBOX_OFF.match(s) or st.EXTENSION.match(s) or st.DEBUG_PORT.match(s)]
    # browse.py's own switches are unchanged: the rewrite is this file's alone.
    assert st.browse.PROXY_RULES in st.browse.launch_args(origin)[1]


# Playwright 1.64.0's own --disable-features list whole, in its order (chromiumSwitches.ts), the release patchright 1.64.4 is
# made from. containers/browser/apimap.py held the same list until that image moved that image to Playwright 1.66.1.
PLAYWRIGHT_1_64_0 = (
    "AvoidUnnecessaryBeforeUnloadCheckSync", "DestroyProfileOnBrowserClose", "DialMediaRouteProvider",
    "GlobalMediaControls", "HttpsUpgrades", "LensOverlay", "MediaRouter", "PaintHolding",
    "ThirdPartyStoragePartitioning", "BlockOriginHeaderModificationOnRedirect", "AvoidCorsURLLoaderRestartOnRedirect",
    "Translate", "AutoDeElevate", "OptimizationHints", "NetworkTimeServiceQuerying", "AimEnabled",
    "msForceBrowserSignIn", "msEdgeUpdateLaunchServicesPreferredVersion",
)


def test_patchrights_disabled_features_are_playwrights_but_media_router():
    """The list is patchright 1.64.4's chromiumSwitches, which filters MediaRouter out of Playwright 1.64.0's and leaves
    the rest in its order. Failed before: the test read apimap.py's list, which is
    Playwright 1.66.1's there."""
    assert load().PATCHRIGHT_DISABLED == tuple(name for name in PLAYWRIGHT_1_64_0 if name != "MediaRouter")


# --- the read-back ---------------------------------------------------------------------------------------------------


def proc_tree(tmp_path, me, processes):
    """A stand-in /proc: this process, and each (pid, parent, argv) given."""
    for pid, parent, argv in [(me, 1, ["python3", "stealth.py"]), *processes]:
        folder = tmp_path / "proc" / str(pid)
        folder.mkdir(parents=True)
        (folder / "stat").write_text(f"{pid} (x y) S {parent} 0 0\n", encoding="ascii")
        (folder / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (tmp_path / "proc" / "self").mkdir()
    return tmp_path / "proc"


CHROME = "/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome-headless-shell"


def clean(job_tmp):
    return [CHROME, "--headless", f"--user-data-dir={job_tmp}/playwright_chromiumdev_profile-x", "--remote-debugging-pipe",
            "--disable-blink-features=AutomationControlled,FetchLaterAPI"]


def test_a_clean_command_line_passes_the_read_back(st, tmp_path, monkeypatch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(200, 100, ["node", "cli.js"]), (300, 200, clean(job_tmp)),
                                     (301, 300, [CHROME, "--type=renderer"])])
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == []


@pytest.mark.parametrize("switch, reason", [
    ("--no-sandbox", "sandbox_off"),
    ("--disable-setuid-sandbox", "sandbox_off"),
    ("--user-data-dir=/tmp/elsewhere", "profile_outside"),
    ("--load-extension=/tmp/x", "extension"),
    ("--disable-extensions-except=/tmp/x", "extension"),
    ("--remote-debugging-port=9222", "debug_port"),
    ("--remote-debugging-address=0.0.0.0", "debug_port"),
])
def test_each_refused_switch_on_the_command_line_is_named(st, tmp_path, monkeypatch, switch, reason):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(200, 100, ["node", "cli.js"]), (300, 200, [*clean(job_tmp), switch])])
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == [reason]


def test_a_read_back_that_finds_no_browser_never_passes(st, tmp_path, monkeypatch):
    proc = proc_tree(tmp_path, 100, [(200, 100, ["node", "cli.js"]), (300, 1, [CHROME, "--no-sandbox"])])
    monkeypatch.setattr(st, "PROC", proc)
    # A Chromium outside this process's tree is not this job's, and none inside it was read.
    assert st.read_back(str(tmp_path), root=100) == ["no_browser_read"]


def test_a_profile_folder_beside_the_job_folder_by_name_is_outside(st, tmp_path, monkeypatch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(300, 100, [CHROME, f"--user-data-dir={job_tmp}-other/p"])])
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == ["profile_outside"]


# --- the pacer -------------------------------------------------------------------------------------------------------


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        assert seconds > 0
        self.now += seconds


class Session:
    def __init__(self, clock):
        self.clock = clock
        self.sent = []

    def send(self, method, params):
        self.sent.append((method, params, self.clock()))


class BrowserTitle:
    """The page's own DevTools session as the browser answers it, at once, whatever the page's thread is doing:
    Page.getNavigationHistory names the current entry's title as the page set it (`history`,
    the title itself unless given; None when the call fails), and Target.getTargetInfo the tab's title."""

    def __init__(self, title="Shop", url="http://x/", history=...):
        self.title, self.url, self.sent = title, url, []
        self.history = title if history is ... else history

    def send(self, method, params=None):
        self.sent.append(method)
        if method == "Page.getNavigationHistory":
            if self.history is None:
                raise RuntimeError("Page.getNavigationHistory was not answered")
            return {"currentIndex": 1, "entries": [{"id": 1, "title": "before"}, {"id": 2, "title": self.history}]}
        if method == "Target.getTargetInfo":
            return {"targetInfo": {"targetId": "t1", "type": "page", "title": self.title, "url": self.url}}
        return {}


class Loop:
    """The driver's event loop, with the timers Crawl.limited puts in it. `never()` is a call that gives no answer: time
    goes on until the first timer runs out, which raises in the caller as patchright's own loop does. With no timer it
    fails the test, since the real call would wait until the watchdog."""

    def __init__(self, clock):
        self.clock, self.timers, self.waits = clock, [], []

    def call_later(self, seconds, throw, error):
        timer = [self.clock() + seconds, throw, error]
        self.timers.append(timer)
        self.waits.append(seconds)
        return types.SimpleNamespace(cancel=lambda: self.timers.remove(timer))

    def never(self):
        if not self.timers:  # pytest.fail, which no `except Exception` of the crawl takes for the browser's error
            pytest.fail("a call that never answers was made with no limit: the job would wait for the watchdog")
        at, throw, error = min(self.timers, key=lambda timer: timer[0])
        self.clock.now = max(self.clock.now, at)
        throw(error)


class Waiting:
    """The greenlet that waits for a call: a timer raises in it."""

    def throw(self, error):
        raise error


def crawl(st, monkeypatch, rate=5, budget=600.0):
    clock = Clock()
    monkeypatch.setattr(st.browse, "clock", clock)
    monkeypatch.setattr(st, "sleep", clock.sleep)
    monkeypatch.setattr(st, "_current", Waiting)
    job = st.Crawl(st.job_of(ARGS)[0], clock() + budget, rate)
    job.loop = Loop(clock)
    # The page target's browser context, which target discovery names in a real run (reach 1).
    job.contexts.add("ctx-1")
    # The page's own DevTools session, which disguise() keeps in a real run; the title is read through it.
    job.cdp = BrowserTitle()
    return job, clock, Session(clock)


def paused(n, url="http://shop.lab.test:3000/a.js", kind="Script"):
    """A paused request as Fetch.requestPaused gives it, of a kind the crawl lets leave unless `kind` says otherwise
    (a request that names no kind is failed)."""
    return {"requestId": f"r{n}", "resourceType": kind, "request": {"method": "GET", "url": url}}


def test_fifty_subresources_and_their_page_at_rate_5_take_ten_seconds_with_no_two_closer_than_200ms(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    start = clock()
    for n in range(51):
        job.paused(session, paused(n))
    continued = [t for method, _, t in session.sent if method == "Fetch.continueRequest"]
    assert len(continued) == 51
    assert continued[-1] - start >= 10.0 - 1e-9
    assert min(b - a for a, b in zip(continued, continued[1:], strict=False)) >= 0.2 - 1e-9
    assert job.sent == {"/": 51} and job.stopped is None


def test_a_request_whose_turn_comes_past_the_deadline_stops_the_job_as_rate_deadline(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch, rate=1, budget=3.5)
    job.current = "/"
    for n in range(8):
        job.paused(session, paused(n))
    methods = [method for method, _, _ in session.sent if method.startswith("Fetch.")]
    # At one a second inside 3.5 seconds, four go (at 0, 1, 2 and 3) and the rest fail.
    assert methods == ["Fetch.continueRequest"] * 4 + ["Fetch.failRequest"] * 4
    assert job.stopped == "rate_deadline" and job.sent == {"/": 4}


def test_a_request_off_the_origin_or_past_the_cap_fails_and_takes_no_turn(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    for url in ("http://evil.example/x", "https://shop.lab.test:3000/", "http://shop.lab.test:3001/", "ws://shop.lab.test:3000/"):
        job.paused(session, paused(0, url))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"] * 4 and job.next_slot is None
    job.ledger_count = st.browse.MAX_REQUESTS
    job.paused(session, paused(9))
    assert session.sent[-1][0] == "Fetch.failRequest" and job.sent == {}


def test_a_request_with_no_page_open_is_paced_and_counted_apart(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.paused(session, paused(0))
    assert job.unattributed == 1 and job.sent == {}


# --- the crawl: the typed paths alone --------------------------------------------------------------------------------


class Response:
    def __init__(self, status=200, status_text="OK", headers=None):
        self.status, self.status_text, self.headers = status, status_text, headers or {"content-type": "text/html"}


class Page:
    def __init__(self, answers):
        self.answers = answers
        self.gotos = []

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        return self.answers.get(url) if url != "about:blank" else None

    def wait_for_load_state(self, state, timeout):
        pass

    def title(self):
        return "Shop"


def test_the_crawl_opens_each_typed_path_and_nothing_else(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    relay_502 = Response(502, "Bad Gateway", {"content-length": "0", "connection": "close"})
    job.page = Page({"http://shop.lab.test:3000/": Response(), "http://shop.lab.test:3000/gone": relay_502})
    lines = job.crawl(["/", "/gone", "/login"])
    assert job.page.gotos == ["http://shop.lab.test:3000/", "about:blank", "http://shop.lab.test:3000/gone", "about:blank",
                              "http://shop.lab.test:3000/login", "about:blank"]
    title = hashlib.sha256(b"Shop").hexdigest()
    assert lines == [{"kind": "page", "path": "/", "status": 200, "loaded": True, "held": False, "relay_shape": None, "title_sha256": title, "requests": 0,
                      "refused_requests": 0, "untyped_refused": 0},
                     {"kind": "page", "path": "/gone", "status": None, "loaded": False, "held": False, "relay_shape": 502, "title_sha256": None, "requests": 0,
                      "refused_requests": 0, "untyped_refused": 0},
                     {"kind": "page", "path": "/login", "status": None, "loaded": False, "held": False, "relay_shape": None, "title_sha256": None, "requests": 0,
                      "refused_requests": 0, "untyped_refused": 0}]
    assert job.reached
    # The source holds no click, no fill, no link reading and no script of Knight's in the page.
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    attributes = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not attributes & {"click", "fill", "type", "press", "evaluate", "evaluate_handle", "add_init_script",
                             "add_script_tag", "query_selector_all", "locator", "get_by_role", "expose_function"}


def test_once_stopped_no_further_page_opens(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.page = Page({"http://shop.lab.test:3000/": Response()})
    job.stopped = "rate_deadline"
    assert [line["status"] for line in job.crawl(["/", "/b"])] == [None, None] and job.page.gotos == []


def test_the_output_is_what_the_parser_reads(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.page = Page({"http://shop.lab.test:3000/": Response()})
    job.current = "/"
    for n in range(3):
        job.paused(session, paused(n))
    lines = job.crawl(["/", "/login"])
    values = st.fingerprint(STAND_IN, "156.0.8078.4")
    data = "".join(json.dumps(line) + "\n" for line in (*lines, job.summary(lines, values))).encode()
    records = parse.stealth_crawl_v1(data)
    assert [r["path"] for r in records] == ["/", "/login"] and all(r["disguised"] is True for r in records)
    assert records[0]["requests"] == 3 and records[0]["job_requests"] == 3
    assert records[0]["fingerprint_sha256"] == st.fingerprint_sha256(values)
    assert records[0]["user_agent"] == values["user_agent"]


# --- the fingerprint ---------------------------------------------------------------------------------------------------

STAND_IN = {
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.7339.80 Safari/537.36",
    "client_hints": {"brands": [{"brand": "Not:A-Brand", "version": "8"}, {"brand": "Chromium", "version": "140"},
                                {"brand": "Google Chrome", "version": "140"}],
                     "fullVersionList": [{"brand": "Not:A-Brand", "version": "8.0.7339.80"},
                                         {"brand": "Chromium", "version": "140.0.7339.80"},
                                         {"brand": "Google Chrome", "version": "140.0.7339.80"}],
                     "mobile": False, "platform": "Windows", "architecture": "x86", "bitness": "64", "model": "",
                     "platformVersion": "19.0.0", "uaFullVersion": "140.0.7339.80"},
    "platform": "Win32", "language": "en-US", "screen": {"width": 1366, "height": 768},
    "viewport": {"width": 1366, "height": 728}, "device_scale_factor": 1.0, "timezone": "America/Chicago",
}


def test_the_fingerprint_carries_the_browsers_own_version_everywhere(st):
    values = st.fingerprint(STAND_IN, "156.0.8078.4")
    assert "Chrome/156.0." in values["user_agent"] and "140" not in values["user_agent"]
    hints = values["client_hints"]
    assert [b["version"] for b in hints["brands"]] == ["8", "156", "156"]
    assert [b["version"] for b in hints["fullVersionList"]] == ["8.0.7339.80", "156.0.8078.4", "156.0.8078.4"]
    assert hints["uaFullVersion"] == "156.0.8078.4"
    assert STAND_IN["client_hints"]["uaFullVersion"] == "140.0.7339.80"  # the input is left as it was
    with pytest.raises(st.Refused):
        st.fingerprint(STAND_IN, "HeadlessChrome/156")


def test_the_fingerprint_is_set_through_the_context_and_the_override_alone(st):
    values = st.fingerprint(STAND_IN, "156.0.8078.4")
    options = st.context_options(values)
    assert options["user_agent"] == values["user_agent"] and options["locale"] == "en-US"
    assert options["viewport"] == {"width": 1366, "height": 728} and options["timezone_id"] == "America/Chicago"
    assert options["service_workers"] == "block" and options["accept_downloads"] is False and options["permissions"] == []
    assert "record_har_path" not in options and "storage_state" not in options
    sent = st.override(values)
    assert sent["userAgent"] == values["user_agent"] and sent["platform"] == "Win32"
    assert sent["userAgentMetadata"]["fullVersion"] == "156.0.8078.4" and sent["userAgentMetadata"]["platform"] == "Windows"


def test_the_fingerprint_hash_follows_every_value(st):
    values = st.fingerprint(STAND_IN, "156.0.8078.4")
    base = st.fingerprint_sha256(values)
    assert base == st.fingerprint_sha256(json.loads(json.dumps(values)))
    for key in values:
        moved = json.loads(json.dumps(values))
        moved[key] = "other"
        assert st.fingerprint_sha256(moved) != base, key


def test_the_seed_gives_the_same_fingerprint(st, monkeypatch):
    """browserforge samples with Python's random module, which the seed sets. The real package runs in the image's
    tests; here a stand-in generator samples the same way."""
    import sys
    class Generator:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def generate(self):
            screen = types.SimpleNamespace(width=random.choice([1366, 1920]), height=768, availWidth=1366,
                                           availHeight=728, devicePixelRatio=1)
            nav = types.SimpleNamespace(userAgent=STAND_IN["user_agent"], userAgentData=STAND_IN["client_hints"],
                                        platform="Win32", language=random.choice(["en-US", "en-GB"]))
            return types.SimpleNamespace(navigator=nav, screen=screen)

    module = types.ModuleType("browserforge.fingerprints")
    module.FingerprintGenerator = Generator
    monkeypatch.setitem(sys.modules, "browserforge", types.ModuleType("browserforge"))
    monkeypatch.setitem(sys.modules, "browserforge.fingerprints", module)
    one = [st._browserforge_values(seed) for seed in (1, 2, 3, 1)]
    assert one[0] == one[3]
    assert len({json.dumps(v, sort_keys=True) for v in one}) >= 2


def test_no_injector_is_imported_and_no_script_is_added_to_a_page():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert imported & {"browserforge.fingerprints", "patchright.sync_api"} == {"browserforge.fingerprints", "patchright.sync_api"}
    assert not [m for m in imported if m and ("injector" in m or m.startswith("playwright") or m.startswith("scrapling"))]
    text = SOURCE.read_text(encoding="utf-8")
    assert "add_init_script(" not in text and "evaluate(" not in text and "injectors" not in text.replace(
        "browserforge's injector", "")


def test_the_driver_never_turns_the_sandbox_off():
    """scripts/check_repo.py's SANDBOX_OFF reads every file of a build folder; the driver's own source holds none of its
    spellings but in the patterns that refuse them."""
    import re

    text = SOURCE.read_text(encoding="utf-8")
    assert "chromium_sandbox=True" in text
    assert not re.search(r"chromium_sandbox\s*=\s*False", text)


# --- The relay's own answers and a page that moves ----------------------------------------
# Each test below failed before its fix.


class RelayReply:
    """The relay's own fixed 502 for a navigation whose target it could not reach."""
    status, status_text = 502, "Bad Gateway"
    headers = {"content-length": "0", "connection": "close"}

    def __init__(self, url, frame):
        self.url, self.frame = url, frame
        self.request = type("Request", (), {"is_navigation_request": lambda self: True})()


class RelayPage(Page):
    """A page that, as Playwright does, reports the navigation's reply to `response` before goto returns it."""

    def __init__(self):
        super().__init__({})
        self.handlers, self.main_frame = {}, object()

    def on(self, name, handler):
        self.handlers[name] = handler

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        reply = RelayReply(url, self.main_frame)
        self.handlers["response"](reply)
        return reply


def test_a1_the_relays_own_answer_is_no_reply_from_the_target(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.page = RelayPage()
    job.page.on("response", job.response)
    lines = job.crawl(["/", "/login"])
    assert [line["status"] for line in lines] == [None, None]
    assert job.reached is False
    # A reply from the target itself still counts.
    target = RelayReply("http://shop.lab.test:3000/", job.page.main_frame)
    target.status, target.status_text, target.headers = 200, "OK", {"content-type": "text/html"}
    job.opening = True
    job.response(target)
    assert job.reached is True


@pytest.mark.parametrize("argv, reason", [
    ([CHROME, "--headless", "--remote-debugging-pipe"], "profile_missing"),
    ([CHROME, "-no-sandbox"], "sandbox_off"),
    ([CHROME, "-remote-debugging-port=9222"], "debug_port"),
    ([CHROME, "-user-data-dir=/tmp/elsewhere"], "profile_outside"),
    ([CHROME, "-load-extension=/tmp/x"], "extension"),
])
def test_a2_a3_a_browser_line_with_no_profile_or_a_one_dash_switch_is_refused(st, tmp_path, monkeypatch, argv, reason):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    if reason != "profile_missing":
        argv = [*argv, f"--user-data-dir={job_tmp}/p"] if reason != "profile_outside" else argv
    monkeypatch.setattr(st, "PROC", proc_tree(tmp_path, 100, [(300, 100, argv)]))
    assert reason in st.read_back(str(job_tmp), root=100)
    # A child process (--type=...) carries no profile switch of its own and is not refused for it.
    child = tmp_path / "c"
    child.mkdir()
    monkeypatch.setattr(st, "PROC", proc_tree(child, 100, [(300, 100, clean(job_tmp)), (301, 300, [CHROME, "--type=renderer"])]))
    assert st.read_back(str(job_tmp), root=100) == []


def test_a4_a_space_joined_child_title_is_read_and_checked(st, tmp_path, monkeypatch):
    """Chromium rewrites a zygote child's title as one space-joined string with no NUL between its words."""
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(300, 100, clean(job_tmp))])
    folder = proc / "301"
    folder.mkdir()
    (folder / "stat").write_text("301 (x) S 300 0 0\n", encoding="ascii")
    (folder / "cmdline").write_bytes(CHROME.encode() + b" --type=renderer --no-sandbox --remote-debugging-port=9222\0\0\0")
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == ["debug_port", "sandbox_off"]
    # A line with an inner NUL is split on NUL alone, so a path with a space stays one word.
    (folder / "cmdline").write_bytes(CHROME.encode() + b"\0--type=renderer\0--lang=en US\0")
    assert st.read_back(str(job_tmp), root=100) == []


def test_a5_the_last_value_of_each_rewritten_switch_must_be_launch_args(st, tmp_path, monkeypatch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    origin = st.job_of(ARGS)[0]
    wanted = st.launch_args(origin)
    line = [CHROME, *wanted, f"--user-data-dir={job_tmp}/p"]
    monkeypatch.setattr(st, "PROC", proc_tree(tmp_path, 100, [(300, 100, line)]))
    assert st.read_back(str(job_tmp), root=100, wanted=wanted) == []
    for switch in ("--proxy-server=direct://", "--proxy-bypass-list=*", "--host-resolver-rules=MAP * 10.0.0.1",
                   "--disable-blink-features=FetchLaterAPI"):
        other = tmp_path / switch.split("=")[0].strip("-")
        other.mkdir()
        monkeypatch.setattr(st, "PROC", proc_tree(other, 100, [(300, 100, [*line, switch])]))
        assert st.read_back(str(job_tmp), root=100, wanted=wanted) == ["switch_changed"], switch


def test_a6_the_page_counts_are_read_after_the_context_closes(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.page = Page({"http://shop.lab.test:3000/": Response()})
    lines = job.crawl(["/"])
    # A request the page made late, as the context closed, is counted under the page open last.
    job.paused(session, paused(7))
    final = job.counted(lines)
    assert final[0]["requests"] == 1 and lines[0]["requests"] == 0


def test_a2_the_crash_handler_needs_no_profile_of_its_own(st, tmp_path, monkeypatch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    handler = "/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome_crashpad_handler"
    monkeypatch.setattr(st, "PROC", proc_tree(tmp_path, 100, [(300, 100, clean(job_tmp)),
                                                               (302, 300, [handler, "--monitor-self", "--database=/tmp/x"])]))
    assert st.read_back(str(job_tmp), root=100) == []


class FakeContext:
    def __init__(self):
        self.page = RelayPage()

    def set_default_timeout(self, ms):
        pass

    def route(self, pattern, handler):
        pass

    def new_page(self):
        return self.page

    def on(self, name, handler):
        pass

    def new_cdp_session(self, page):
        return Session(lambda: 0)

    def close(self):
        pass


class FakeBrowser:
    version = "156.0.8078.4"

    def new_browser_cdp_session(self):
        session = Session(lambda: 0)
        session.on = lambda name, handler: None
        return session

    def new_context(self, **options):
        return FakeContext()

    def close(self):
        pass


def test_a1_a_run_whose_every_page_got_the_relays_502_refuses_as_target_unreached(st, monkeypatch, tmp_path):
    """The reader's probe, end to end on fakes: before A1 it exited 0 with every status null."""
    import io

    monkeypatch.setattr(st, "_current", Waiting)
    driver = types.SimpleNamespace(_loop=Loop(st.browse.clock), chromium=types.SimpleNamespace(launch=lambda **kw: FakeBrowser()))
    module = types.ModuleType("patchright.sync_api")
    module.sync_playwright = lambda: types.SimpleNamespace(__enter__=None)

    class Driver:
        def __enter__(self):
            return driver

        def __exit__(self, *exc):
            return False

    module.sync_playwright = Driver
    monkeypatch.setitem(sys.modules, "patchright", types.ModuleType("patchright"))
    monkeypatch.setitem(sys.modules, "patchright.sync_api", module)
    monkeypatch.setattr(st, "read_back", lambda job_tmp, root=None, wanted=None: [])
    monkeypatch.setattr(st, "_browserforge_values", lambda seed: json.loads(json.dumps(STAND_IN)))
    origin, timeout, rate, seed, pages = st.job_of(ARGS)
    job = st.Crawl(origin, st.browse.clock() + 500, rate)
    out, err = io.StringIO(), io.StringIO()
    code = st._run(job, seed, pages, str(tmp_path), out, err)
    summary = json.loads(err.getvalue().splitlines()[-1])["summary"]
    assert code == st.browse.REFUSED and summary["refusal"] == "target_unreached" and job.reached is False
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [line["status"] for line in lines if line["kind"] == "page"] == [None, None]


# --- A page that answered but never finished loading, and a target no path of which answered ---------------


class SlowPage(RelayPage):
    """A page whose main frame answered 200 but whose load event never came in time, so goto raises, as Playwright's
    does past its timeout, after the response was reported."""

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        reply = RelayReply(url, self.main_frame)
        reply.status, reply.status_text, reply.headers = 200, "OK", {"content-type": "text/html"}
        self.handlers["response"](reply)
        raise TimeoutError("load did not fire")


def test_row_a_a_page_that_answered_but_loaded_late_keeps_its_status_and_says_it_did_not_load(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.page = SlowPage()
    job.page.on("response", job.response)
    [line] = job.crawl(["/"])
    assert line["status"] == 200 and line["loaded"] is False and line["title_sha256"] is None
    assert job.reached is True
    # A page that loaded says so, and one with no reply keeps null and not loaded.
    job2, _, _ = crawl(st, monkeypatch)
    job2.page = Page({"http://shop.lab.test:3000/": Response()})
    [loaded, none] = job2.crawl(["/", "/gone"])
    assert (loaded["status"], loaded["loaded"]) == (200, True) and (none["status"], none["loaded"]) == (None, False)


@pytest.mark.parametrize("switch", ["--disable-namespace-sandbox", "--disable-seccomp-filter-sandbox",
                                    "-disable-namespace-sandbox"])
def test_row_d_each_switch_that_takes_a_sandbox_layer_off_is_refused(st, tmp_path, monkeypatch, switch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    monkeypatch.setattr(st, "PROC", proc_tree(tmp_path, 100, [(300, 100, [*clean(job_tmp), switch])]))
    assert st.read_back(str(job_tmp), root=100) == ["sandbox_off"]


# --- A page the read-only wall answers itself ------------------


class WallPage(RelayPage):
    """A page the read-only wall answers itself: the relay's fixed 403, which a request carrying a cookie gets."""

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        reply = RelayReply(url, self.main_frame)
        reply.status, reply.status_text = 403, "Forbidden"
        self.handlers["response"](reply)
        return reply


def test_the_relays_own_answer_to_a_page_stops_the_job_in_its_own_word_and_opens_no_more_pages(st, monkeypatch):
    # Only the wall's 403 stops the job; the committed test above keeps a 502's next
    # page opening (test_the_crawl_opens_each_typed_path_and_nothing_else).
    job, _, _ = crawl(st, monkeypatch)
    job.page = WallPage()
    job.page.on("response", job.response)
    lines = job.crawl(["/", "/login", "/admin"])
    assert job.stopped == st.RELAY_REFUSED == "relay_refused"
    assert [line["status"] for line in lines] == [None, None, None]
    # Only the first page was asked for: the later ones are not sent behind a relay that refuses them.
    assert job.page.gotos.count("http://shop.lab.test:3000/") == 1 and not [g for g in job.page.gotos if "/login" in g or "/admin" in g]


def test_a_relay_502_never_stops_the_job(st, monkeypatch):
    # A guard beside the 403-only stop, which passes on the code before it too, since
    # no relay answer stopped the job there; held to pass by name, never to fail first.
    job, _, _ = crawl(st, monkeypatch)
    job.page = RelayPage()
    job.page.on("response", job.response)
    job.crawl(["/", "/login"])
    assert job.stopped is None
    assert "http://shop.lab.test:3000/login" in job.page.gotos


def test_past_the_request_cap_the_job_stops_in_its_own_word(st, monkeypatch):
    job, _, session = crawl(st, monkeypatch)
    job.current = "/"
    for n in range(st.browse.MAX_REQUESTS + 1):
        job.paused(session, paused(n, "http://cdn.other.test/x.js"))
    assert job.stopped == st.REQUEST_CAP == "request_cap"
    assert {m for m, _, _ in session.sent} == {"Fetch.failRequest"}


class MovedPage(Page):
    """A page whose address after the load is another path of the origin, as a redirect or a script leaves it."""

    def __init__(self, answers, lands):
        super().__init__(answers)
        self.url = lands


def test_a_page_that_moved_keeps_only_its_own_first_reply_and_no_title(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = MovedPage({"http://shop.lab.test:3000/": Response()}, "http://shop.lab.test:3000/elsewhere")
    job.main_status = None
    [line] = job.crawl(["/"])
    assert (line["loaded"], line["title_sha256"]) == (False, None)
    job2, _, _ = crawl(st, monkeypatch)
    job2.page = MovedPage({"http://shop.lab.test:3000/": Response()}, "http://shop.lab.test:3000/")
    [kept] = job2.crawl(["/"])
    assert (kept["status"], kept["loaded"]) == (200, True) and kept["title_sha256"] is not None


# --- more cases ------------------------------------------------------------


class NormalizedPage(RelayPage):
    """A page whose first reply and final address are the typed path as the browser normalizes it (%7E read as ~)."""

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        shown = url.replace("%7E", "~")
        reply = RelayReply(shown, self.main_frame)
        reply.status, reply.status_text, reply.headers = 200, "OK", {"content-type": "text/html"}
        self.handlers["response"](reply)
        self.url = shown
        return reply


def test_low_moved_compares_with_the_first_replys_address_not_the_typed_spelling(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = NormalizedPage()
    job.page.on("response", job.response)
    [line] = job.crawl(["/%7Euser"])
    assert (line["status"], line["loaded"]) == (200, True) and line["title_sha256"] is not None


def test_each_page_answered_in_the_relays_shape_says_its_shape_on_its_own_line(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = RelayPage()
    job.page.on("response", job.response)
    lines = job.crawl(["/", "/login"])
    assert [(line["status"], line["relay_shape"]) for line in lines] == [(None, 502), (None, 502)] and job.stopped is None
    job2, _, _ = crawl(st, monkeypatch)
    job2.page = Page({"http://shop.lab.test:3000/": Response()})
    [plain] = job2.crawl(["/"])
    assert plain["relay_shape"] is None


# --- A page that sets a cookie and redirects keeps the crawl ------


class CookieRedirectPage(RelayPage):
    """/account answers 302 with a cookie; the browser follows with it and the relay's read-only wall answers 403."""

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        first = RelayReply(url, self.main_frame)
        first.status, first.status_text, first.headers = 302, "Found", {"location": "/home", "set-cookie": "s=1"}
        self.handlers["response"](first)
        wall = RelayReply(url.replace("/account", "/home"), self.main_frame)
        wall.status, wall.status_text = 403, "Forbidden"
        self.handlers["response"](wall)
        return wall


def test_a_page_that_sets_a_cookie_and_redirects_stops_in_its_own_word_and_keeps_the_crawl(st, monkeypatch):
    from knight import parse

    job, _, _ = crawl(st, monkeypatch)
    job.page = CookieRedirectPage()
    job.page.on("response", job.response)
    lines = job.crawl(["/account", "/later"])
    assert (lines[0]["status"], lines[0]["relay_shape"], lines[0]["loaded"]) == (302, 403, False)
    assert job.stopped == "relay_refused" and lines[1]["status"] is None and lines[1]["relay_shape"] is None
    values = {"user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.4 Safari/537.36"}
    summary = {"kind": "summary", "pages": 2, "user_agent": values["user_agent"], "fingerprint_sha256": "a" * 64,
               "requests": sum(line["requests"] for line in lines), "milliseconds": 1, "stopped": job.stopped}
    data = b"".join(st.json.dumps(line).encode() + b"\n" for line in (*lines, summary))
    records = parse.stealth_crawl_v1(data)
    assert [r["path"] for r in records] == ["/account", "/later"] and records[0]["stopped"] == "relay_refused"


# --- more of the pacer and the jar -------------------------------------------------------


class StrayReplyPage(RelayPage):
    """/b opens while the page before it is still sending itself to /x: /x's 500 lands first, then /b's own 200, and
    /b's load runs out of time."""

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank" or not url.endswith("/b"):
            return None
        for path, status in (("/x", 500), ("/b", 200)):
            reply = RelayReply(url.replace("/b", path), self.main_frame)
            reply.status, reply.status_text, reply.headers = status, "", {"content-type": "text/html"}
            self.handlers["response"](reply)
        raise TimeoutError("load did not fire")


def test_a_reply_whose_chain_began_at_another_address_is_never_taken_for_the_page(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = StrayReplyPage()
    job.page.on("response", job.response)
    [line] = job.crawl(["/b"])
    assert (line["status"], line["loaded"]) == (200, False)


class DroppingSession(Session):
    """A session whose Fetch.continueRequest fails: the page dropped the request while the pacer held it."""

    def send(self, method, params):
        if method == "Fetch.continueRequest":
            raise RuntimeError("Invalid InterceptionId")
        super().send(method, params)


def test_a_request_dropped_while_the_pacer_held_it_is_never_counted(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    session = DroppingSession(clock)
    for n in range(3):
        job.paused(session, paused(n))
    assert job.sent.get("/", 0) == 0 and job.unattributed == 0


@pytest.mark.parametrize("path", ["/a/../b", "/a/./b", "/a/%2e%2e/b", "/a/..", "/a%3F/%2e%2e/b", "/a%23/%2e%2e/b"])
def test_the_driver_refuses_a_page_with_a_dot_part_before_anything_opens(st, path):
    with pytest.raises(st.browse.Refused, match=r"\. or \.\. part"):
        st.read_pages(json.dumps(["/", path]))
    assert st.read_pages(json.dumps(["/a..b", "/.well-known/x", "/v1.2/"])) == ["/a..b", "/.well-known/x", "/v1.2/"]


def test_a_request_is_counted_under_the_page_it_was_paused_for(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/a"

    class MovingSession(Session):
        """The crawl moves on to /b while the send waits."""

        def send(self, method, params):
            if method == "Fetch.continueRequest":
                job.current = "/b"
            super().send(method, params)

    job.paused(MovingSession(clock), paused(0))
    assert job.sent == {"/a": 1}


# --- Reach given back, L1, L4, L5, L7 -------------------


class FakeRoute:
    def __init__(self, url):
        self.request = type("Request", (), {"url": url})()
        self.aborted, self.continued = None, False

    def abort(self, why):
        self.aborted = why

    def continue_(self):
        self.continued = True


def test_the_route_sets_the_caps_word_when_it_sees_the_request_first(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.requests = st.browse.MAX_REQUESTS
    over = FakeRoute("http://shop.lab.test:3000/x.png")
    job.route(over)
    assert over.aborted == "blockedbyclient" and job.stopped == st.REQUEST_CAP == "request_cap"
    # Under the cap the route continues and sets no word.
    job2, _, _ = crawl(st, monkeypatch)
    under = FakeRoute("http://shop.lab.test:3000/x.png")
    job2.route(under)
    assert under.continued and job2.stopped is None


def test_the_jar_is_cleared_before_each_request_goes_on(st, monkeypatch):
    job, _, session = crawl(st, monkeypatch)
    job.current = "/"
    job.paused(session, paused(0))
    assert [(m, p) for m, p, _ in session.sent] == [("Storage.clearCookies", {"browserContextId": "ctx-1"}),
                                                    ("Fetch.continueRequest", {"requestId": "r0"})]


def test_with_no_jar_known_a_request_is_failed_and_never_sent(st, monkeypatch):
    job, _, session = crawl(st, monkeypatch)
    job.contexts.clear()
    job.current = "/"
    job.paused(session, paused(0))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"] and job.sent == {} and job.jar_failed == 1


def test_target_discovery_names_the_page_contexts_alone(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.target({"targetInfo": {"type": "page", "browserContextId": "ctx-2"}})
    job.target({"targetInfo": {"type": "iframe", "browserContextId": "ctx-3"}})
    job.target({"targetInfo": {"type": "page", "browserContextId": ""}})
    assert job.contexts == {"ctx-1", "ctx-2"}


class ScriptRefusedPage(Page):
    """A page one of whose own scripts the relay answers itself, as the read-only wall answers a script's POST."""

    def __init__(self, answers, job):
        super().__init__(answers)
        self.job = job

    def goto(self, url, timeout, wait_until="load"):
        if url != "about:blank":
            # The page's own request went on (the pacer counted it), and the relay answered it itself.
            self.job.sent[self.job.current] = self.job.sent.get(self.job.current, 0) + 1
            self.job.response(RelayReply(url + "app.js", None))
        return super().goto(url, timeout, wait_until)


def test_a_page_whose_own_request_the_relay_answered_keeps_its_title_and_says_the_count(st, monkeypatch):
    # One refused beacon does not cost a page its title; a count on the line says it.
    job, _, _ = crawl(st, monkeypatch)
    job.page = ScriptRefusedPage({"http://shop.lab.test:3000/": Response()}, job)
    [line] = job.crawl(["/"])
    assert (line["status"], line["loaded"], line["refused_requests"]) == (200, True, 1) and line["title_sha256"] is not None


def test_a_relay_answer_that_comes_after_the_line_is_counted_at_the_end(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = Page({"http://shop.lab.test:3000/": Response()})
    lines = job.crawl(["/"])
    assert lines[0]["refused_requests"] == 0
    # A late beacon the wall refused while the page unloaded, after its line was written.
    job.sent["/"] = 2
    job.current = "/"
    job.response(RelayReply("http://shop.lab.test:3000/beacon", None))
    [line] = job.counted(lines)
    assert (line["requests"], line["refused_requests"]) == (2, 1)


class CappingPage(Page):
    """A page whose own files fill the job's request cap while it loads, as one with 600 images does."""

    def __init__(self, answers, job):
        super().__init__(answers)
        self.job = job

    def goto(self, url, timeout, wait_until="load"):
        if url != "about:blank":
            self.job.stopped = self.job.stopped or "request_cap"
        return super().goto(url, timeout, wait_until)


def test_the_page_open_when_the_cap_is_met_is_not_read_whole(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = CappingPage({"http://shop.lab.test:3000/": Response()}, job)
    [line] = job.crawl(["/"])
    assert (line["status"], line["loaded"], line["title_sha256"]) == (200, False, None) and job.stopped == "request_cap"


class Failing(Session):
    """A browser session whose sends fail, as a context that closed under the pacer does."""

    def send(self, method, params):
        raise RuntimeError("Target closed")


def test_a_send_that_fails_in_the_pause_handler_leaves_the_request_unsent_and_uncounted(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    job.paused(Failing(clock), paused(0))
    assert job.sent == {} and job.unattributed == 0 and job.jar_failed == 1


class ClearFails(Session):
    """A browser session whose cookie clear fails, as one for a context that closed does, and whose other sends go."""

    def send(self, method, params):
        if method == "Storage.clearCookies":
            raise RuntimeError("No browser context with given id")
        super().send(method, params)


def test_a_jar_that_cannot_be_cleared_fails_the_request_and_says_so(st, monkeypatch):
    # The request is failed at once, not left paused, and the summary counts it.
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    session = ClearFails(clock)
    job.paused(session, paused(0))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"] and job.jar_failed == 1 and job.sent == {}


class RefusingPage(Page):
    """A page whose load refuses the job, as a target of a kind `TARGETS` leaves out does through the tripwire."""

    def __init__(self, answers, job):
        super().__init__(answers)
        self.job = job

    def goto(self, url, timeout, wait_until="load"):
        if url != "about:blank":
            self.job.refuse("target_worker")
        return super().goto(url, timeout, wait_until)


def test_a_job_refused_while_it_runs_opens_no_more_pages(st, monkeypatch):
    job, _, _ = crawl(st, monkeypatch)
    job.page = RefusingPage({"http://shop.lab.test:3000/": Response()}, job)
    job.crawl(["/", "/login", "/admin"])
    assert job.refusal == "target_worker"
    assert not [g for g in job.page.gotos if "/login" in g or "/admin" in g]


@pytest.mark.parametrize("switch", ["--no-proxy-server", "--proxy-pac-url=http://x/p.pac", "--proxy-auto-detect",
                                    "--host-rules=MAP * 10.0.0.9", "-host-rules=MAP * 10.0.0.9"])
def test_a_switch_that_moves_or_drops_the_proxy_rule_is_refused(st, tmp_path, monkeypatch, switch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(200, 100, ["node", "cli.js"]), (300, 200, [*clean(job_tmp), switch]),
                                     (301, 300, [CHROME, "--type=renderer"])])
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == ["proxy_switch"]


def test_a_command_line_that_is_there_and_cannot_be_read_is_refused(st, tmp_path, monkeypatch):
    job_tmp = tmp_path / "job"
    job_tmp.mkdir()
    proc = proc_tree(tmp_path, 100, [(200, 100, ["node", "cli.js"]), (300, 200, clean(job_tmp))])
    folder = proc / "301"
    folder.mkdir()
    (folder / "stat").write_text("301 (x y) S 300 0 0\n", encoding="ascii")
    (folder / "cmdline").mkdir()  # there, and not readable as a file
    monkeypatch.setattr(st, "PROC", proc)
    assert st.read_back(str(job_tmp), root=100) == ["cmdline_unread"]


# --- A page whose tab stops answering --------------------------------------------------------------
# A page such as <title>busy</title><script>setTimeout(function () { for (;;) {} }, 50)</script> loads, then holds its
# main thread: patchright's title() never returns, and no navigation of its tab ends within its step. The browser
# process still answers Page.getNavigationHistory at once. A tab that crashed, closed itself or never stands still fails the
# way out at once.

BUSY, NEXT = (f"http://shop.lab.test:3000{p}" for p in ("/busy", "/next"))


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class OpenPage(Page):
    """A page that answers and loads, with the handlers a fresh page is wired with."""

    def __init__(self, answers):
        super().__init__(answers)
        self.handlers, self.closed = {}, False

    def on(self, name, handler):
        self.handlers[name] = handler

    def close(self):
        self.closed = True


class HeldPage(OpenPage):
    """The busy page: it loads, then its script holds its thread. Its title() never returns (it raises here, so a read
    of it shows), and every navigation of its tab after the first runs out its step, as patchright's goto does."""

    def __init__(self, answers):
        super().__init__(answers)
        self.held = False

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if self.held:
            raise TimeoutError(f"Timeout {timeout}ms exceeded")
        self.held = True
        return self.answers.get(url)

    def title(self):
        raise AssertionError("the title was read from the page's own thread, which never answers")


class LostPage(OpenPage):
    """A page the crawl cannot leave: once it has loaded, every later navigation of its tab fails at once with
    `error`, as Playwright says it for a tab that crashed, closed itself or never stands still; its close fails too."""

    def __init__(self, answers, error):
        super().__init__(answers)
        self.error, self.loaded = error, False

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if self.loaded:
            raise RuntimeError(self.error)
        self.loaded = True
        return self.answers.get(url)

    def close(self):
        raise RuntimeError("Page.close: Target page, context or browser has been closed")


class FreshContext:
    """The context a fresh page is made in; each page's DevTools session answers its title. `popups` are pages a page
    opened while the fresh page was made; the context names each, as its page event does, and lists them."""

    def __init__(self, fresh, popups=(), job=None):
        self.fresh, self.sessions, self.made = fresh, [], 0
        self.popups, self.job = list(popups), job

    @property
    def pages(self):
        return [*self.popups, *([self.fresh] if self.made else [])]

    def new_page(self):
        self.made += 1
        for page in (*self.popups, self.fresh):
            self.job.popup(page)  # the context's page event, which comes while the new page is made
        return self.fresh

    def new_cdp_session(self, page):
        assert page is self.fresh
        self.sessions.append(BrowserTitle("Next"))
        return self.sessions[-1]


def test_the_title_of_a_page_whose_thread_is_held_is_read_from_the_browser(st, monkeypatch):
    """Failed before: the title was read with page.title(), on the page's own thread, so the busy page's read
    raised here (and never returned in the image), and its title was None."""
    job, clock, _ = crawl(st, monkeypatch)
    job.cdp = BrowserTitle("busy")
    job.page = HeldPage({BUSY: Response()})
    assert job.open("/busy") == (200, True, sha("busy"))
    assert job.cdp.sent == ["Page.getNavigationHistory"]


def test_a_page_with_no_title_hashes_the_empty_title_and_not_its_own_address(st, monkeypatch):
    """A page that sets no title hashes the empty text, as page.title() gave. The
    history's entry gives the title as the page set it, empty when none, though the tab's title is the address; the
    tab's title is never read. When the history cannot be read, no title is kept. Failed before: the title was
    read from the page, whose stand-in here never answers, so it was None."""
    job, clock, _ = crawl(st, monkeypatch)
    # A fresh stand-in tab for each open: a HeldPage's tab holds after its first load.
    job.page = HeldPage({BUSY: Response()})
    job.cdp = BrowserTitle("x/busy", url="http://x/busy", history="")
    assert job.open("/busy") == (200, True, sha(""))
    assert "Target.getTargetInfo" not in job.cdp.sent
    job.page = HeldPage({BUSY: Response()})
    job.cdp = BrowserTitle("busy", url="http://x/busy", history=None)
    assert job.open("/busy") == (200, True, None)
    assert "Target.getTargetInfo" not in job.cdp.sent


def test_a_held_page_is_closed_and_the_next_path_opens_on_a_fresh_page(st, monkeypatch):
    """Failed before: leave() let the timeout pass and the next goto ran on the held tab, which ran out its step,
    so /next got no status, and no line had a held key."""
    job, clock, _ = crawl(st, monkeypatch)
    job.cdp = BrowserTitle("busy")
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    held, fresh = HeldPage({BUSY: Response()}), OpenPage({NEXT: Response()})
    job.page, job.context = held, FreshContext(fresh, job=job)
    lines = job.crawl(["/busy", "/next"])
    assert [(x["path"], x["status"], x["loaded"], x["held"], x["title_sha256"]) for x in lines] == [
        ("/busy", 200, True, True, sha("busy")), ("/next", 200, True, False, sha("Next"))]
    # The held page cost its step: it was closed, and the next path opened on a fresh page of the same context.
    assert held.closed and held.gotos == [BUSY, "about:blank"] and job.context.made == 1 and job.page is fresh
    assert fresh.gotos == [NEXT, "about:blank"] and not fresh.closed
    # The fresh page is wired and disguised again, on its own DevTools session, which its title is read through.
    assert set(fresh.handlers) == {"response", "download", "filechooser", "dialog"}
    [session] = job.context.sessions
    assert session.sent == ["Emulation.setUserAgentOverride", "Target.getTargetInfo", "Page.getNavigationHistory"] and job.cdp is session
    data = "".join(json.dumps(line) + "\n" for line in (*lines, job.summary(lines, job.values))).encode()
    assert [r["held"] for r in parse.stealth_crawl_v1(data)] == [True, False]


@pytest.mark.parametrize("error", [
    "Page.goto: Page crashed",
    "Page.goto: Target page, context or browser has been closed",
    'Page.goto: Navigation to "about:blank" is interrupted by another navigation to "http://shop.lab.test:3000/busy?again"',
])
def test_a_page_the_crawl_cannot_leave_gives_up_its_tab_and_the_next_path_opens(st, monkeypatch, error):
    """Any failure of the way out but a timeout gives up the tab at once. Failed before in every
    case: leave() took any failure but a timeout as a page the next goto replaces, so every later goto ran on the lost
    tab and failed at once, /next read as unanswered, and no line had a held key."""
    job, clock, _ = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    lost, fresh = LostPage({BUSY: Response()}, error), OpenPage({NEXT: Response()})
    job.page, job.context = lost, FreshContext(fresh, job=job)
    lines = job.crawl(["/busy", "/next"])
    assert [(x["path"], x["status"], x["held"], x["title_sha256"]) for x in lines] == [
        ("/busy", 200, True, sha("Shop")), ("/next", 200, False, sha("Next"))]
    assert lines[1]["loaded"] is True and job.page is fresh and lost.gotos == [BUSY, "about:blank"]
    assert job.stopped is None and job.refused["page"] == 0


def test_a_timeout_of_a_step_the_deadline_cut_short_keeps_the_tab(st, monkeypatch):
    """A timeout counts only after a whole step, so an honest page near the deadline keeps its tab.
    Failed before: no line had a held key."""
    job, clock, _ = crawl(st, monkeypatch, budget=20.0)
    job.page, job.context = HeldPage({BUSY: Response()}), FreshContext(OpenPage({}))
    [line, _] = job.crawl(["/busy", "/next"])
    assert line["held"] is False and job.context.made == 0


def test_a_popup_opened_while_the_fresh_page_is_made_is_closed_and_the_fresh_page_kept(st, monkeypatch):
    """While renew() makes the fresh page the popup rule waits, then judges the
    context's pages, passing over the driver's own. Failed before: there was no renew()."""
    job, clock, _ = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    popup, fresh = OpenPage({}), OpenPage({NEXT: Response()})
    job.page, job.context = HeldPage({BUSY: Response()}), FreshContext(fresh, popups=[popup], job=job)
    job.crawl(["/busy", "/next"])
    assert popup.closed and not fresh.closed and job.page is fresh and job.refused["page"] == 1


# --- A fresh page that cannot be made, and handlers that meet a closed page ---------------------------

LAST = "http://shop.lab.test:3000/last"


class NoFreshPage(FreshContext):
    """A context in which no fresh page can be made (`at` "page"), or the fresh page cannot be disguised (`at`
    "disguise"), as a browser out of processes, or one whose new page's session fails, answers."""

    def __init__(self, fresh, at):
        super().__init__(fresh)
        self.at = at

    def new_page(self):
        if self.at == "page":
            raise RuntimeError("Target page, context or browser has been closed")
        self.made += 1
        return self.fresh

    def new_cdp_session(self, page):
        raise RuntimeError("Protocol error (Target.attachToTarget): Target closed")


@pytest.mark.parametrize("at", ["page", "disguise"])
def test_9_when_no_fresh_page_can_be_made_the_crawl_stops_as_page_held(st, monkeypatch, at):
    """Failed before: a new page that failed left the closed tab for the next goto
    and no stop word, so every later path read unanswered; and a disguise that failed raised out of the crawl, so the
    job ended in a traceback with no line."""
    job, clock, _ = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    held, fresh = HeldPage({BUSY: Response()}), OpenPage({NEXT: Response(), LAST: Response()})
    job.page, job.context = held, NoFreshPage(fresh, at)
    lines = job.crawl(["/busy", "/next", "/last"])
    assert [(x["path"], x["status"], x["loaded"], x["held"]) for x in lines] == [
        ("/busy", 200, True, True), ("/next", None, False, False), ("/last", None, False, False)]
    assert job.stopped == "page_held"
    # No address is asked after it: not on the held tab, not on a fresh page left undisguised.
    assert held.gotos == [BUSY, "about:blank"] and fresh.gotos == [] and held.closed
    data = "".join(json.dumps(line) + "\n" for line in (*lines, job.summary(lines, job.values))).encode()
    assert {r["stopped"] for r in parse.stealth_crawl_v1(data)} == {"page_held"}


# --- A call of the browser's driver that gives no answer -------------------------------------------------------------
# The relay gives a silent target 30 seconds and the crawl gives a page 30. When the relay's answer came just as the page's
# own time ran out, it interrupted the way out to about:blank, and the close of the tab given up for it never returned: no
# page opened after it, and the watchdog ended the job at 590 seconds with every page lost, the good ones too. Each test
# below failed before with "with no limit".


class SilentPage(OpenPage):
    """A page whose driver call named by `at` never returns; `loop` is the crawl's own."""

    def __init__(self, answers, loop, at):
        super().__init__(answers)
        self.loop, self.at = loop, at

    def goto(self, url, timeout, wait_until="load"):
        super().goto(url, timeout, wait_until)
        if self.at == ("leave" if url == "about:blank" else "open"):
            self.loop.never()
        return self.answers.get(url)

    def wait_for_load_state(self, state, timeout):
        if self.at == "settle":
            self.loop.never()

    def close(self):
        if self.at == "close":
            self.loop.never()
        super().close()


class SilentTitle(BrowserTitle):
    def __init__(self, loop):
        super().__init__()
        self.loop = loop

    def send(self, method, params=None):
        self.loop.never()


@pytest.mark.parametrize("at, first, seconds", [
    ("open", (None, False, None), 40), ("settle", (200, True, sha("Shop")), 15), ("title", (200, True, None), 10),
    ("leave", (200, True, sha("Shop")), 40)])
def test_a_call_that_gives_no_answer_costs_its_own_page_and_the_next_page_opens(st, monkeypatch, at, first, seconds):
    job, clock, _ = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    silent, fresh = SilentPage({BUSY: Response()}, job.loop, at), OpenPage({NEXT: Response()})
    if at == "title":
        job.cdp = SilentTitle(job.loop)
    job.page, job.context = silent, FreshContext(fresh, job=job)
    began = clock()
    lines = job.crawl(["/busy", "/next"])
    assert [(x["status"], x["loaded"], x["title_sha256"], x["held"]) for x in lines] == [(*first, True), (200, True, sha("Next"), False)]
    assert clock() - began == seconds and job.stopped is None and job.unanswered is False
    # The tab the driver gave no answer about is asked nothing more: it is closed, and the next path opens on a fresh one.
    assert silent.gotos == ([BUSY, "about:blank"] if at == "leave" else [BUSY]) and silent.closed and job.page is fresh
    assert job.loop.timers == []
    data = "".join(json.dumps(line) + "\n" for line in (*lines, job.summary(lines, job.values))).encode()
    assert [(r["held"], r["stopped"]) for r in parse.stealth_crawl_v1(data)] == [(True, None), (False, None)]


class Interrupted(OpenPage):
    """A page the relay answered as its time ran out, as the image showed it: the late reply interrupts the way out, and the
    close of the tab never answers, so the browser goes on listing it."""

    def __init__(self, loop):
        super().__init__({})
        self.loop = loop

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            raise RuntimeError('Page.goto: Navigation to "about:blank" is interrupted by another navigation')
        raise TimeoutError(f"Timeout {timeout}ms exceeded")

    def close(self):
        self.closed = True
        self.loop.never()


class Tabs(FreshContext):
    """A context that gives these pages one after another and lists every tab whose close has not answered."""

    def __init__(self, first, *fresh):
        super().__init__(None)
        self.tabs, self.coming = [first], list(fresh)

    @property
    def pages(self):
        return [tab for tab in self.tabs if isinstance(tab, Interrupted) or not tab.closed]

    def new_page(self):
        self.tabs.append(self.coming.pop(0))
        return self.tabs[-1]

    def new_cdp_session(self, page):
        return BrowserTitle("Next")


def test_a_tab_whose_close_never_answers_is_left_behind_and_never_taken_for_a_popup(st, monkeypatch):
    """The second silent page is the point: its fresh page met the first one's tab, still listed, as a popup, whose close
    never answered either, so the crawl stopped as page_held and the good page after it was never opened."""
    job, clock, _ = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    first, second, good = Interrupted(job.loop), Interrupted(job.loop), OpenPage({NEXT: Response()})
    job.page, job.context = first, Tabs(first, second, good)
    began = clock()
    lines = job.crawl(["/busy", "/busy?again", "/next"])
    assert [(x["status"], x["held"]) for x in lines] == [(None, True), (None, True), (200, False)]
    assert job.stopped is None and job.page is good and job.left_open == [first, second] and job.refused["page"] == 0
    assert clock() - began == 2 * st.ANSWER_SECONDS


class NumberedTabs(Tabs):
    """Tabs whose pages have ids of their own, as Chromium gives them; the first page's session has "tab-1"."""

    def new_cdp_session(self, page):
        session = BrowserTitle("Next")
        number = self.tabs.index(page) + 1
        answer = session.send
        session.send = lambda method, params=None: (
            {"targetInfo": {"targetId": f"tab-{number}"}} if method == "Target.getTargetInfo" else answer(method, params))
        return session


def test_what_a_tab_left_behind_still_asks_for_is_refused_and_in_no_pages_count(st, monkeypatch):
    """Failed before: a request counted under the page open now, whichever tab made it, so a page's line could say more
    requests than the page made."""
    job, clock, session = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")

    class Asking(OpenPage):
        def goto(self, url, timeout, wait_until="load"):
            if url == NEXT:
                # The old tab's page, the open page, and a frame inside the old tab, which has an id of its own.
                for n, frame in enumerate(("tab-1", "tab-2", "a-frame-of-tab-1")):
                    job.paused(session, {**paused(n), "frameId": frame})
            return super().goto(url, timeout, wait_until)

    first, good = Interrupted(job.loop), Asking({NEXT: Response()})
    job.page, job.context = first, NumberedTabs(first, good)
    job._disguise_page()
    assert job.tab == "tab-1"
    lines = job.counted(job.crawl(["/busy", "/next"]))
    assert [(x["held"], x["requests"], x["untyped_refused"]) for x in lines] == [(True, 0, 0), (False, 2, 0)]
    assert job.left_tabs == {"tab-1"} and job.tab == "tab-2" and job.left_refused == 1 and job.stopped is None
    assert [(m, p["requestId"]) for m, p, _ in session.sent if m.startswith("Fetch.")] == [
        ("Fetch.failRequest", "r0"), ("Fetch.continueRequest", "r1"), ("Fetch.continueRequest", "r2")]


def test_a_request_the_pacer_holds_as_its_tab_is_given_up_never_leaves(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/next"

    class GivesUpWhileClearing(Session):
        def send(self, method, params):
            super().send(method, params)
            if method == "Storage.clearCookies":
                job.left_tabs.add("tab-1")

    session = GivesUpWhileClearing(clock)
    job.paused(session, {**paused(1), "frameId": "tab-1"})
    assert job.sent == {} and job.left_refused == 1
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.failRequest"]


def test_a_tab_whose_id_cannot_be_read_leaves_the_crawl_as_it_was(st, monkeypatch):
    job, clock, session = crawl(st, monkeypatch)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    first, good = Interrupted(job.loop), OpenPage({NEXT: Response()})
    job.page, job.context = first, NumberedTabs(first, good)
    job.context.new_cdp_session = lambda page: Session(clock)  # each call answers None
    job._disguise_page()
    lines = job.crawl(["/busy", "/next"])
    assert [x["held"] for x in lines] == [True, False] and job.left_tabs == set() and job.stopped is None
    job.paused(session, paused(1))  # a request that names no frame is no left tab's
    assert job.left_refused == 0 and session.sent[-1][0] == "Fetch.continueRequest"


def test_no_limit_runs_past_the_watchdog_however_late_the_calls_fall(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch, budget=2.0)
    job.values = st.fingerprint(STAND_IN, "156.0.8078.4")
    ends = job.deadline + st.browse.DEADLINE_MARGIN - st.browse.WATCHDOG_MARGIN
    job.page = SilentPage({BUSY: Response()}, job.loop, "open")
    job.context = FreshContext(OpenPage({}), job=job)
    [line, last] = job.crawl(["/busy", "/next"])
    assert line["held"] is True and (last["status"], job.stopped) == (None, "rate_deadline")
    # The context and the browser give no answer as they close either: the lines are still printed before the watchdog.
    for _ in range(2):
        with pytest.raises(st.Unanswered), job.limited():
            job.loop.never()
    assert clock() < ends and max(job.loop.waits) <= st.browse.STEP_SECONDS + st.ANSWER_SECONDS


@pytest.mark.parametrize("reached", [True, False])
def test_the_output_is_written_before_the_browser_and_its_driver_close(st, monkeypatch, tmp_path, reached):
    """The driver's own exit has no limit: it waits for its process, up to 30 seconds for a browser that does not close, and
    the watchdog stands 20 after the deadline. Failed before: the lines were written after it, so at both closes there
    was no output yet, and the watchdog ended a finished crawl near its deadline with every page lost."""
    import io

    out, err, at, ends = io.StringIO(), io.StringIO(), [], []

    class Browser(FakeBrowser):
        def new_context(self, **options):
            context = FakeContext()
            if reached:
                context.page = OpenPage({"http://shop.lab.test:3000/": Response()})
            return context

        def close(self):
            at.append((out.getvalue(), err.getvalue()))

    class Driver:
        def __enter__(self):
            return types.SimpleNamespace(_loop=Loop(st.browse.clock), chromium=types.SimpleNamespace(launch=lambda **kw: Browser()))

        def __exit__(self, *exc):
            at.append((out.getvalue(), err.getvalue()))
            with pytest.raises(SystemExit) as ended:  # the watchdog comes while the driver still waits
                st._overrun(job, err)
            ends.append(ended.value.code)

    module = types.ModuleType("patchright.sync_api")
    module.sync_playwright = Driver
    monkeypatch.setitem(sys.modules, "patchright", types.ModuleType("patchright"))
    monkeypatch.setitem(sys.modules, "patchright.sync_api", module)
    monkeypatch.setattr(st, "_current", Waiting)
    monkeypatch.setattr(st, "read_back", lambda job_tmp, root=None, wanted=None: [])
    monkeypatch.setattr(st, "_browserforge_values", lambda seed: json.loads(json.dumps(STAND_IN)))
    monkeypatch.setattr(st.os, "_exit", sys.exit)  # as the real one, it does not return
    origin, timeout, rate, seed, pages = st.job_of(ARGS)
    job = st.Crawl(origin, st.browse.clock() + 500, rate)
    code = st._run(job, seed, pages, str(tmp_path), out, err)
    whole = (out.getvalue(), err.getvalue())
    assert at == [whole, whole] and len(parse.stealth_crawl_v1(whole[0].encode())) == 2
    # The watchdog adds no overrun summary to it and ends the job with the code it had.
    assert ends == [code] == [0 if reached else st.browse.REFUSED] and len(whole[1].splitlines()) == 1
    assert json.loads(whole[1])["summary"]["tabs_left_open"] == 0


@pytest.mark.parametrize("said", [0, 4, None])
def test_an_error_of_the_drivers_exit_changes_no_code_once_the_output_is_written(st, monkeypatch, said):
    """Failed before: an error out of the driver's exit ended a finished crawl in a traceback, exit 1."""

    def failing(job, *rest):
        job.said = said
        raise RuntimeError("the driver ended badly")

    monkeypatch.setattr(st, "_run", failing)
    origin, timeout, rate, seed, pages = st.job_of(ARGS)
    if said is None:
        with pytest.raises(RuntimeError, match="ended badly"):
            st.run(origin, timeout, rate, seed, pages, None, None)
    else:
        assert st.run(origin, timeout, rate, seed, pages, None, None) == said


def test_the_watchdog_still_ends_a_job_that_has_written_nothing_as_an_overrun(st, monkeypatch):
    import io

    ends, err = [], io.StringIO()
    monkeypatch.setattr(st.os, "_exit", ends.append)
    st._overrun(crawl(st, monkeypatch)[0], err)
    assert ends == [st.browse.REFUSED] and json.loads(err.getvalue())["summary"]["refusal"] == "deadline_overrun"


def test_no_request_leaves_once_the_pages_are_counted(st, monkeypatch):
    """A tab whose close never answered may ask for more while the browser closes. Failed before: the request left, the
    relay counted one more than the lines say, and the harness refused the finished crawl."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    job.paused(session, paused(1))
    job.over = True
    before = dict(job.sent)
    job.paused(session, paused(2))
    assert job.sent == before == {"/": 1} and job.stopped is None
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.continueRequest", "Fetch.failRequest"]


def test_a_request_held_by_the_pacer_as_the_pages_are_counted_never_leaves(st, monkeypatch):
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"

    class EndsWhileClearing(Session):
        def send(self, method, params):
            super().send(method, params)
            if method == "Storage.clearCookies":
                job.over = True

    session = EndsWhileClearing(clock)
    job.paused(session, paused(1))
    assert job.sent == {} and [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.failRequest"]


@pytest.mark.parametrize("fails", [False, True])
def test_a_request_on_its_way_out_as_the_pages_are_counted_is_in_its_pages_count(st, monkeypatch, fails):
    """Failed before: it was counted once its send had returned, so a count read meanwhile was one under the relay's."""
    job, clock, _ = crawl(st, monkeypatch)
    job.current, read = "/", []

    class ReadsMeanwhile(Session):
        def send(self, method, params):
            super().send(method, params)
            if method == "Fetch.continueRequest":
                read.append(job.counted([{"path": "/"}])[0]["requests"])
                if fails:
                    raise RuntimeError("Invalid InterceptionId.")

    job.paused(ReadsMeanwhile(clock), paused(1))
    # One that never left is taken back.
    assert read == [1] and job.sent == {"/": 0 if fails else 1}


class Gone:
    """A dialog, a download and a popup of a page already closed: each call on it raises."""

    def _gone(self, *args):
        raise RuntimeError("Target page, context or browser has been closed")

    dismiss = cancel = close = _gone


def test_7_a_handler_that_meets_a_closed_page_raises_nothing(st, monkeypatch):
    """Failed before: the dialog's dismiss, the download's cancel and the
    popup's close were unguarded, and Playwright raises a handler's error at the driver's next call, the fresh page or
    the close at the end. The route needs no guard: patchright 1.64.4 lets a route's call go when its page has closed
    (Route._race_with_page_close), and skips the handler once close was called (BrowserContext._on_route)."""
    job, clock, _ = crawl(st, monkeypatch)
    page = OpenPage({})
    job.page = page
    job._wire_page(page)
    page.handlers["dialog"](Gone())
    job.download(Gone())
    job.popup(Gone())
    assert job.refused["download"] == 1 and job.refused["page"] == 1


class RecordingContext:
    """A context that records the page handlers each page it makes is given."""

    def __init__(self):
        self.made = []

    @property
    def pages(self):
        return self.made[-1:]

    def set_default_timeout(self, ms):
        pass

    def route(self, pattern, handler):
        pass

    def on(self, name, handler):
        pass

    def new_page(self):
        self.made.append(OpenPage({}))
        return self.made[-1]

    def new_cdp_session(self, page):
        return BrowserTitle()


def _wire_page_events():
    """The event names browse.Job.wire hands to its page's `.on(...)`, read from browse.py's own source."""
    tree = ast.parse((ROOT / "containers/browser" / "browse.py").read_text(encoding="utf-8"))
    [wire] = [f for c in tree.body if isinstance(c, ast.ClassDef) and c.name == "Job" for f in c.body
              if isinstance(f, ast.FunctionDef) and f.name == "wire"]
    return {n.args[0].value for n in ast.walk(wire) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == "on" and isinstance(n.func.value, ast.Attribute) and n.func.value.attr == "page"}


def test_11_the_first_page_and_every_fresh_page_take_browse_wires_handlers(st, monkeypatch):
    """Failed before: the first page took browse.Job.wire's own handlers and the fresh page a list
    written a second time in renew(), or each page also took a crash handler, which browse.Job.wire has not."""
    theirs = _wire_page_events()
    assert theirs >= {"response", "download", "filechooser", "dialog"}
    job, clock, _ = crawl(st, monkeypatch)
    context = RecordingContext()
    job.disguise(context, st.fingerprint(STAND_IN, "156.0.8078.4"))
    job.renew()
    first, fresh = context.made
    assert job.page is fresh and set(first.handlers) == set(fresh.handlers) == theirs
    assert first.handlers["dialog"] is fresh.handlers["dialog"]


def test_a_held_last_page_is_not_replaced(st, monkeypatch):
    """Failed before: a held last page was closed and a fresh page made for no path."""
    job, clock, _ = crawl(st, monkeypatch)
    job.page, job.context = HeldPage({BUSY: Response()}), FreshContext(OpenPage({}))
    [line] = job.crawl(["/busy"])
    assert line["held"] is True and job.context.made == 0 and job.stopped is None


class FailingCloseContext(FakeContext):
    """The context of an end-to-end run whose close fails, as one of a browser already gone does."""

    def new_cdp_session(self, page):
        return BrowserTitle()

    def close(self):
        raise RuntimeError("Target page, context or browser has been closed")


@pytest.mark.parametrize("answers", [True, False])
def test_a_close_that_fails_at_the_end_leaves_the_lines_whole(st, monkeypatch, tmp_path, answers):
    """Failed before: context.close() and browser.close() were
    unguarded, so a browser gone at the job's last step lost a whole and honest crawl in a traceback. One that gives no
    answer cost the same, at the watchdog."""
    import io

    clock = Clock()
    loop = Loop(clock)
    monkeypatch.setattr(st.browse, "clock", clock)
    monkeypatch.setattr(st, "_current", Waiting)

    class SilentCloseContext(FailingCloseContext):
        def close(self):
            loop.never()

    class GoneBrowser(FakeBrowser):
        def new_context(self, **options):
            return FailingCloseContext() if answers else SilentCloseContext()

        def close(self):
            if not answers:
                loop.never()
            raise RuntimeError("Browser has been closed")

    driver = types.SimpleNamespace(_loop=loop, chromium=types.SimpleNamespace(launch=lambda **kw: GoneBrowser()))

    class Driver:
        def __enter__(self):
            return driver

        def __exit__(self, *exc):
            return False

    module = types.ModuleType("patchright.sync_api")
    module.sync_playwright = Driver
    monkeypatch.setitem(sys.modules, "patchright", types.ModuleType("patchright"))
    monkeypatch.setitem(sys.modules, "patchright.sync_api", module)
    monkeypatch.setattr(st, "read_back", lambda job_tmp, root=None, wanted=None: [])
    monkeypatch.setattr(st, "_browserforge_values", lambda seed: json.loads(json.dumps(STAND_IN)))
    origin, timeout, rate, seed, pages = st.job_of(ARGS)
    job = st.Crawl(origin, st.browse.clock() + 500, rate)
    out, err = io.StringIO(), io.StringIO()
    st._run(job, seed, pages, str(tmp_path), out, err)
    records = parse.stealth_crawl_v1(out.getvalue().encode())
    assert [r["path"] for r in records] == ["/", "/login"]


# --- only typed paths are opened -----------------------


def load_of(n, path, kind="Document", hop=False, frame="F"):
    """A paused request as Fetch.requestPaused gives it: a page load (`kind` Document) of any frame or popup, or another
    resource, and with `hop` a redirect hop, which names the request whose redirect caused it."""
    params = {"requestId": f"r{n}", "frameId": frame, "resourceType": kind,
              "request": {"method": "GET", "url": "http://shop.lab.test:3000" + path}}
    if hop:
        params["redirectedRequestId"] = f"r{n - 1}"
    return params


@pytest.mark.parametrize("params", [
    load_of(1, "/logout"),  # a script's location, a meta refresh or a popup's first load: a page load of the top frame
    load_of(2, "/logout", frame="child"),  # an <iframe src> on the origin
    load_of(3, "/elsewhere", hop=True),  # the typed page's own redirect to another path
    load_of(4, "/other.png", kind="Image", hop=True),  # a file's redirect hop to another path
], ids=["page-load", "frame", "page-redirect", "file-redirect"])
def test_a_request_to_a_path_nobody_typed_is_failed_before_it_is_sent_and_counted(st, monkeypatch, params):
    """Failed before: the pause handler read no resource type and no redirect, so each was paced, its jar cleared
    and continued, and the job had no count of them."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/a"
    job.paused(session, params)
    assert [(m, p.get("requestId")) for m, p, _ in session.sent] == [("Fetch.failRequest", params["requestId"])]
    assert job.untyped == {"/a": 1} and job.sent == {} and job.next_slot is None


def test_the_typed_page_its_hop_back_to_itself_and_its_files_still_go(st, monkeypatch):
    """The rule stops no request the crawl needs: the typed page's own load, a redirect back to it as the browser
    spells it, and the files the page asks for are paced and continued as before. Failed before for the count
    alone: the job had no untyped count."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/a?x=1"
    for params in (load_of(1, "/a?x=1"), load_of(2, "/a?x=%31", hop=True), load_of(3, "/app.js", kind="Script"),
                   paused(4)):
        job.paused(session, params)
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.continueRequest"] * 4
    assert job.untyped == {} and job.sent == {"/a?x=1": 4}


def test_a_page_load_with_no_typed_page_open_is_failed_and_counted_apart(st, monkeypatch):
    """Failed before: with no page open a page load was paced and continued, counted as an unattributed request."""
    job, clock, session = crawl(st, monkeypatch)
    job.paused(session, load_of(1, "/"))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"]
    assert job.untyped_unattributed == 1 and job.unattributed == 0 and job.untyped == {}


class HopPage(RelayPage):
    """/account answers 302 to /welcome. As Chromium does, the page's load and then its redirect hop are paused at the
    job's pause handler; the load fails when the hop is failed, and lands on /welcome when the hop goes on."""

    def __init__(self, job, session):
        super().__init__()
        self.job, self.session = job, session

    def goto(self, url, timeout, wait_until="load"):
        self.gotos.append(url)
        if url == "about:blank":
            return None
        self.job.paused(self.session, {"requestId": "nav", "frameId": "F", "resourceType": "Document",
                                       "request": {"method": "GET", "url": url}})
        first = RelayReply(url, self.main_frame)
        first.status, first.status_text, first.headers = 302, "Found", {"location": "/welcome"}
        self.handlers["response"](first)
        there = url.replace("/account", "/welcome")
        self.job.paused(self.session, {"requestId": "hop", "redirectedRequestId": "nav", "frameId": "F",
                                       "resourceType": "Document", "request": {"method": "GET", "url": there}})
        if self.session.sent[-1][0] == "Fetch.failRequest":
            raise RuntimeError("net::ERR_BLOCKED_BY_CLIENT")
        landed = RelayReply(there, self.main_frame)
        landed.status, landed.status_text, landed.headers = 200, "OK", {"content-type": "text/html"}
        self.handlers["response"](landed)
        self.url = there
        return landed


def test_a_typed_path_that_only_redirects_says_so_and_its_hop_never_leaves(st, monkeypatch):
    """Failed before: the hop to /welcome was continued, so the browser opened a path other than the open page's
    own, and the line,
    status 302 and not loaded, read as a page that moved, with nothing to say a request was stopped."""
    job, clock, session = crawl(st, monkeypatch)
    job.page = HopPage(job, session)
    job.page.on("response", job.response)
    [line] = job.crawl(["/account"])
    assert [(m, p["requestId"]) for m, p, _ in session.sent if m.startswith("Fetch.")] == [
        ("Fetch.continueRequest", "nav"), ("Fetch.failRequest", "hop")]
    assert (line["status"], line["loaded"], line["title_sha256"]) == (302, False, None)
    assert (line["requests"], line["untyped_refused"]) == (1, 1)
    # As the parser reads it: the count is on the record, beside the first reply.
    end = job.summary([line], st.fingerprint(STAND_IN, "156.0.8078.4"))
    [kept] = parse.stealth_crawl_v1("".join(json.dumps(x) + "\n" for x in (line, end)).encode())
    assert (kept["status"], kept["loaded"], kept["requests"], kept["untyped_refused"]) == (302, False, 1, 1)


def test_the_count_is_read_again_after_the_context_closes(st, monkeypatch):
    """A page load a page's timer makes as it closes is counted under it, as its requests are.
    Failed before: counted() wrote no untyped count."""
    job, clock, session = crawl(st, monkeypatch)
    job.page = Page({"http://shop.lab.test:3000/": Response()})
    lines = job.crawl(["/"])
    job.paused(session, load_of(9, "/late"))
    assert lines[0]["untyped_refused"] == 0 and job.counted(lines)[0]["untyped_refused"] == 1


# --- the pacer spaces the sends, and sets the next slot after one -------


class NestingSession(Session):
    """A session whose first Storage.clearCookies runs a second paused request's whole turn before it returns, as
    patchright's sync driver runs the next event's handler inside a waiting call (read in the pinned driver's
    _connection.py and _sync_base.py). It was not seen in the image: this test shows the order of the
    session's calls and the slot the pacer sets when it happens."""

    def __init__(self, clock, job):
        super().__init__(clock)
        self.job, self.nested = job, False

    def send(self, method, params):
        super().send(method, params)
        if method == "Storage.clearCookies" and not self.nested:
            self.nested = True
            self.job.paused(self, paused(1))


def test_a_request_whose_turn_another_ran_inside_its_jar_clear_still_leaves_an_interval_apart(st, monkeypatch):
    """Failed before: request 0 took its slot at 1000.0 and set the next to 1000.2 before its clear, request 1
    ran inside that clear, waited to 1000.2 and went on, and request 0 went on right after it, at 1000.2 too.
    Request 0 sees that a request left while its jar was cleared, waits one interval past it, clears the jar again so
    nothing set meanwhile rides on it, and goes on at 1000.4, and the next slot is set from that send.
    Request 0's second clear is at 1000.4."""
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    session = NestingSession(clock, job)
    job.paused(session, paused(0))
    calls = [(method, params.get("requestId"), round(at, 6)) for method, params, at in session.sent]
    assert calls == [("Storage.clearCookies", None, 1000.0), ("Storage.clearCookies", None, 1000.2),
                     ("Fetch.continueRequest", "r1", 1000.2), ("Storage.clearCookies", None, 1000.4),
                     ("Fetch.continueRequest", "r0", 1000.4)]
    sends = [at for method, _, at in session.sent if method == "Fetch.continueRequest"]
    assert min(b - a for a, b in zip(sends, sends[1:], strict=False)) >= job.interval - 1e-9
    assert abs(job.last_left - 1000.4) < 1e-9 and abs(job.next_slot - 1000.6) < 1e-9
    assert job.sent == {"/": 2} and job.stopped is None


class SlowSend(Session):
    """A session whose Fetch.continueRequest takes half a second to return."""

    def send(self, method, params):
        super().send(method, params)
        if method == "Fetch.continueRequest":
            self.clock.now += 0.5


def test_the_next_slot_is_counted_from_the_moment_a_send_returned(st, monkeypatch):
    """After Fetch.continueRequest returns, the next slot is at least one interval past that moment.
    Failed before: the next slot was set before the send, at 1000.2, so the next request went on at 1000.5,
    the moment the slow send returned."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    session = SlowSend(clock)
    job.paused(session, paused(0))
    assert abs(job.next_slot - 1000.7) < 1e-9
    job.paused(session, paused(1))
    sends = [at for method, _, at in session.sent if method == "Fetch.continueRequest"]
    assert [round(at, 6) for at in sends] == [1000.0, 1000.7]


# --- what a page asks for beside itself -----


class NestingThree(NestingSession):
    """NestingSession with one step more: request 0's Fetch.continueRequest runs a third request's whole turn before it
    returns, as the driver may run a handler inside the send, which is a waiting call too."""

    def __init__(self, clock, job):
        super().__init__(clock, job)
        self.third = False

    def send(self, method, params):
        super().send(method, params)
        if method == "Fetch.continueRequest" and params.get("requestId") == "r0" and not self.third:
            self.third = True
            self.job.paused(self, paused(2))


def test_a_request_run_inside_anothers_send_still_leaves_an_interval_after_it(st, monkeypatch):
    """Failed before: the moment request 0 left was written only after its
    send returned, so request 2, run inside that send, saw request 1's moment, waited for none and went on at 1000.4
    beside request 0. The moment is written just before the send too, so the three go 0.2 apart."""
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    session = NestingThree(clock, job)
    job.paused(session, paused(0))
    sends = [(params["requestId"], round(at, 6)) for method, params, at in session.sent if method == "Fetch.continueRequest"]
    assert sends == [("r1", 1000.2), ("r0", 1000.4), ("r2", 1000.6)]
    assert job.sent == {"/": 3} and job.stopped is None


class SetsCookieWhileWaiting(Session):
    """A session that writes down, at each send, whether a cookie set since the last clear is in the jar: a reply that
    lands while the pacer waits sets one (the clock's sleep stands in for that wait)."""

    def __init__(self, clock):
        super().__init__(clock)
        self.jar = False
        self.carried = []
        sleep = clock.sleep

        def waiting(seconds):
            sleep(seconds)
            self.jar = True

        clock.sleep = waiting

    def send(self, method, params):
        super().send(method, params)
        if method == "Storage.clearCookies":
            self.jar = False
        if method == "Fetch.continueRequest":
            self.carried.append(self.jar)


def test_the_pacer_waits_first_and_clears_the_jar_last(st, monkeypatch):
    """Failed before: the wait for the last send stood between the jar's
    clear and the send, so a cookie a reply set meanwhile rode on the request, and on a page's own load the relay's
    refusal would stop the crawl as relay_refused. No wait stands between the clear and the send."""
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    session = SetsCookieWhileWaiting(clock)
    monkeypatch.setattr(st, "sleep", clock.sleep)
    job.paused(session, paused(0))
    # The second request's slot comes at once (its reserved turn is moved back), so only the wait for the last send
    # stands before it, as when another request ran inside its turn.
    job.next_slot = clock()
    job.paused(session, paused(1))
    assert session.carried == [False, False]
    assert [round(at, 6) for m, _, at in session.sent if m == "Fetch.continueRequest"] == [1000.0, 1000.2]


@pytest.mark.parametrize("kind", [None, "Bogus", "WebSocket", "SignedExchange", "CSPViolationReport", "Preflight"])
def test_a_request_of_a_kind_off_the_list_is_failed_before_it_is_sent_and_counted(st, monkeypatch, kind):
    """Failed before: the pause handler read no kind but Document, so a request
    of any other kind, or of none, was paced and sent, and nothing counted it. Other is listed, and is
    held by its own test below."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    params = paused(0, kind=kind)
    if kind is None:
        del params["resourceType"]
    job.paused(session, params)
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"]
    assert job.kind_refused == 1 and job.sent == {} and job.next_slot is None and job.untyped == {}


def test_the_kinds_a_page_of_the_site_loads_still_go(st, monkeypatch):
    """The list, by name, and each of its kinds but Document (which goes_untyped holds to the open page) continued and
    counted in the page's requests. Failed before: the driver had no PASSED. Fetch and Prefetch
    are off the list, and Other is on it."""
    assert st.PASSED == {"Document", "Stylesheet", "Image", "Media", "Font", "Script", "TextTrack", "XHR", "EventSource",
                         "Manifest", "Ping", "Other"}
    assert not st.PASSED & st.PREFETCH
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    kinds = sorted(st.PASSED - {"Document"})
    for n, kind in enumerate(kinds):
        job.paused(session, paused(n, kind=kind))
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.continueRequest"] * len(kinds)
    assert job.sent == {"/": len(kinds)} and job.kind_refused == 0


@pytest.mark.parametrize("path", ["/logout", "/a"])
def test_a_prefetch_is_failed_before_it_is_sent_and_counted_as_a_page_load(st, monkeypatch, path):
    """In Chromium 156 a prefetch comes as Fetch, and nothing else does, so a page's
    <link rel="prefetch" href="/logout"> is failed before it is sent and counted on the open page's line, whatever its
    address, the open page's own included. Failed before: Fetch was on PASSED, so the prefetch was paced and sent
    and counted in the page's requests."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/a"
    job.paused(session, load_of(5, path, kind="Fetch"))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"]
    assert job.untyped == {"/a": 1} and job.sent == {} and job.kind_refused == 0 and job.next_slot is None


def test_a_scripts_own_fetch_comes_as_xhr_and_still_goes(st, monkeypatch):
    """What a page asks for beside itself still leaves: a script's fetch of another path comes as XHR, and goes on and is
    counted in the page's requests. A guard: it fails if the prefetch rule reaches a script's
    own request."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/a"
    job.paused(session, load_of(5, "/logout", kind="XHR"))
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.continueRequest"]
    assert job.sent == {"/a": 1} and job.untyped == {}


def test_kind_other_goes_and_a_word_off_the_list_or_none_is_failed(st, monkeypatch):
    """A worker's main script, a JSON module and a favicon come as Other, which goes on.
    An unknown word, or none, is failed and counted. Failed before: Other was off the list, so it was failed."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = "/"
    job.paused(session, paused(0, url="http://shop.lab.test:3000/favicon.ico", kind="Other"))
    bogus, bare = paused(1, kind="Bogus"), paused(2)
    del bare["resourceType"]
    job.paused(session, bogus)
    job.paused(session, bare)
    assert [(m, p.get("requestId")) for m, p, _ in session.sent if m.startswith("Fetch.")] == [
        ("Fetch.continueRequest", "r0"), ("Fetch.failRequest", "r1"), ("Fetch.failRequest", "r2")]
    assert job.sent == {"/": 1} and job.kind_refused == 2


class StopsInsideClear(Session):
    """A session whose first Storage.clearCookies runs another request's turn, and that request meets the job's request
    cap, so the job stops inside this request's clear."""

    def __init__(self, clock, job):
        super().__init__(clock)
        self.job, self.nested = job, False

    def send(self, method, params):
        super().send(method, params)
        if method == "Storage.clearCookies" and not self.nested:
            self.nested = True
            self.job.paused(self, paused(1))


def test_a_request_whose_job_stopped_inside_its_jar_clear_is_failed_not_sent(st, monkeypatch):
    """Another request run inside this one's cookie clear sets the stop word, here the
    request cap. Failed before: this request did not look again, and was sent after the job had stopped."""
    job, clock, _ = crawl(st, monkeypatch)
    job.current = "/"
    job.ledger_count = st.browse.MAX_REQUESTS - 1
    session = StopsInsideClear(clock, job)
    job.paused(session, paused(0))
    assert job.stopped == "request_cap"
    assert [(m, p.get("requestId")) for m, p, _ in session.sent] == [
        ("Storage.clearCookies", None), ("Fetch.failRequest", "r1"), ("Fetch.failRequest", "r0")]
    assert job.sent == {}


@pytest.mark.parametrize("typed, there", [
    ("/a/b", "/a%2Fb"),
    ("/a%2Fb", "/a/b"),
    ("/s?q=a%26b", "/s?q=a&b"),
    ("/s?q=a&b", "/s?q=a%26b"),
    ("/s?q=a%3Db", "/s?q=a=b"),
])
def test_a_hop_to_an_escape_a_server_may_read_as_another_address_is_failed(st, monkeypatch, typed, there):
    """Failed before: is_typed read every escape on both sides, so /a%2Fb was
    /a/b and ?q=a%26b was ?q=a&b, and the hop went on. Only an escape of a letter, a digit or -._~ is read."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = typed
    job.paused(session, load_of(1, there, hop=True))
    assert [m for m, _, _ in session.sent] == ["Fetch.failRequest"] and job.untyped == {typed: 1}


@pytest.mark.parametrize("typed, sent", [
    ("/%7Euser", "/~user"),
    ("/%7euser", "/~user"),
    ('/a"b', "/a%22b"),
    ("/a?x=%31", "/a?x=1"),
    ("/s?q=a%2fb", "/s?q=a%2Fb"),
])
def test_the_open_pages_own_load_as_the_browser_spells_it_still_goes(st, monkeypatch, typed, sent):
    """The stricter comparison still knows the open page in the browser's own spelling: an escaped letter, digit or
    -._~, a character the browser escapes itself, and an escape's hex in either case. A guard: it passed before too."""
    job, clock, session = crawl(st, monkeypatch)
    job.current = typed
    job.paused(session, load_of(1, sent))
    assert [m for m, _, _ in session.sent if m.startswith("Fetch.")] == ["Fetch.continueRequest"] and job.untyped == {}
