"""containers/browser/apimap.py, the browser API mapper, driven offline through a fake Playwright: the fixed
fake sign-in it plants, the stub that lets through only a credential-free same-origin GET of five types and answers
everything else itself, the lines it prints for api_map_v1, and the walls it shares with browse.py.

No Docker and no browser: a fake browser emits the requests a page would make, as DevTools pauses them, and records
what the mapper told it to do with each.
"""

import ast
import base64
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import types
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from livelab import lab_tools  # noqa: F401 (the debut tools in each live lab test's home, as every live module has them)

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
APIMAP = ROOT / "containers/browser" / "apimap.py"
ORIGIN = "http://shop.lab.test:3000"
ARGV = ["--address", "10.20.30.40", "--host", "shop.lab.test", "--port", "3000", "--scheme", "http", "--timeout", "300"]


def load():
    spec = importlib.util.spec_from_file_location("apimap_under_test", APIMAP)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def apimap(tmp_path):
    mod = load()
    mod.browse.ADDRESSES = tmp_path / "no list of addresses"  # never this machine's own, whose addresses come and go
    return mod


# --- a fake Playwright ----------------------------------------------------------------------------------------------


def reply(status, status_text, headers):
    """A response as Playwright gives one: its status, its reason and its headers, names lower-cased."""
    return types.SimpleNamespace(status=status, status_text=status_text, headers=headers)


class Session:
    def __init__(self):
        self.handlers, self.sent = {}, []

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def send(self, method, params=None):
        self.sent.append((method, params))

    def emit(self, event, params):
        for handler in self.handlers.get(event, []):
            handler(params)


class Page:
    def __init__(self, world):
        self.world, self.handlers, self.main_frame = world, {}, object()

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def goto(self, url, timeout=None, wait_until=None):
        """Each request the page makes while it loads, paused in turn. A page's `late` requests come while the next
        load starts, as a timer of a page still alive does; a load of about:blank answers with no response."""
        path = "about:blank" if url == "about:blank" else url[len(ORIGIN):]
        self.world.opened.append(path)
        pending, self.world.pending = self.world.pending, self.world.late.get(path, [])
        for params in [*pending, *self.world.during.get(path, [])]:
            before = len(self.world.session.sent)
            self.world.session.emit("Fetch.requestPaused", params)
            sent = self.world.session.sent[before:]
            self.world.messages.append([method for method, _ in sent])
            done, last = sent[-1]
            self.world.answers.append((params["request"]["url"], done, last))
        # What Playwright then reports of the load: each request that failed, with its error text, and each socket.
        for url, failure in self.world.failed.get(path, []):
            for handler in self.world.context.handlers.get("requestfailed", []):
                handler(types.SimpleNamespace(url=url, failure=failure))
        for url in self.world.sockets.get(path, []):
            for handler in self.handlers.get("websocket", []):
                handler(types.SimpleNamespace(url=url))
        if path == "about:blank":
            return None
        if path in self.world.replies:
            return self.world.replies[path]
        status = self.world.status.get(path, 200)
        return None if status is None else reply(status, "OK", {"content-type": "text/html", "date": "Mon, 14 Dec 2026"})

    def wait_for_load_state(self, state=None, timeout=None):
        self.world.settled.append((state, timeout))
        # A page whose load event never fires: its wait for "load" times out.
        if state == "load" and self.world.opened and self.world.opened[-1] in self.world.unloaded:
            raise TimeoutError(f"Timeout {timeout}ms exceeded waiting for the load event")


class Context:
    def __init__(self, world, options):
        self.world, self.options, self.scripts, self.cookies_added, self.handlers = world, options, [], [], {}
        world.context = self

    def add_init_script(self, script):
        self.scripts.append(script)

    def add_cookies(self, cookies):  # never called: no cookie goes in the jar
        self.cookies_added.append(cookies)

    def route(self, pattern, handler):
        pass

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def set_default_timeout(self, ms):
        pass

    def new_page(self):
        # As the browser reports a new tab to target discovery: a page in this context's own browser context.
        self.world.session.emit("Target.targetCreated", {"targetInfo": {"type": "page", "targetId": "page-1",
                                                                        "browserContextId": self.world.context_id}})
        return Page(self.world)

    def close(self):
        pass


class Browser:
    def __init__(self, world):
        self.world = world

    def new_browser_cdp_session(self):
        return self.world.session

    def new_context(self, **options):
        return Context(self.world, options)

    def close(self):
        pass


class World:
    """What the fake browser does: the requests each page makes while it loads, and the status of each page."""

    def __init__(self):
        self.session, self.during, self.status = Session(), {}, {}
        self.opened, self.answers, self.settled, self.launched, self.context = [], [], [], None, None
        self.late, self.pending, self.messages, self.context_id = {}, [], [], "context-1"
        # Per page path: the (URL, error text) of each request Playwright reports failed, and each socket's URL.
        self.failed: dict[str, list[tuple[str, str]]] = {}
        self.sockets: dict[str, list[str]] = {}
        # Per page path, the response its load gets in place of an ordinary one (reply), such as one of the relay's own.
        self.replies: dict[str, types.SimpleNamespace] = {}
        # The page paths whose load event never fires (Page.wait_for_load_state).
        self.unloaded: set[str] = set()

    def launch(self, **kw):
        self.launched = kw
        return Browser(self)


@pytest.fixture
def world(monkeypatch):
    w = World()

    @contextlib.contextmanager
    def sync_playwright():
        yield types.SimpleNamespace(chromium=w)

    module = types.ModuleType("playwright.sync_api")
    module.sync_playwright = sync_playwright
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)
    return w


def paused(method, path, kind="XHR", headers=None, body=None, url=None):
    request = {"method": method, "url": url or ORIGIN + path, "headers": headers or {}}
    if body is not None:
        request["hasPostData"] = True
        if body != [None]:
            request["postDataEntries"] = [{"bytes": base64.b64encode(body).decode()}]
    return {"requestId": f"r{id(request)}", "request": request, "resourceType": kind}


def run(apimap, world, pages=("/",)):
    out, err = io.StringIO(), io.StringIO()
    origin, timeout, checked = apimap.job_of([*ARGV, "--pages", json.dumps(list(pages))])
    code = apimap.run(origin, timeout, checked, out, err)
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    summary = json.loads(err.getvalue().splitlines()[-1])["summary"]
    return code, lines, summary, out.getvalue()


def done(world):
    return [answer[1] for answer in world.answers]


# --- the stub -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["Document", "Script", "Stylesheet", "Image", "Font"])
def test_a_same_origin_get_of_the_five_types_with_no_credential_is_let_through(apimap, world, kind):
    world.during["/"] = [paused("GET", "/static/app.js", kind)]
    code, lines, summary, _ = run(apimap, world)
    assert done(world) == ["Fetch.continueRequest"]
    assert [line for line in lines if line["kind"] == "request"] == []
    assert lines[-1]["passed"] == 1 and code == 0


@pytest.mark.parametrize("request_", [
    paused("GET", "/api/users", "XHR"),
    paused("GET", "/api/users", "Fetch"),
    paused("GET", "/api/feed", "EventSource"),
    paused("GET", "/ping", "Ping"),
    paused("POST", "/api/login", "Fetch", {"Content-Type": "application/json"}, b'{"a": 1}'),
    paused("POST", "/checkout", "Document", {"Content-Type": "application/x-www-form-urlencoded"}, b"a=1"),
    paused("GET", "/static/app.js", "Script", {"Authorization": "Bearer x"}),
    paused("GET", "/api/users", "XHR", {"Cookie": "a=b"}),
], ids=["xhr", "fetch", "event-source", "ping", "post", "form-page-load", "auth-header", "xhr-cookie-header"])
def test_anything_but_a_credential_free_get_of_the_five_types_is_answered_locally_and_written_down(apimap, world, request_):
    world.during["/"] = [request_]
    code, lines, summary, _ = run(apimap, world)
    [(url, how, sent)] = world.answers
    assert how == "Fetch.fulfillRequest" and sent["responseCode"] == 200
    assert base64.b64decode(sent["body"]) == b"{}"
    [request] = [line for line in lines if line["kind"] == "request"]
    assert request["method"] == request_["request"]["method"] and request["page"] == "/"
    assert lines[-1]["answered"] == 1 and lines[-1]["passed"] == 0


def test_an_image_whose_url_holds_the_fake_token_or_any_part_of_it_is_answered_never_let_through(apimap, world):
    whole, (head, claims, sig) = apimap.FAKE_TOKEN, apimap.TOKEN_PARTS
    world.during["/"] = [paused("GET", f"/avatar?token={whole}", "Image"),
                         paused("GET", f"/avatar/{claims}", "Image"),
                         paused("GET", "/avatar?t=" + sig.replace("-", "%2D").replace("_", "%5F"), "Image"),
                         paused("GET", "/logo.png", "Image", {"X-Token": head})]
    run(apimap, world)
    assert done(world) == ["Fetch.fulfillRequest"] * 4


def test_a_request_off_the_origin_or_past_the_cap_is_failed_and_never_a_candidate(apimap, world):
    world.during["/"] = [paused("GET", "/x", "XHR", url="http://other.lab.test:3000/api/x"),
                         paused("GET", "/x", "XHR", url="https://shop.lab.test:3000/api/x")]
    code, lines, summary, _ = run(apimap, world)
    assert done(world) == ["Fetch.failRequest", "Fetch.failRequest"]
    assert [line for line in lines if line["kind"] == "request"] == []
    assert lines[-1]["failed"] == 2 and lines[-1]["stopped"] is None


def test_past_the_request_cap_every_request_is_failed_and_the_summary_says_the_cap_stopped_it(apimap, world):
    cap = apimap.browse.MAX_REQUESTS
    world.during["/"] = [paused("GET", f"/api/{n}", "XHR") for n in range(cap + 3)]
    code, lines, summary, _ = run(apimap, world)
    assert done(world).count("Fetch.failRequest") == 3 and done(world)[-3:] == ["Fetch.failRequest"] * 3
    assert lines[-1]["stopped"] == "cap" and lines[-1]["answered"] == cap


# --- the fake state -------------------------------------------------------------------------------------------------


def _decoded(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def test_the_fake_token_is_unsigned_names_one_ordinary_user_and_is_the_same_on_every_load(apimap):
    head, claims, sig = apimap.TOKEN_PARTS
    assert _decoded(head) == {"alg": "none", "typ": "JWT"}
    assert _decoded(claims)["role"] == "user" and _decoded(claims)["exp"] > 4_000_000_000
    assert apimap.FAKE_TOKEN == ".".join(apimap.TOKEN_PARTS) == load().FAKE_TOKEN
    assert apimap.PLANTED == load().PLANTED


def test_the_fake_state_comes_from_constants_alone_never_the_scope_the_key_store_or_the_environment():
    # The mapper's source imports no knight module and reads no key store, environment variable, stdin or file; the
    # one file it loads is browse.py, by its path.
    source = APIMAP.read_text()
    for word in ("import knight", "from knight", "keystore", "os.environ", "getenv", "sys.stdin", "read_text",
                 "read_bytes", "import os"):
        assert word not in source, word
    assert not re.search(r"(?<!def )(?<![\w.])open\(", source)


def test_each_marker_is_one_the_relays_read_only_mode_takes(apimap):
    # sandbox/proxy/relay.py's MARKER_RE, read from its source, since the relay's own imports are not this test's.
    pattern = re.search(r'MARKER_RE = re\.compile\(r"([^"]+)"\)', (ROOT / "sandbox/proxy" / "relay.py").read_text()).group(1)
    assert apimap.markers() == (apimap.FAKE_TOKEN, *apimap.TOKEN_PARTS)
    assert all(re.fullmatch(pattern, marker) for marker in apimap.markers())


def test_the_token_is_planted_in_both_storages_and_no_cookie_goes_in_the_jar(apimap, world):
    run(apimap, world)
    context = world.context
    assert context.scripts == [apimap.PLANTED]
    assert json.dumps(apimap.FAKE_TOKEN) in apimap.PLANTED and "localStorage" in apimap.PLANTED
    assert "sessionStorage" in apimap.PLANTED and 'defineProperty(Document.prototype, "cookie"' in apimap.PLANTED
    assert context.cookies_added == []
    assert "storage_state" not in context.options and "record_har_path" not in context.options
    assert context.options["accept_downloads"] is False and context.options["service_workers"] == "block"


# --- what a request line keeps --------------------------------------------------------------------------------------


@pytest.mark.parametrize("content_type,body,shape", [
    (None, None, {"kind": "none", "bytes": 0, "keys": None}),
    ("application/json", b'{"a": 1, "b": 2}', {"kind": "json_object", "bytes": 16, "keys": 2}),
    ("application/vnd.api+json; charset=utf-8", b"[1, 2]", {"kind": "json_array", "bytes": 6, "keys": None}),
    ("application/json", b"7", {"kind": "json_other", "bytes": 1, "keys": None}),
    ("application/json", b"{not json", {"kind": "text", "bytes": 9, "keys": None}),
    ("application/x-www-form-urlencoded", b"a=1&b=2", {"kind": "form", "bytes": 7, "keys": None}),
    ("multipart/form-data; boundary=x", b"--x--", {"kind": "multipart", "bytes": 5, "keys": None}),
    ("text/plain", b"hello", {"kind": "text", "bytes": 5, "keys": None}),
    ("application/octet-stream", b"\xff\xfe\x00", {"kind": "binary", "bytes": 3, "keys": None}),
    ("application/json", [None], {"kind": "binary", "bytes": 0, "keys": None}),
    # JSON nested deeper than the parser's recursion raised RecursionError, which the
    # body reader did not catch, so one line of page script stopped the mapper. Failed before.
    ("application/json", b"[" * 200_000, {"kind": "text", "bytes": 200_000, "keys": None}),
])
def test_a_body_is_kept_as_one_closed_word_and_its_counts(apimap, world, content_type, body, shape):
    headers = {"Content-Type": content_type} if content_type else {}
    world.during["/"] = [paused("POST" if body is not None else "DELETE", "/api/x", "Fetch", headers, body)]
    _, lines, _, _ = run(apimap, world)
    assert lines[1]["body"] == shape
    assert shape["kind"] in parse.API_BODY_WORDS


def test_no_header_value_and_no_body_byte_is_printed(apimap, world):
    world.during["/"] = [paused("POST", "/api/save?id=1", "Fetch",
                                {"Content-Type": "application/json", "X-Canary": "hdr-canary-value"},
                                b'{"secret": "body-canary-value"}')]
    _, lines, _, text = run(apimap, world)
    assert "hdr-canary-value" not in text and "body-canary-value" not in text and "secret" not in text
    assert lines[1]["header_names"] == ["Content-Type", "X-Canary"]
    assert lines[1]["path"] == "/api/save?id=1"


# --- the lines, end to end through the parser ------------------------------------------------------------------------


def test_the_output_parses_as_api_map_v1_into_browser_candidates(apimap, world):
    world.during["/"] = [paused("GET", "/static/app.js", "Script"), paused("GET", "/api/users/42", "XHR")]
    world.during["/shop"] = [paused("POST", "/api/cart", "Fetch", {"Content-Type": "application/json"}, b"{}")]
    code, lines, summary, text = run(apimap, world, pages=("/", "/shop"))
    assert code == 0 and [line["kind"] for line in lines] == ["page", "page", "request", "request", "summary"]
    records = parse.api_map_v1(text.encode())
    assert [(r["method"], r["path_template"], r["via"], r["source"]["path"]) for r in records] == [
        ("GET", "/api/users/{}", "browser", "/"), ("POST", "/api/cart", "browser", "/shop")]


# A page whose response came and whose load event did not fire in its time was a page
# that did not open, so every request it made was dropped and its map lost. It keeps its status and its lines now, and
# its page line says loaded false. Failed before: status None and no request line.
def test_a_page_whose_load_event_never_fires_keeps_its_lines_and_says_it_did_not_load_whole(apimap, world):
    world.during["/slow"] = [paused("GET", "/api/slow", "XHR")]
    world.unloaded.add("/slow")
    code, lines, summary, text = run(apimap, world, pages=("/slow", "/fast"))
    assert code == 0
    assert [line for line in lines if line["kind"] == "page"] == [
        {"kind": "page", "path": "/slow", "status": 200, "https_unsent": 0, "loaded": False},
        {"kind": "page", "path": "/fast", "status": 200, "https_unsent": 0, "loaded": True}]
    assert [line["path"] for line in lines if line["kind"] == "request"] == ["/api/slow"]
    assert parse.api_map_summarized_v1(text.encode())["summary"]["unloaded"] == 1
    # The page is opened at its response (commit) and then waits for its load event, within the step's one budget.
    assert ("load", world.settled[0][1]) == world.settled[0] and 0 < world.settled[0][1] <= apimap.browse.STEP_SECONDS * 1000


def test_a_request_under_a_page_that_did_not_open_is_not_printed_and_the_answered_count_is_the_lines(apimap, world):
    world.during["/a"] = [paused("GET", "/api/a", "XHR")]
    world.during["/b"] = [paused("GET", "/api/b", "XHR")]
    world.status["/b"] = None
    code, lines, summary, text = run(apimap, world, pages=("/a", "/b"))
    assert [line["path"] for line in lines if line["kind"] == "request"] == ["/api/a"]
    assert lines[-1] == {"kind": "summary", "pages": 2, "opened": 1, "passed": 0, "answered": 1, "failed": 0,
                         "stopped": None}
    assert parse.api_map_v1(text.encode())  # the parser takes it


def test_a_run_in_which_no_page_opened_is_refused_as_unreached_and_still_prints_its_lines(apimap, world):
    world.status["/"] = None
    code, lines, summary, _ = run(apimap, world)
    assert code == apimap.browse.REFUSED and summary["refusal"] == "target_unreached"
    assert lines == [{"kind": "page", "path": "/", "status": None, "https_unsent": 0, "loaded": False},
                     {"kind": "summary", "pages": 1, "opened": 0, "passed": 0, "answered": 0, "failed": 0,
                      "stopped": None}]


def test_a_target_the_tripwire_refuses_prints_no_line(apimap, world, monkeypatch):
    original = Page.goto

    def goto(self, url, timeout=None, wait_until=None):
        self.world.session.emit("Target.targetCreated", {"targetInfo": {"type": "service_worker"}})
        return original(self, url, timeout, wait_until)

    monkeypatch.setattr(Page, "goto", goto)
    code, lines, summary, text = run(apimap, world)
    assert code == apimap.browse.REFUSED and summary["refusal"] == "target_service_worker" and text == ""


# --- the walls it shares with browse.py ------------------------------------------------------------------------------


def test_chromium_starts_headless_with_no_channel_under_its_own_sandbox_with_the_mappers_own_switches(apimap, world):
    # Headless with no channel is Playwright's chromium-headless-shell (W4); a channel or a headed launch would run the
    # full Chromium, and fails here first.
    run(apimap, world)
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    assert world.launched == {"headless": True, "chromium_sandbox": True, "args": apimap.launch_args(origin)}
    assert ("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}) in world.session.sent


# --- Chromium's switches behind the relay -------------------------------

# Playwright 1.66.1's own --disable-features list, in its order: chromiumSwitches.ts in the wheel containers/browser/tool.lock
# pins. Out since 1.64.0: DialMediaRouteProvider, GlobalMediaControls,
# BlockOriginHeaderModificationOnRedirect, Translate and AutoDeElevate. In: HttpsFirstBalancedModeAutoEnable,
# SuppressFullscreenFromUnfocusedView, TcpPortRandomizationWin and PreconnectToSearch.
PLAYWRIGHT_DISABLED = [
    "AvoidUnnecessaryBeforeUnloadCheckSync", "DestroyProfileOnBrowserClose", "HttpsUpgrades",
    "HttpsFirstBalancedModeAutoEnable", "LensOverlay", "MediaRouter", "PaintHolding",
    "SuppressFullscreenFromUnfocusedView", "ThirdPartyStoragePartitioning", "AvoidCorsURLLoaderRestartOnRedirect",
    "TcpPortRandomizationWin", "OptimizationHints", "NetworkTimeServiceQuerying", "AimEnabled", "PreconnectToSearch",
    "msForceBrowserSignIn", "msEdgeUpdateLaunchServicesPreferredVersion",
]
# The one HTTPS-First feature name the mapper turns off beside Playwright's list: the one Chromium 161.0.8219.4's
# chrome-headless-shell holds, read out of its binary (build 1260, amd64 and arm64) on 2026-12-24.
HTTPS_FIRST = ["HttpsFirstModeV2ForTypicallySecureUsers"]


def test_every_http_url_goes_to_the_relay_and_every_other_scheme_to_the_dead_proxy_and_nothing_bypasses(apimap):
    # The fallback form: http to the relay, every other scheme (ws and wss first) to the dead proxy, so no scheme goes
    # direct; and <-loopback> as the bypass list's one entry, so a page's loopback URL goes to the relay and is refused
    # there, and the origin is not in the list.
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    proxies = [arg for arg in apimap.launch_args(origin) if arg.startswith("--proxy-")]
    assert proxies == ["--proxy-server=http=127.0.0.1:3128;socks=socks5://ws-sink.invalid:9",
                       "--proxy-bypass-list=<-loopback>"]


def test_the_resolver_rules_catch_all_leaves_the_relays_own_address_alone(apimap):
    # Chromium looks a proxy's own host up through the same rules, and the catch-all matches an
    # address as well as a name (net/base/host_mapping_rules.cc), so without the exclusion the relay at 127.0.0.1
    # resolves to nothing and no page loads. Every other name still maps to nothing; the browser dials no name of its
    # own.
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    rules = [arg for arg in apimap.launch_args(origin) if arg.startswith("--host-resolver-rules=")]
    assert rules == ["--host-resolver-rules=MAP shop.lab.test 10.20.30.40, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]


def test_the_mappers_other_switches_are_browse_pys_and_browse_keeps_its_own(apimap):
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    theirs = apimap.browse.launch_args(origin)
    rewritten = ("--proxy-", "--host-resolver-rules=")
    mine = [arg for arg in apimap.launch_args(origin) if not arg.startswith((*rewritten, "--disable-features="))]
    assert mine == [arg for arg in theirs if not arg.startswith(rewritten)]
    assert [arg for arg in theirs if arg.startswith(rewritten)] == [
        "--host-resolver-rules=MAP shop.lab.test 10.20.30.40, MAP * ~NOTFOUND",
        f"--proxy-server={apimap.browse.PROXY_RULES}", "--proxy-bypass-list=<-loopback>;http://shop.lab.test:3000"]
    assert not [arg for arg in theirs if arg.startswith("--disable-features")]


@pytest.mark.parametrize("switch", ["--proxy-server=", "--proxy-bypass-list=", "--host-resolver-rules="])
def test_a_base_list_without_one_of_each_switch_the_mapper_rewrites_starts_no_browser(apimap, world, monkeypatch, switch):
    # The mapper rewrites browse.py's switches in place, so a later browse.py that lost
    # its proxy rule would leave the mapper with none. A missing or doubled one is refused, and no browser starts.
    origin, timeout, pages = apimap.job_of([*ARGV, "--pages", '["/"]'])
    whole = apimap.browse.launch_args(origin)
    one = next(arg for arg in whole if arg.startswith(switch))
    for base in ([arg for arg in whole if arg != one], [*whole, one]):
        monkeypatch.setattr(apimap.browse, "launch_args", lambda _origin, base=base: base)
        with pytest.raises(RuntimeError):
            apimap.launch_args(origin)
        out, err = io.StringIO(), io.StringIO()
        assert apimap.run(origin, timeout, pages, out, err) == 3 and world.launched is None and out.getvalue() == ""


def test_one_feature_switch_carries_playwrights_own_list_whole_and_then_the_https_first_features(apimap):
    # Playwright puts a launch's switches after its own, and Chromium keeps a switch's last value, so this one list
    # replaces Playwright's: without its names it would turn them back on. HttpsUpgrades is Playwright's own.
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    switches = [arg for arg in apimap.launch_args(origin) if arg.startswith("--disable-features")]
    assert switches == ["--disable-features=" + ",".join(PLAYWRIGHT_DISABLED + HTTPS_FIRST)]
    # No name stands twice in the one list (1.66.1's own list names HttpsFirstBalancedModeAutoEnable).
    names = switches[0].removeprefix("--disable-features=").split(",")
    assert len(names) == len(set(names)), names
    lock = json.loads((ROOT / "containers/browser" / "tool.lock").read_text(encoding="utf-8"))
    built_from = (ROOT / "containers/browser" / "Dockerfile").read_text(encoding="utf-8")
    # The copy is 1.66.1's: a new Playwright needs its chromiumSwitches.ts read again, and the image's Chromium too.
    assert lock["version"] == "1.66.1" and "mcr.microsoft.com/playwright/python:v1.66.1-noble@" in built_from


def test_the_relay_address_is_relaycalls_port_on_the_loopback_address_relay_py_listens_on(apimap):
    from knight import relaycall

    said = {}
    for node in ast.parse((ROOT / "sandbox/proxy" / "relay.py").read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            said.update({target.id: node.value.value for target in node.targets if isinstance(target, ast.Name)})
    assert apimap.RELAY == f"{said['LISTEN_HOST']}:{relaycall.PORT}" == f"127.0.0.1:{said['DEFAULT_LISTEN_PORT']}"


# --- the https and wss a page tried (W4: a thin map says why) --------------------------------


def test_each_page_line_counts_the_https_and_wss_its_page_tried_each_unsent_whichever_wall_ended_it(apimap, world):
    world.during["/"] = [
        paused("GET", "", "Image", url="https://shop.lab.test/a.png"),  # off the origin by its scheme: the stub fails it
        paused("GET", "", "Script", url="http://cdn.example.test/x.js"),  # off the origin, but http: not counted
    ]
    world.failed["/"] = [
        ("https://shop.lab.test/b.png", "net::ERR_PROXY_CONNECTION_FAILED"),  # past both interceptors: the dead proxy
        ("https://shop.lab.test/a.png", "net::ERR_BLOCKED_BY_CLIENT"),  # the stub's own failure, counted once above
        # One the page cancelled after the stub counted it, and a failure that is not the dead proxy's.
        ("https://shop.lab.test/a.png", "net::ERR_ABORTED"),
        ("https://shop.lab.test/d.png", "net::ERR_CONNECTION_RESET"),
        ("http://shop.lab.test/c.png", "net::ERR_CONNECTION_RESET"),  # an http request: not counted
    ]
    world.sockets["/"] = ["wss://shop.lab.test/live", "ws://shop.lab.test/plain"]  # D7 sends both to the dead proxy
    code, lines, summary, text = run(apimap, world, pages=("/", "/two"))
    assert [line for line in lines if line["kind"] == "page"] == [
        {"kind": "page", "path": "/", "status": 200, "https_unsent": 3, "loaded": True},
        {"kind": "page", "path": "/two", "status": 200, "https_unsent": 0, "loaded": True}]
    assert code == 0 and parse.api_map_v1(text.encode()) == []


def test_a_page_whose_own_load_went_to_https_says_so_though_it_never_opened(apimap, world):
    world.during["/"] = [paused("GET", "", "Document", url="https://shop.lab.test/")]
    world.status["/"] = None
    code, lines, summary, _ = run(apimap, world)
    assert code == apimap.browse.REFUSED and lines[0] == {"kind": "page", "path": "/", "status": None, "https_unsent": 1,
                                                          "loaded": False}


def test_an_https_url_playwrights_own_route_fails_is_counted_under_the_page_open(apimap):
    # The stub and Playwright's route each fail an https URL off the origin: whichever sees it first fails it, and the
    # other never does, so each counts what it fails.
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    job = apimap.Mapper(origin, apimap.browse.clock() + 300)
    job.current = "/"
    said = []
    for url in ("https://shop.lab.test/x", "http://shop.lab.test:3000/y"):
        job.route(types.SimpleNamespace(request=types.SimpleNamespace(url=url), abort=said.append,
                                        continue_=lambda: said.append("continued")))
    assert said == ["blockedbyclient", "continued"] and job.unsent == {"/": 1}


def test_the_count_stops_at_the_cap_the_parser_holds_it_to(apimap, world):
    # The page sets how many sockets it opens, so the count stops at a cap.
    assert apimap.MAX_UNSENT == parse.MAX_API_UNSENT == apimap.browse.MAX_REQUESTS
    world.sockets["/"] = [f"wss://shop.lab.test/s{n}" for n in range(apimap.MAX_UNSENT + 5)]
    code, lines, summary, text = run(apimap, world)
    assert code == 0 and lines[0]["https_unsent"] == apimap.MAX_UNSENT and parse.api_map_v1(text.encode()) == []


# --- what the relay answers itself ------------------------------------------------------

RELAY_SAID = {"content-length": "0", "connection": "close"}


def test_a_load_the_relay_answered_itself_is_a_page_that_did_not_open(apimap, world):
    # Behind the relay a closed port is the relay's own 502, and a refused load its 403; Chromium hands either to the
    # page as its response. Neither is a reply from the target, so neither page opens and the run is unreached.
    world.replies["/"] = reply(502, "Bad Gateway", RELAY_SAID)
    world.replies["/denied"] = reply(403, "Forbidden", RELAY_SAID)
    code, lines, summary, _ = run(apimap, world, pages=("/", "/denied"))
    assert code == apimap.browse.REFUSED and summary["refusal"] == "target_unreached"
    assert [(line["path"], line["status"]) for line in lines if line["kind"] == "page"] == [("/", None), ("/denied", None)]


def test_a_targets_own_error_reply_still_opens_its_page(apimap, world):
    # A target's 502 carries headers of its own. One that copies the relay's bytes exactly reads as unreached, which
    # claims less, never more.
    world.replies["/"] = reply(502, "Bad Gateway", {**RELAY_SAID, "server": "nginx"})
    code, lines, summary, _ = run(apimap, world)
    assert code == 0 and lines[0] == {"kind": "page", "path": "/", "status": 502, "https_unsent": 0, "loaded": True}


def test_the_relays_own_answer_never_marks_the_run_reached(apimap):
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    job = apimap.Mapper(origin, apimap.browse.clock() + 300)
    job.page, job.opening = types.SimpleNamespace(main_frame=object()), True

    def navigation(headers):
        answer = reply(502, "Bad Gateway", headers)
        answer.frame, answer.url = job.page.main_frame, ORIGIN + "/"
        answer.request = types.SimpleNamespace(is_navigation_request=lambda: True)
        return answer

    job.response(navigation(RELAY_SAID))
    assert job.reached is False
    job.response(navigation({**RELAY_SAID, "server": "nginx"}))
    assert job.reached is True


def test_the_relays_fixed_answers_are_the_ones_relay_py_writes(apimap):
    tree = ast.parse((ROOT / "sandbox/proxy" / "relay.py").read_text(encoding="utf-8"))
    [answer] = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "answer"]
    [template] = [node.value for node in ast.walk(answer) if isinstance(node, ast.Constant) and isinstance(node.value, bytes)]
    assert template == b"HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    [answers] = [node.value for node in tree.body if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and target.id == "ANSWERS" for target in node.targets)]
    assert {key.value: call.args[1].value.decode() for key, call in zip(answers.keys, answers.values, strict=True)} == apimap.RELAY_ANSWERS
    assert apimap.RELAY_ANSWER_HEADERS == RELAY_SAID


@pytest.mark.parametrize("pages,why", [
    ("not json", "not JSON"),
    ("[]", "1 to 16"),
    (json.dumps([f"/p{n}" for n in range(17)]), "1 to 16"),
    ('["/a", "/a"]', "twice"),
    ('["//evil.test/x"]', "one /"),
    (json.dumps(["/" + "a" * 256]), "256"),
    ('["/a b"]', "printable"),
])
def test_a_page_list_out_of_shape_is_refused_before_the_browser_starts(apimap, world, pages, why):
    with pytest.raises(apimap.browse.Refused, match=why):
        apimap.job_of([*ARGV, "--pages", pages])
    assert world.launched is None


def test_the_page_list_is_given_once_and_stdin_is_never_read(apimap, monkeypatch):
    monkeypatch.setattr(sys, "stdin", None)
    with pytest.raises(apimap.browse.Refused, match="more than once"):
        apimap.job_of([*ARGV, "--pages", '["/"]', "--pages", '["/b"]'])
    assert apimap.main([*ARGV, "--pages", "[]"]) == 2


# --- the cookie jar, and a late request -----------------------------------------------


def test_the_browsers_cookies_are_cleared_before_each_request_it_lets_through(apimap, world):
    # A page could fill the real cookie jar (the Cookie Store API, or a reply's Set-Cookie), and the pause runs
    # before the jar's cookies are added to a request. So the jar of the page's browser context is cleared at the
    # browser's own session before every request the mapper lets through, and before nothing else. Failed before.
    world.during["/"] = [paused("GET", "/static/app.js", "Script"), paused("GET", "/api/x", "XHR"),
                         paused("GET", "/x", "XHR", url="http://other.lab.test:3000/x")]
    run(apimap, world)
    assert world.messages == [["Storage.clearCookies", "Fetch.continueRequest"], ["Fetch.fulfillRequest"],
                              ["Fetch.failRequest"]]
    [clear] = [params for method, params in world.session.sent if method == "Storage.clearCookies"]
    assert clear == {"browserContextId": "context-1"}


@pytest.mark.parametrize("kind", ["Document", "Script", "Stylesheet", "Image", "Font"])
def test_a_load_paused_with_the_jars_cookie_is_let_through_once_the_jar_is_empty(apimap, world, kind):
    # Red on GitHub twice: the browser names the jar's cookie on a paused load, and the stub took that
    # for a credential and answered the load itself. The jar is cleared only when a load passes, so one cookie of a reply
    # had it answer every later load of the site, the next page's own too, whose line then said 200. The token itself in
    # that header changes nothing: the clear takes it out of the jar. Failed before.
    world.during["/set"] = [paused("GET", "/set", kind, {"Cookie": f"token={apimap.FAKE_TOKEN}"})]
    _, lines, _, _ = run(apimap, world, pages=("/", "/set"))
    assert world.messages == [["Storage.clearCookies", "Fetch.continueRequest"]]
    assert lines[-1]["passed"] == 1 and lines[-1]["answered"] == 0


def test_a_load_is_judged_only_after_the_jar_is_cleared_whatever_the_judgment(apimap, world):
    # The clear comes before the judgment, so a load the stub answers empties the jar as well.
    world.during["/"] = [paused("GET", "/a.png", "Image", {"Authorization": "x", "Cookie": "a=b"}),
                         paused("GET", f"/a.png?t={apimap.FAKE_TOKEN}", "Image", {"Cookie": "a=b"})]
    run(apimap, world)
    assert world.messages == [["Storage.clearCookies", "Fetch.fulfillRequest"]] * 2


# The stub's own answer as Playwright reports it: `ANSWER`'s status and its one header, and nothing a server adds.
STUB_SAID = {"content-type": "application/json"}


def test_a_page_whose_load_the_stub_answered_did_not_open(apimap, world):
    # A 200 of the mapper's own stood on the page's line as if the target had sent it. Failed before.
    world.replies["/set"] = reply(200, "OK", STUB_SAID)
    code, lines, _, _ = run(apimap, world, pages=("/", "/set"))
    assert [(line["path"], line["status"], line["loaded"]) for line in lines if line["kind"] == "page"] == [
        ("/", 200, True), ("/set", None, False)]
    assert code == 0 and lines[-1]["opened"] == 1
    # With no other page, nothing of the target was reached.
    code, _, summary, _ = run(apimap, world, pages=("/set",))
    assert code == apimap.browse.REFUSED and summary["refusal"] == "target_unreached"


def test_the_stubs_own_answer_never_marks_the_run_reached_and_a_targets_json_page_does(apimap):
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    job = apimap.Mapper(origin, apimap.browse.clock() + 300)
    job.page, job.opening = types.SimpleNamespace(main_frame=object()), True

    def navigation(headers):
        answer = reply(200, "OK", headers)
        answer.frame, answer.url = job.page.main_frame, ORIGIN + "/"
        answer.request = types.SimpleNamespace(is_navigation_request=lambda: True)
        return answer

    job.response(navigation(STUB_SAID))
    assert job.reached is False
    job.response(navigation({**STUB_SAID, "content-length": "2"}))
    assert job.reached is True


def test_with_no_browser_context_known_a_request_is_failed_not_let_through_with_its_cookies(apimap, world, monkeypatch):
    # The jar to clear is the page's browser context's, which target discovery names. With none named, nothing can
    # be cleared, so the request is failed and counted, never continued.
    monkeypatch.setattr(Context, "new_page", lambda self: Page(self.world))
    world.during["/"] = [paused("GET", "/static/app.js", "Script")]
    _, lines, _, _ = run(apimap, world)
    assert world.messages == [["Fetch.failRequest"]]
    assert lines[-1]["passed"] == 0 and lines[-1]["failed"] == 1


def test_a_request_a_page_makes_after_the_next_load_starts_is_written_under_its_own_page(apimap, world):
    # A request took the page open at the time it was paused, so a timer of /a still running when /b started was
    # written under /b, and dropped when /b never opened. Each page is now left for about:blank before the next opens,
    # so its late requests are paused while it is still the page. Failed before.
    world.late["/a"] = [paused("GET", "/api/poll", "XHR")]
    world.status["/b"] = None
    _, lines, _, text = run(apimap, world, pages=("/a", "/b"))
    assert [(line["page"], line["path"]) for line in lines if line["kind"] == "request"] == [("/a", "/api/poll")]
    assert world.opened == ["/a", "about:blank", "/b", "about:blank"]
    assert parse.api_map_v1(text.encode())


# --- live: the mapper in the browser image --------------------------------------------------------
# Two pages the unit tests cannot hold, run by the mapper in the built image with no network: a stand-in origin at
# http://localhost inside the container (a secure context, so the Cookie Store API is there) whose first page writes
# the planted token into the real cookie jar through the Cookie Store in a loop beside image loads, and whose second
# page's reply sets a cookie of its own beside parallel loads. The stand-in records the Cookie header of every request
# that reaches it: none of page 2's may carry one, and page 1's that carry the token are counted. They
# skip unless KNIGHT_LAB_TESTS=1 with Docker, and the browser image has to be built first.

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)
HARDENED = ("run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,size=256m", "--user",
            "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--security-opt",
            f"seccomp={ROOT / 'sandbox/seccomp' / 'browser.json'}", "--memory", "2g", "--pids-limit", "512",
            "--entrypoint", "/usr/bin/python3")
COOKIE_PROBE = r"""
import importlib.util, io, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
spec = importlib.util.spec_from_file_location("apimap", "/opt/knight/apimap.py")
apimap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apimap)
seen = []
PAGES = {
    "/": b'''<html><body><script>
      (async () => {
        for (let i = 0; i < 40; i++) {
          try { await cookieStore.set("token", localStorage.getItem("token")); } catch (e) {}
          new Image().src = "/img/a" + i + ".png";
        }
      })();
    </script></body></html>''',
    "/set": b'''<html><body>''' + b"".join(b'<img src="/img/b%d.png">' % i for i in range(8)) + b'''</body></html>''',
}

ORIGIN_PORT = 8080  # the origin's port as the browser names it; every http URL goes to the relay's address (apimap.RELAY)


# The origin, standing where the relay would: the mapper sends every http URL to 127.0.0.1:3128 in the absolute form,
# so the stand-in takes the origin off the request line and serves the path, with no read-only relay in front.
# A request for any other origin gets nothing.
class Stand(BaseHTTPRequestHandler):
    def do_GET(self):
        target = urlsplit(self.path)
        if (target.scheme, target.netloc) != ("http", f"localhost:{ORIGIN_PORT}"):
            self.send_error(502)
            return
        self.path = target.path + (f"?{target.query}" if target.query else "")
        seen.append({"path": self.path, "cookie": self.headers.get("Cookie")})
        body = PAGES.get(self.path, b"")
        self.send_response(200)
        self.send_header("Content-Type", "text/html" if self.path in PAGES else "image/png")
        if self.path == "/set":
            self.send_header("Set-Cookie", "sid=stand-in-session; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

host, port = apimap.RELAY.rpartition(":")[::2]
server = ThreadingHTTPServer((host, int(port)), Stand)
threading.Thread(target=server.serve_forever, daemon=True).start()
origin = apimap.browse.Origin(scheme="http", host="localhost", address="127.0.0.1", port=ORIGIN_PORT)
out, err = io.StringIO(), io.StringIO()
code = apimap.run(origin, 300, ["/", "/set"], out, err)
server.shutdown()
print(json.dumps({"code": code, "seen": seen, "lines": out.getvalue(), "summary": err.getvalue().splitlines()[-1:]}))
"""


@live
def test_in_the_image_a_replys_cookie_never_rides_a_load_and_the_cookie_store_race_is_counted():
    # Page 2's cookie is set before its images are asked for, so each clear
    # before a request is let through removes it, and none of its requests may carry a cookie. Page 1 writes the jar in a
    # loop that does not wait for its images, so a write can land between a clear and its send: that is the race the
    # mapper's docstring and known-gaps.md name, which only the read-only relay holds. Page 1 is held here to what the
    # first wall promises (its load reached the origin and its page line is printed), and the count of its requests
    # that carried the token is printed, not asserted: "no request carries a cookie" is asserted behind the relay, in the
    # commit that wires it. The mapper sends every http URL to the relay's address, so the stand-in
    # listens there and takes the origin off the absolute-form request line; nothing listened there, so this went red.
    from knight import daemons, images

    import livelab

    tag = images.ensure("browser", daemon=daemons.lanes())
    probe = livelab.docker(*HARDENED, tag, "-c", COOKIE_PROBE, timeout=300)
    assert probe.returncode == 0, probe.stderr[-2000:]
    found = json.loads(probe.stdout.strip().splitlines()[-1])
    assert found["code"] == 0, found
    printed = [json.loads(line) for line in found["lines"].splitlines()]
    assert {(item["kind"], item.get("path")) for item in printed} >= {("page", "/"), ("page", "/set")}, printed
    page_one = [item for item in found["seen"] if item["path"] == "/" or item["path"].startswith("/img/a")]
    page_two = [item for item in found["seen"] if item["path"] == "/set" or item["path"].startswith("/img/b")]
    assert page_one and page_one[0]["path"] == "/", found
    assert any(item["path"].startswith("/img/b") for item in page_two), found
    assert [item for item in page_two if item["cookie"]] == [], page_two
    assert load().FAKE_TOKEN not in json.dumps(page_two)
    rode = sum(1 for item in page_one if item["cookie"] and load().FAKE_TOKEN in item["cookie"])
    print(f"cookie store race: {rode} of page 1's {len(page_one)} requests carried the token with no relay in front")


# The mapper's own answer as the browser gives it back. The unit tests hand stub_answered STUB_SAID; only a browser can say
# that it shows an answer of the mapper's in that shape, with no header of its own beside it. The page at argv 1 holds one
# part of the fake token in its path, so the mapper must answer its load itself. Three runs in one container, against a
# stand-in at the relay's address: "/" and that page; that page alone; and the first again with stub_answered always
# saying no, which shows that the null of the first run is the mapper knowing its own answer, not a load that failed.
STUB_PROBE = r"""
import importlib.util, io, json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
spec = importlib.util.spec_from_file_location("apimap", "/opt/knight/apimap.py")
apimap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apimap)
stubbed = sys.argv[1]
seen, shown, running = [], [], [None]
real = apimap.stub_answered


def told(response):
    said = real(response)
    shown.append({"run": running[0], "path": urlsplit(response.url).path, "status": response.status, "headers": dict(response.headers), "stub": said})
    return said


# It answers every path with a page, so a load that got past the mapper would read as 200 and stand in `seen`, with its
# method and its headers.
class Stand(BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append({"method": self.command, "url": self.path, "headers": dict(self.headers)})
        body = b"<!doctype html><title>stand</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_GET

    def log_message(self, *a):
        pass


host, port = apimap.RELAY.rpartition(":")[::2]
server = ThreadingHTTPServer((host, int(port)), Stand)
threading.Thread(target=server.serve_forever, daemon=True).start()
origin = apimap.browse.Origin(scheme="http", host="localhost", address="127.0.0.1", port=8080)


def mapped(run, pages, knows):
    running[0], apimap.stub_answered = run, knows
    out, err = io.StringIO(), io.StringIO()
    code = apimap.run(origin, 90, pages, out, err)
    return {"code": code, "lines": [json.loads(line) for line in out.getvalue().splitlines()], "said": json.loads(err.getvalue().splitlines()[-1])}


found = {"both": mapped("both", ["/", stubbed], told), "alone": mapped("alone", [stubbed], told),
         "blind": mapped("blind", ["/", stubbed], lambda response: False)}
server.shutdown()
print(json.dumps({**found, "seen": seen, "shown": shown}))
"""


@live
def test_in_the_image_the_browser_shows_the_mappers_own_answer_as_the_mapper_knows_it():
    # stub_answered knows the mapper's own answer by its status and its one header. A browser that showed one header
    # more would have a page the target never sent read as opened with 200, and its run as having reached the target.
    from knight import daemons, images

    import livelab

    stubbed = "/t/" + load().TOKEN_PARTS[1]
    tag = images.ensure("browser", daemon=daemons.lanes())
    probe = livelab.docker(*HARDENED, tag, "-c", STUB_PROBE, stubbed, timeout=300)
    assert probe.returncode == 0, probe.stderr[-2000:]
    found = json.loads(probe.stdout.strip().splitlines()[-1])
    assert any(urlsplit(item["url"]).path == "/" for item in found["seen"]), found
    assert [item for item in found["seen"] if load()._token_in(json.dumps(item))] == [], found["seen"]

    # What the browser showed of each answer: the mapper's own in the unit tests' shape, the stand-in's as no answer of it.
    # Each run that asks for a null has one of its own, so a load that failed in one of them is not taken for it.
    own = [item for item in found["shown"] if item["path"] == stubbed]
    assert {item["run"] for item in own} == {"both", "alone"}, found["shown"]
    assert all((item["status"], item["headers"], item["stub"]) == (200, STUB_SAID, True) for item in own), found["shown"]
    others = [item for item in found["shown"] if item["path"] != stubbed]
    assert others and not any(item["stub"] for item in others), found["shown"]

    def pages(which):
        return {line["path"]: line["status"] for line in found[which]["lines"] if line["kind"] == "page"}

    assert pages("both") == {"/": 200, stubbed: None}, found["both"]
    assert found["both"]["code"] == 0 and found["both"]["lines"][-1]["opened"] == 1, found["both"]
    # With no other page the target was never reached, and the run says so.
    assert pages("alone") == {stubbed: None} and found["alone"]["lines"][-1]["opened"] == 0, found["alone"]
    assert found["alone"]["code"] == load().browse.REFUSED and found["alone"]["said"]["summary"]["refusal"] == "target_unreached", found["alone"]
    # Not knowing its own answer, the mapper says 200: the answer did reach the browser, and it was the mapper's.
    assert pages("blind") == {"/": 200, stubbed: 200} and found["blind"]["lines"][-1]["opened"] == 2, found["blind"]
    assert [(line["page"], line["method"]) for line in found["blind"]["lines"] if line["kind"] == "request" and line["path"] == stubbed] == [
        (stubbed, "GET")], found["blind"]


def test_the_mapper_waits_for_the_addresses_before_it_starts_chromium(apimap, monkeypatch):
    # As the browser does (tests/test_browser.py): an address that becomes valid while a page loads costs it requests.
    order = []
    monkeypatch.setattr(apimap.browse, "settled", lambda: order.append("settled"))
    chromium = type("Chromium", (), {"launch": lambda self, **kw: order.append("launch")})()
    apimap.launch(chromium, apimap.browse.Origin("http", "shop.lab.test", "10.20.30.40", 3000))
    assert order == ["settled", "launch"]
