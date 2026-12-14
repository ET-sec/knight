"""browser/apimap.py, the browser API mapper, driven offline through a fake Playwright: the fixed
fake sign-in it plants, the stub that lets through only a credential-free same-origin GET of five types and answers
everything else itself, the lines it prints for api_map_v1, and the walls it shares with browse.py.

No Docker and no browser: a fake browser emits the requests a page would make, as DevTools pauses them, and records
what the mapper told it to do with each.
"""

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

import pytest
from livelab import lab_tools  # noqa: F401 (the debut tools in each live lab test's home, as every live module has them)

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
APIMAP = ROOT / "browser" / "apimap.py"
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
def apimap():
    return load()


# --- a fake Playwright ----------------------------------------------------------------------------------------------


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
        if path == "about:blank":
            return None
        status = self.world.status.get(path, 200)
        return None if status is None else types.SimpleNamespace(status=status)

    def wait_for_load_state(self, state=None, timeout=None):
        self.world.settled.append((state, timeout))


class Context:
    def __init__(self, world, options):
        self.world, self.options, self.scripts, self.cookies_added = world, options, [], []
        world.context = self

    def add_init_script(self, script):
        self.scripts.append(script)

    def add_cookies(self, cookies):  # never called: no cookie goes in the jar
        self.cookies_added.append(cookies)

    def route(self, pattern, handler):
        pass

    def on(self, event, handler):
        pass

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
    paused("GET", "/static/app.js", "Script", {"Cookie": "a=b"}),
], ids=["xhr", "fetch", "event-source", "ping", "post", "form-page-load", "auth-header", "cookie-header"])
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
    # proxy/relay.py's MARKER_RE, read from its source, since the relay's own imports are not this test's.
    pattern = re.search(r'MARKER_RE = re\.compile\(r"([^"]+)"\)', (ROOT / "proxy" / "relay.py").read_text()).group(1)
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
    assert lines == [{"kind": "page", "path": "/", "status": None},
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


def test_chromium_starts_under_its_own_sandbox_with_browse_pys_launch_switches(apimap, world):
    run(apimap, world)
    origin = apimap.job_of([*ARGV, "--pages", '["/"]'])[0]
    assert world.launched == {"headless": True, "chromium_sandbox": True, "args": apimap.browse.launch_args(origin)}
    assert ("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}) in world.session.sent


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
            f"seccomp={ROOT / 'seccomp' / 'browser.json'}", "--memory", "2g", "--pids-limit", "512",
            "--entrypoint", "/usr/bin/python3")
COOKIE_PROBE = r"""
import importlib.util, io, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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

class Stand(BaseHTTPRequestHandler):
    def do_GET(self):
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

server = ThreadingHTTPServer(("127.0.0.1", 0), Stand)
threading.Thread(target=server.serve_forever, daemon=True).start()
origin = apimap.browse.Origin(scheme="http", host="localhost", address="127.0.0.1", port=server.server_address[1])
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
    # mapper's docstring and LIMITATIONS name, which only the read-only relay holds. Page 1 is held here to what the
    # first wall promises (its load reached the origin and its page line is printed), and the count of its requests
    # that carried the token is printed, not asserted: "no request carries a cookie" is asserted behind the relay, in the
    # commit that wires it.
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
