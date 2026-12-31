"""The signed-in workflow browser, containers/browser-signin/workflow.py, driven offline through test_browser's fake Playwright with
a fake request context, and the recording relay's workflow mode, sandbox/proxy/relay.py --workflow, in a thread and as a program.

Each test failed before this commit: containers/browser-signin/workflow.py did not exist, and the relay took no --workflow, no key, no
sign-in path, kept a plain SHA-256 of every digest and each entry's URL with its query.

What these cannot prove: the bytes a real Chromium and Playwright's driver send and keep. The image test with
a real Chromium and a stand-in target, searching every byte that leaves and the container's temporary folder for the
password and the cookie's value, is held in a run of its own.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import sys
import types
from pathlib import Path

import pytest

import test_browser as tb
from knight import parse
from test_proxy import (  # noqa: F401 - upstream, relay_mod and the reaper are fixtures
    LOOPBACK,
    NAME,
    Upstream,
    _relay_processes_end_with_their_test,
    child,
    connect,
    events,
    frames,
    free_port,
    read_all,
    read_head,
    relay_mod,
    reply,
    status,
    talk,
    upstream,
)

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / "containers/browser-signin" / "workflow.py"
KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
USER, PASSWORD = b"alice", b"Pw-canary-7f3a"
SESSION_VALUE = "sess-canary-91c2"
SIGNIN = ["--signin-kind", "json", "--signin-path", "/shop/login", "--username-field", "user", "--password-field",
          "pass", "--session-kind", "cookie", "--session-name", "shop_checkout", "--check-path", "/shop/whoami"]
STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"},
         {"type": "fill", "role": "textbox", "name": "Note", "value": "leave at the door"},
         {"type": "click", "role": "button", "name": "Pay"}]


def framed(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def stdin_of(account: bytes = USER + b":" + PASSWORD, key: bytes = KEY, extra: bytes = b"") -> io.BytesIO:
    return io.BytesIO(framed(account) + framed(key) + extra)


@pytest.fixture
def workflow(tmp_path):
    spec = importlib.util.spec_from_file_location("workflow_under_test", WORKFLOW)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    mod.browse.ADDRESSES = tmp_path / "no list of addresses"  # never this machine's own, whose addresses come and go
    return mod


# --- a fake request context, beside test_browser's fake Chromium ----------------------------------------------------


class Reply:
    status_text, headers = "OK", {"content-type": "text/html"}

    def __init__(self, status):
        self.status = status
        self.disposed = False

    def dispose(self):
        self.disposed = True


class ApiContext:
    def __init__(self, factory, options):
        self.factory, self.options = factory, options
        self.posts = []
        self.gets = []
        self.replies = []
        self.disposed = False

    def post(self, url, **kw):
        self.posts.append((url, kw))
        self.factory.browser_events().append("signin_post")
        self.replies.append(Reply(self.factory.status))
        return self.replies[-1]

    def get(self, url, **kw):
        self.gets.append((url, kw))
        self.factory.browser_events().append("signin_check")
        self.replies.append(Reply(self.factory.check_status))
        return self.replies[-1]

    def storage_state(self):
        return {"cookies": [{"name": self.factory.cookie, "value": SESSION_VALUE, "domain": "shop.lab.test",
                             "path": "/shop"}], "origins": []}

    def dispose(self):
        self.disposed = True


class Requests:
    """playwright.request: the one factory of request contexts, recording each it made."""

    def __init__(self, chromium):
        self.chromium = chromium
        self.contexts = []
        self.status = 200
        self.check_status = 200
        self.cookie = "shop_checkout"

    def browser_events(self):
        return self.chromium.browser.events if self.chromium.browser is not None else []

    def new_context(self, **options):
        context = ApiContext(self, options)
        self.contexts.append(context)
        return context


def cookies(self):
    """BrowserContext.cookies: the session as the run's browser holds it by then, renewed, with a key a storage state has not."""
    if self.closed:
        raise RuntimeError("the context is closed")
    return [{"name": "shop_checkout", "value": "renewed-in-the-page", "domain": "shop.lab.test", "path": "/shop", "expires": -1,
             "httpOnly": True, "secure": False, "sameSite": "Lax", "partitionKey": "x"}]


def fill(self, value, timeout=None):
    self.page.calls.append(("fill", self.role, self.name, value, self.exact, timeout))


@pytest.fixture
def fake(monkeypatch):
    chromium = tb.Chromium()
    requests = Requests(chromium)

    @contextlib.contextmanager
    def sync_playwright():
        yield types.SimpleNamespace(chromium=chromium, request=requests)

    module = types.ModuleType("playwright.sync_api")
    module.sync_playwright = sync_playwright
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)
    monkeypatch.setattr(tb.Locator, "fill", fill, raising=False)
    monkeypatch.setattr(tb.Context, "cookies", cookies, raising=False)
    monkeypatch.setattr(tb.Page, "content", page_content(chromium), raising=False)
    # A reply as Playwright hands one: its status text and headers, which tell the relay's own answers apart.
    monkeypatch.setattr(tb.Response, "status_text", "OK", raising=False)
    monkeypatch.setattr(tb.Response, "headers", {"content-type": "text/html"}, raising=False)
    chromium.content = "<html><h1>Order confirmed knight-lab-order-confirmed</h1></html>"
    return types.SimpleNamespace(chromium=chromium, requests=requests)


def page_content(chromium):
    """Page.content as a real page gives it in a variant call: `before`, when a test sets one, until a click ran on that
    page, and `content` after it. With no `before` the page always shows `content`."""
    return lambda self: (chromium.before if getattr(chromium, "before", None) is not None and not any(c[0] == "click" for c in self.calls)
                         else chromium.content)


def run(workflow, fake, monkeypatch, steps=STEPS, extra=(), stdin=None, argv=None):
    if "--skip" in extra and getattr(fake.chromium, "before", None) is None:
        fake.chromium.before = "<html><button>Pay</button></html>"
    if "--skip" in extra and not getattr(fake, "weigh", False):
        # The step these runs leave out is a fill, which sends nothing: whether a second run is worth it has tests of its own.
        monkeypatch.setattr(workflow, "worth_a_second", lambda job, record, skip: True)
    monkeypatch.setattr(workflow.browse, "clock", lambda: fake.chromium.clock[0])
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    words = argv if argv is not None else [*tb.ARGV, "--steps", tb.word(steps), *SIGNIN, *extra]
    code = workflow.main(words, stdin=stdin if stdin is not None else stdin_of())
    return code, out.getvalue(), [json.loads(line) for line in err.getvalue().splitlines()]


# --- the sign-in: its own request context, through the relay, before anything records ------------------------------


def test_the_signin_runs_in_its_own_context_through_the_relay_with_no_redirect_before_the_recorded_context(
        workflow, fake, monkeypatch):
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines
    [api] = fake.requests.contexts
    # Its own proxy: Playwright's driver sends it and reads none of Chromium's switches.
    assert api.options == {"proxy": {"server": "http://127.0.0.1:3128"}}
    [(url, kw)] = api.posts
    assert url == "http://shop.lab.test:3000/shop/login"
    assert kw["max_redirects"] == 0 and kw["fail_on_status_code"] is False
    assert kw["headers"] == {"Content-Type": "application/json"}
    assert kw["data"] == b'{"user":"alice","pass":"' + PASSWORD + b'"}'
    assert api.disposed
    browser = fake.chromium.browser
    # The sign-in before any browser context, the ledger's session before both.
    assert browser.events.index("Fetch.enable") < browser.events.index("signin_post") < browser.events.index("new_context")
    [context] = browser.contexts
    # The recorded context opens with the signed-in state alone, and no trace is started.
    assert context.options["storage_state"]["cookies"][0]["name"] == "shop_checkout"
    # Its other options are browse.py's, held equal by test_browser_signin.py.
    assert set(context.options) == {"accept_downloads", "service_workers", "permissions", "record_har_path", "record_har_content",
                                    "record_har_mode", "storage_state"}
    assert context.tracing.started is None
    # The relay's launch: the browser map's, every http URL to the relay.
    [launch] = fake.chromium.launches
    assert launch["args"] == workflow.apimap.launch_args(workflow.browse.Origin("http", "shop.lab.test", "10.20.30.40", 3000))
    assert launch["chromium_sandbox"] is True
    # The fill typed its value into the field by role and name, exactly.
    assert ("fill", "textbox", "Note", "leave at the door", True, 30000) in browser.contexts[0].pages[0].calls


def test_a_form_signin_is_percent_encoded_as_signin_py_does(workflow, fake, monkeypatch):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    words[words.index("json")] = "form"
    code, _, lines = run(workflow, fake, monkeypatch, argv=words, stdin=stdin_of(b"al ice:p&w=1".replace(b" ", b"%")))
    assert code == 0, lines
    [(_, kw)] = fake.requests.contexts[0].posts
    assert kw["data"] == b"user=al%25ice&pass=p%26w%3D1"
    assert kw["headers"] == {"Content-Type": "application/x-www-form-urlencoded"}


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 401, 403, 500, 199])
def test_a_redirect_or_a_status_outside_2xx_ends_the_call_signin_failed_before_any_page(workflow, fake, monkeypatch,
                                                                                         status):
    fake.requests.status = status
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 4 and out == ""
    assert lines[-1]["summary"]["refusal"] == "signin_failed"
    assert fake.chromium.browser.contexts == [] and fake.chromium.browser.closed


def test_a_signin_that_times_out_is_signin_failed_and_its_context_is_disposed(workflow, fake, monkeypatch):
    def timed_out(self, url, **kw):
        raise TimeoutError("the target never answered")

    monkeypatch.setattr(ApiContext, "post", timed_out)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")
    assert fake.chromium.browser.contexts == [] and fake.requests.contexts[0].disposed


def test_a_signin_that_kept_no_cookie_of_the_session_name_is_signin_failed(workflow, fake, monkeypatch):
    fake.requests.cookie = "other"
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")
    assert fake.chromium.browser.contexts == []


# --- The sign-in is held to the scope's check path ----------------------------------------------
# Many apps set a session cookie for every visitor and answer a wrong password with 200 and the form again: the sign-in
# then passed on its 2xx and a cookie's name, and the flow ran signed out under the account. Each test below failed
# before the fix: workflow.py took no --check-path and sent no GET after the POST.


def test_the_signin_gets_the_scopes_check_path_in_the_same_context_after_the_post_with_no_redirect(workflow, fake, monkeypatch):
    code, _, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines
    [api] = fake.requests.contexts
    [(url, kw)] = api.gets
    assert url == "http://shop.lab.test:3000/shop/whoami"
    assert kw["max_redirects"] == 0 and kw["fail_on_status_code"] is False and "data" not in kw
    events = fake.chromium.browser.events
    assert events.index("signin_post") < events.index("signin_check") < events.index("new_context")
    assert all(reply.disposed for reply in api.replies) and api.disposed


@pytest.mark.parametrize("status", [200, 302, 401, 403, 500])
def test_a_check_path_outside_2xx_ends_the_call_signin_failed_before_any_page(workflow, fake, monkeypatch, status):
    fake.requests.check_status = status
    code, out, lines = run(workflow, fake, monkeypatch)
    if status == 200:
        assert code == 0, lines
        return
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")
    assert fake.chromium.browser.contexts == [] and fake.requests.contexts[0].disposed


def test_a_post_that_kept_no_session_sends_no_check(workflow, fake, monkeypatch):
    fake.requests.cookie = "other"
    code, _, lines = run(workflow, fake, monkeypatch)
    assert (code, lines[-1]["summary"]["refusal"]) == (4, "signin_failed")
    assert fake.requests.contexts[0].gets == []


def test_a_check_that_times_out_is_signin_failed(workflow, fake, monkeypatch):
    def timed_out(self, url, **kw):
        raise TimeoutError("the target never answered")

    monkeypatch.setattr(ApiContext, "get", timed_out)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")
    assert fake.chromium.browser.contexts == [] and fake.requests.contexts[0].disposed


@pytest.mark.parametrize("check", ["whoami", "/shop/whoami?next=/", "/shop/who ami", "/" + "a" * 256])
def test_a_check_path_out_of_the_scopes_shape_is_refused_before_launch(workflow, fake, monkeypatch, check):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    words[words.index("/shop/whoami")] = check
    code, _, _ = run(workflow, fake, monkeypatch, argv=words)
    assert code != 0 and fake.chromium.launches == [] and fake.requests.contexts == []


def test_a_call_with_no_check_path_is_refused_before_launch(workflow, fake, monkeypatch):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN[:-2]]
    code, _, _ = run(workflow, fake, monkeypatch, argv=words)
    assert code != 0 and fake.chromium.launches == []


def test_the_frame_and_the_body_are_zeroed_once_the_post_is_sent(workflow, fake, monkeypatch):
    held = []
    real_frames, real_body = workflow.read_frames, workflow.signin_body

    def frames_kept(stream):
        account, key = real_frames(stream)
        held.extend([account, key])
        return account, key

    def body_kept(a, frame):
        body = real_body(a, frame)
        held.append(body)
        return body

    monkeypatch.setattr(workflow, "read_frames", frames_kept)
    monkeypatch.setattr(workflow, "signin_body", body_kept)
    code, _, _ = run(workflow, fake, monkeypatch)
    assert code == 0
    account, key, body = held
    assert len(account) == len(USER) + 1 + len(PASSWORD) and len(key) == 32 and len(body) > len(PASSWORD)
    assert not any(account) and not any(key) and not any(body)


# --- refused before Chromium starts -----------------------------------------------------------------------------------


@pytest.mark.parametrize("stdin, why", [
    (b"", "no frame"),
    (framed(USER + b":" + PASSWORD), "no key frame"),
    (framed(USER + b":" + PASSWORD) + framed(KEY[:31]), "a short key"),
    (framed(USER + b":" + PASSWORD) + framed(KEY + b"x"), "a long key"),
    (framed(USER + b":" + PASSWORD) + framed(KEY) + b"x", "a byte after the key"),
    (framed(b"nocolon") + framed(KEY), "no colon"),
    (framed(b"a\tb:c") + framed(KEY), "a control character"),
    (framed("a:p\u00e4".encode()) + framed(KEY), "a byte past ASCII"),
    (framed(b":pw") + framed(KEY), "no user name"),
    ((4097).to_bytes(4, "big") + b"a:b" + framed(KEY), "over MAX_FRAME"),
])
def test_a_frame_out_of_shape_is_bad_frame_before_launch(workflow, fake, monkeypatch, stdin, why):
    code, out, lines = run(workflow, fake, monkeypatch, stdin=io.BytesIO(stdin))
    assert (code, out, lines) == (2, "", [{"refused": "bad_frame"}]), why
    assert fake.chromium.launches == [] and fake.requests.contexts == []


def test_a_password_with_a_space_is_read_as_the_sign_in_tool_reads_it(workflow):
    """Failed before its fix: Knight keeps such a password and the sign-in tool signs in with it, and this program refused
    the frame, which counted as a try of the account."""
    account, key = workflow.read_frames(io.BytesIO(framed(b"a user:two words ") + framed(KEY)))
    assert (bytes(account), bytes(key)) == (b"a user:two words ", KEY)


def test_a_bearer_session_is_refused_before_launch(workflow, fake, monkeypatch):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    words[words.index("cookie")] = "bearer"
    code, out, lines = run(workflow, fake, monkeypatch, argv=words)
    assert (code, out, lines) == (2, "", [{"refused": "session_kind_unsupported"}])
    assert fake.chromium.launches == []


@pytest.mark.parametrize("change, why", [
    (("--scheme", "https"), "https: the relay ends no TLS"),
    (("--signin-path", "/shop/login?next=/"), "a query in the sign-in path"),
    (("--username-field", "user name"), "a field with a space"),
    (("--session-name", ""), "an empty session name"),
])
def test_an_argument_out_of_form_is_refused_before_launch(workflow, fake, monkeypatch, change, why):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    flag, value = change
    words[words.index(flag) + 1] = value
    code, out, lines = run(workflow, fake, monkeypatch, argv=words)
    assert code == 2 and out == "" and "refused" in lines[0], why
    assert fake.chromium.launches == []


def test_a_browse_step_list_or_a_marker_out_of_grammar_is_refused(workflow, fake, monkeypatch):
    code, _, lines = run(workflow, fake, monkeypatch, steps=[{"type": "open", "path": "/"}])
    assert (code, lines) == (2, [{"refused": "the first step must be sign_in"}])
    code, _, lines = run(workflow, fake, monkeypatch, extra=("--marker", "short"))
    assert code == 2 and lines[0]["refused"].startswith("--marker")
    assert fake.chromium.launches == []


# --- the record: an allow-list, keyed ----------------------------------------------------------------------


CANARY = {"cookie": "cookie-canary-4d1e", "query": "query-canary-8b0c", "title": "title-canary-2f6a",
          "header": "header-canary-c3d9", "location": "location-canary-7a51", "body": "body-canary-e5b2"}


def har_with_canaries():
    """An HTTP Archive (HAR) as Playwright records a signed-in run: the session in both cookie lists, a token in a query, a title, a
    header value, a redirect URL and bodies; and one entry whose relay answer is the relay's own 403."""
    url = f"{tb.ORIGIN}/shop/weak/cart?token={CANARY['query']}#frag"
    entry = {
        "startedDateTime": "2026-12-22T08:00:00.000Z", "time": 1,
        "request": {"method": "POST", "url": url, "httpVersion": "HTTP/1.1",
                    "cookies": [{"name": "shop_checkout", "value": CANARY["cookie"]}],
                    "headers": [{"name": "Cookie", "value": f"shop_checkout={CANARY['cookie']}"},
                                {"name": "X-Note", "value": CANARY["header"]}],
                    "queryString": [{"name": "token", "value": CANARY["query"]}],
                    "postData": {"mimeType": "text/plain", "text": CANARY["body"]}},
        "response": {"status": 302, "statusText": "Found", "redirectURL": f"/next?{CANARY['location']}",
                     "cookies": [{"name": "shop_checkout", "value": CANARY["cookie"]}],
                     "headers": [{"name": "Set-Cookie", "value": f"shop_checkout={CANARY['cookie']}"},
                                 {"name": "Location", "value": CANARY["location"]}],
                     "content": {"size": 4, "mimeType": "text/html", "text": "<p>", "encoding": None}}}
    relay = {"request": {"method": "GET", "url": f"{tb.ORIGIN}/elsewhere", "headers": []},
             "response": {"status": 403, "statusText": "Forbidden",
                          "headers": [{"name": "Content-Length", "value": "0"}, {"name": "Connection", "value": "close"}],
                          "content": {"size": 0, "text": ""}}}
    return {"log": {"pages": [{"title": CANARY["title"], "id": "page@1"}], "entries": [entry, relay]}}


@pytest.fixture
def canaried(workflow, fake, monkeypatch):
    """Runs the workflow over a HAR that holds the canaries, its ledger holding what the HAR holds, so the compare
    passes and each request names its step. The patches are made once a test, however many runs it makes."""
    fake.chromium.content = "<html><title>" + CANARY["title"] + "</title>knight-lab-order-confirmed</html>"
    real_close, real_wire = tb.Context.close, workflow.Flow.wire

    def close(self):
        # The fake's own entries for each request the page made, then the canaries' and the page's title.
        self.browser.har = None
        self.browser.recorded = har_with_canaries()["log"]["entries"]
        real_close(self)
        data = json.loads(self.browser.written)
        data["log"]["pages"] = har_with_canaries()["log"]["pages"]
        Path(self.options["record_har_path"]).write_bytes(json.dumps(data).encode())

    def wire(self, context):
        real_wire(self, context)
        self.ledger.append(("POST", workflow.browse._key(f"{tb.ORIGIN}/shop/weak/cart?token={CANARY['query']}"),
                            hashlib.sha256(CANARY["body"].encode()).hexdigest(), "x"))
        self.ledger_steps.append(3)

    monkeypatch.setattr(tb.Context, "close", close)
    monkeypatch.setattr(workflow.Flow, "wire", wire)

    def go(key=KEY, steps=STEPS, extra=()):
        return run(workflow, fake, monkeypatch, steps=steps, extra=extra, stdin=stdin_of(key=key))

    return go


def test_the_record_keeps_the_allow_list_alone_and_no_canary_of_the_session_query_title_or_headers(canaried):
    code, out, lines = canaried(extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0, lines
    for word in (*CANARY.values(), SESSION_VALUE, PASSWORD.decode(), USER.decode() + ":"):
        assert word not in out and word not in json.dumps(lines), word
    record = json.loads(out)
    assert set(record) == {"workflow", "steps", "requests", "pending"} and record["pending"] == 0
    opened, first, relayed = record["requests"]
    assert (opened["step"], opened["method"], opened["path"], opened["status"]) == (2, "GET", "/shop/weak/cart", 200)
    assert set(first) == {"step", "method", "path", "status", "relay_answer", "blocked", "request_headers",
                          "response_headers", "request_body", "response_body"}
    assert (first["step"], first["method"], first["path"], first["status"], first["relay_answer"]) == \
        (3, "POST", "/shop/weak/cart", 302, False)
    assert first["request_headers"] == ["Cookie", "X-Note"] and first["response_headers"] == ["Set-Cookie", "Location"]
    body = CANARY["body"].encode()
    assert first["request_body"] == {"hmac_sha256": hmac.new(KEY, body, hashlib.sha256).hexdigest(), "bytes": len(body)}
    assert first["request_body"]["hmac_sha256"] != hashlib.sha256(body).hexdigest()
    assert first["response_body"]["bytes"] == 3
    assert (relayed["step"], relayed["status"], relayed["relay_answer"]) == (None, 403, True)
    assert [s["type"] for s in record["steps"]] == ["sign_in", "open", "fill", "click"]
    assert all(s["ran"] for s in record["steps"]) and record["steps"][-1]["marker_seen"] is True
    assert "marker_seen" not in record["steps"][0]


def test_two_equal_bodies_give_one_keyed_hash_and_another_key_another(canaried):
    _, out_a, _ = canaried()
    _, out_b, _ = canaried()
    _, out_c, _ = canaried(key=OTHER_KEY)
    a, b, c = (json.loads(o)["requests"][1]["request_body"]["hmac_sha256"] for o in (out_a, out_b, out_c))
    assert a == b != c


def test_the_screenshot_digest_is_keyed_and_no_trace_line_is_written(fake, canaried):
    code, _, lines = canaried(steps=[*STEPS, {"type": "capture"}])
    assert code == 0
    shots = [line for line in lines if "summary" not in line]
    assert shots == [{"hmac_sha256": hmac.new(KEY, tb.Browser(fake.chromium).shot, hashlib.sha256).hexdigest(),
                      "bytes": len(tb.Browser(fake.chromium).shot)}]


def test_marker_seen_is_false_without_it_and_null_with_no_marker(workflow, fake, monkeypatch):
    fake.chromium.content = "<html>no confirmation</html>"
    code, out, _ = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0 and json.loads(out)["steps"][-1]["marker_seen"] is False
    code, out, _ = run(workflow, fake, monkeypatch)
    assert code == 0 and json.loads(out)["steps"][-1]["marker_seen"] is None


def test_an_unrecorded_request_is_shown_by_its_path_alone(workflow, fake, monkeypatch):
    real_wire = workflow.Flow.wire

    def wire(self, context):
        real_wire(self, context)
        self.ledger.append(("GET", "k", workflow.browse.EMPTY, f"{tb.ORIGIN}/beacon?token={CANARY['query']}"))
        self.ledger_steps.append(2)

    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 4 and out == ""
    summary = lines[-1]["summary"]
    assert summary["refusal"] == "request_unrecorded" and summary["ledger"]["first"] == [["GET", "/beacon"]]
    assert CANARY["query"] not in json.dumps(lines)


# --- the relay's workflow mode ----------------------------------------------------------------------------------------


def keyed_relay(relay_mod, upstream, key=KEY, signin="/shop/login"):
    out = io.BytesIO()
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0, read_only=False,
                            out=out, key=bytearray(key), signin_path=signin)
    relay.start()
    return relay, out


def capture(relay, out):
    relay.stop()
    return json.loads(b"".join(body for kind, body in frames(out.getvalue()) if kind == b"C"))


def ask(relay, upstream, method, path, extra=b"", body=b""):
    host = f"{NAME}:{upstream.port}".encode()
    head = method + b" http://" + host + path + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + extra
    if body:
        head += b"Content-Length: " + str(len(body)).encode() + b"\r\n"
    return talk(relay.port, head + b"\r\n" + body)


def keyed_hex(key, data):
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def test_the_workflow_relay_keys_every_digest_and_cuts_each_query(relay_mod):
    upstream = Upstream([reply(b"BODY", extra=b"Set-Cookie: s=" + SESSION_VALUE.encode() + b"\r\n"), reply(b"BODY")])
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        cookie = b"Cookie: shop_checkout=" + SESSION_VALUE.encode() + b"\r\n"
        got = ask(relay, upstream, b"GET", b"/cart?token=" + CANARY["query"].encode(), cookie)
        assert status(got) == 200
        assert status(ask(relay, upstream, b"POST", b"/shop/pay", cookie, b"PAYBODY")) == 200
        har = capture(relay, out)
    finally:
        upstream.close()
    text = json.dumps(har)
    assert CANARY["query"] not in text and SESSION_VALUE not in text
    first, second = har["log"]["entries"]
    assert first["request"]["url"] == f"http://{NAME}:{upstream.port}/cart"
    assert second["request"]["postData"]["_sha256"] == keyed_hex(KEY, b"PAYBODY") != relay_mod.hexdigest(None, b"PAYBODY")
    assert second["request"]["bodySize"] == 7 and second["request"]["postData"]["_size"] == 7
    assert first["response"]["content"]["_sha256"] == keyed_hex(KEY, b"BODY")
    # Each head's header lines, keyed: the relay's plain digest of the same lines is not what the capture holds.
    head, _ = upstream.requests[0]
    lines = head[head.index(b"\r\n") + 2:]
    assert first["request"]["_headers_sha256"] == keyed_hex(KEY, lines)
    # The reply's head too, which holds the session the target set, as the browser was sent it. No test held it before.
    answered = got[got.index(b"\r\n") + 2:got.index(b"\r\n\r\n") + 4]
    assert SESSION_VALUE.encode() in answered
    assert first["response"]["_headers_sha256"] == keyed_hex(KEY, answered) != relay_mod.hexdigest(None, answered)
    assert har["log"]["_proxy"]["keyed"] is True


def test_the_digest_of_an_address_past_its_cut_is_keyed_with_the_rest(relay_mod):
    """An address past URL_MAX is kept with a digest of the whole, and the whole can hold the
    session. Failed before: the digest was a plain SHA-256, so whoever held the capture could test a guess at the token. The
    read-only relay's stays plain (tests/test_proxy.py, L1)."""
    upstream = Upstream([reply(b"BODY")])
    path = b"/cart;jsessionid=" + SESSION_VALUE.encode() + b"?pad=" + b"a" * relay_mod.URL_MAX + b"&token=" + CANARY["query"].encode()
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        assert status(ask(relay, upstream, b"GET", path)) == 200
        har = capture(relay, out)
    finally:
        upstream.close()
    [entry] = har["log"]["entries"]
    whole = f"http://{NAME}:{upstream.port}".encode() + path
    assert entry["request"]["_url_sha256"] == keyed_hex(KEY, whole) != relay_mod.hexdigest(None, whole)
    assert entry["request"]["url"] == f"http://{NAME}:{upstream.port}/cart"
    assert SESSION_VALUE not in json.dumps(har) and CANARY["query"] not in json.dumps(har)


def test_no_digest_of_the_relays_can_be_made_without_saying_which_key(relay_mod):
    """Failed before: an earlier call with one argument would have written the plain SHA-256
    of a reply head, its Set-Cookie among it, while the capture said it was keyed."""
    import inspect

    for taker in (relay_mod.header_lines, relay_mod.Exchange, relay_mod.hexdigest):
        assert inspect.signature(taker).parameters["key"].default is inspect.Parameter.empty, taker
    with pytest.raises(TypeError):
        relay_mod.header_lines(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=b\r\n\r\n")


def test_the_signin_posts_length_is_null_and_another_posts_is_kept(relay_mod):
    upstream = Upstream([reply(b"ok"), reply(b"ok"), reply(b"ok")])
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        form = b"user=alice&pass=" + PASSWORD
        assert status(ask(relay, upstream, b"POST", b"/shop/login", body=form)) == 200
        assert status(ask(relay, upstream, b"POST", b"/shop/login?next=/", body=form)) == 200
        assert status(ask(relay, upstream, b"POST", b"/shop/loginx", body=form)) == 200
        har = capture(relay, out)
    finally:
        upstream.close()
    sizes = [(e["request"]["bodySize"], e["request"]["postData"]["_size"]) for e in har["log"]["entries"]]
    assert sizes == [(None, None), (None, None), (len(form), len(form))]
    assert PASSWORD.decode() not in json.dumps(har)


def test_a_refused_replys_raw_header_digest_is_keyed(relay_mod):
    bad = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\nSet-Cookie: s=" + SESSION_VALUE.encode() \
        + b"\r\n\r\nx"
    upstream = Upstream([bad])
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        assert status(ask(relay, upstream, b"GET", b"/")) == 502
        har = capture(relay, out)
    finally:
        upstream.close()
    [refusal] = har["log"]["_proxy"]["refusals"]
    [entry] = har["log"]["entries"]
    raw = bad[:bad.index(b"\r\n\r\n") + 4]
    assert refusal["_raw_header_sha256"] == entry["response"]["_raw_header_sha256"] == keyed_hex(KEY, raw)


def test_the_relay_zeroes_its_key_at_the_stop(relay_mod, upstream):
    key = bytearray(KEY)
    relay = relay_mod.Relay(relay_mod.Origin("http", NAME, upstream.port), LOOPBACK, listen_port=0, read_only=False,
                            out=io.BytesIO(), key=key, signin_path="/shop/login")
    relay.start()
    relay.stop()
    assert not any(key)


def test_the_workflow_mode_takes_its_words_together_and_with_pass_credentials_alone(relay_mod):
    good = ["--address", LOOPBACK, "--port", "8080", "--name", NAME, "--scheme", "http"]
    args = relay_mod.parse_args([*good, "--pass-credentials", "--workflow", "--signin-path", "/shop/login"])
    assert (args.workflow, args.signin_path) == (True, "/shop/login")
    assert relay_mod.parse_args(good).workflow is False and relay_mod.parse_args(good).signin_path is None
    for extra in (["--workflow", "--signin-path", "/shop/login"], ["--pass-credentials", "--workflow"],
                  ["--pass-credentials", "--signin-path", "/shop/login"],
                  ["--pass-credentials", "--workflow", "--signin-path", "/shop/login?x=1"],
                  ["--pass-credentials", "--workflow", "--signin-path", "shop"],
                  ["--pass-credentials", "--workflow", "--signin-path", "/" + "a" * 256]):
        with pytest.raises(SystemExit):
            relay_mod.parse_args([*good, *extra])
    origin = relay_mod.Origin("http", NAME, 8080)
    for kw in ({"key": bytearray(KEY)}, {"signin_path": "/shop/login"},
               {"key": bytearray(KEY), "signin_path": "/shop/login", "read_only": True},
               {"key": bytearray(KEY[:31]), "signin_path": "/shop/login"}):
        with pytest.raises(ValueError):
            relay_mod.Relay(origin, LOOPBACK, **{"read_only": False, **kw})
    assert relay_mod.KEY_BYTES == 32


def program(tmp_path, upstream, stdin: bytes):
    port = free_port()
    proc = child(tmp_path, "--address", LOOPBACK, "--port", str(upstream.port), "--name", NAME, "--scheme", "http",
                 "--listen-port", str(port), "--pass-credentials", "--workflow", "--signin-path", "/shop/login")
    proc.stdin.write(stdin)
    proc.stdin.flush()
    return proc, port


def test_the_relay_program_reads_its_key_frame_before_ready_and_keys_its_capture(relay_mod, tmp_path):
    upstream = Upstream([reply(b"BODY")])
    try:
        proc, port = program(tmp_path, upstream, (32).to_bytes(4, "big") + KEY)
        first = proc.stdout.read(5)
        length = int.from_bytes(first[:4], "big")
        body = proc.stdout.read(length - 1)
        ready = json.loads(body)
        assert ready["ready"] is True and ready["mode"] == "pass_credentials"
        host = f"{NAME}:{upstream.port}".encode()
        assert status(talk(port, b"GET http://" + host + b"/?q=" + CANARY["query"].encode() + b" HTTP/1.1\r\nHost: "
                           + host + b"\r\n\r\n")) == 200
        proc.stdin.close()
        rest = proc.stdout.read()
        proc.wait(timeout=10)
    finally:
        upstream.close()
    assert proc.returncode == 0
    said = first + body + rest
    har = json.loads(b"".join(body for kind, body in frames(said) if kind == b"C"))
    [entry] = har["log"]["entries"]
    assert entry["response"]["content"]["_sha256"] == keyed_hex(KEY, b"BODY")
    assert CANARY["query"] not in json.dumps(har) and KEY.hex() not in said.decode("latin-1")
    assert events(said)[-1]["done"] is True


@pytest.mark.parametrize("stdin", [b"", (32).to_bytes(4, "big") + KEY[:10], (31).to_bytes(4, "big") + KEY[:31],
                                   (33).to_bytes(4, "big") + KEY + b"x"])
def test_a_relay_program_with_no_whole_key_frame_ends_call_failed_before_it_listens(relay_mod, tmp_path, stdin):
    upstream = Upstream()
    try:
        proc, port = program(tmp_path, upstream, stdin)
        proc.stdin.close()
        said = proc.stdout.read()
        proc.wait(timeout=10)
    finally:
        upstream.close()
    assert proc.returncode == 1
    assert events(said) == [{"error": "call_failed"}]
    assert upstream.connections == []


# --- gaps mutation testing found --------------------------------------------------------
# Each test below goes red when one line of containers/browser-signin/workflow.py that no other test held is broken.


@pytest.mark.parametrize("flag", ["--signin-kind", "--signin-path", "--username-field", "--password-field",
                                  "--session-kind", "--session-name", "--steps", "--scheme", "--timeout"])
def test_a_call_with_any_flag_left_out_is_refused_before_launch(workflow, fake, monkeypatch, flag):
    # 99 to 110: every flag is required.
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    at = words.index(flag)
    del words[at:at + 2]
    code, out, lines = run(workflow, fake, monkeypatch, argv=words)
    assert code == 2 and out == "" and "refused" in lines[0], flag
    assert fake.chromium.launches == []


def test_an_abbreviated_or_repeated_flag_is_refused_before_launch(workflow, fake, monkeypatch):
    # 98: no abbreviation, so each flag has the one spelling the profile writes.
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    words[words.index("--signin-kind")] = "--signin-k"
    code, _, lines = run(workflow, fake, monkeypatch, argv=words)
    assert code == 2 and "refused" in lines[0]
    code, _, lines = run(workflow, fake, monkeypatch, extra=("--session-name", "other"))
    assert code == 2 and lines[0]["refused"] == "--session-name is given more than once"
    assert fake.chromium.launches == []


@pytest.mark.parametrize("stdin", [
    framed(USER + b":" + PASSWORD) + (32).to_bytes(4, "big") + KEY[:10],
    (20).to_bytes(4, "big") + USER + b":pw",
], ids=["a key frame shorter than its header", "an account frame shorter than its header"])
def test_a_frame_shorter_than_its_header_is_bad_frame_and_every_byte_read_is_zeroed(workflow, fake, monkeypatch, stdin):
    # 179 and 164: a short frame is refused, never zero-padded, and each buffer read is zeroed before the refusal.
    held = []
    real = workflow._frame

    def kept(stream, into, low, high):
        try:
            return real(stream, into, low, high)
        finally:
            held[:] = list(into)

    monkeypatch.setattr(workflow, "_frame", kept)
    code, out, lines = run(workflow, fake, monkeypatch, stdin=io.BytesIO(stdin))
    assert (code, out, lines) == (2, "", [{"refused": "bad_frame"}])
    assert held and not any(any(buffer) for buffer in held)


def test_the_escaped_user_name_and_password_are_zeroed_once_copied(workflow):
    # 210 and 211.
    made = []
    real = workflow._json_escaped

    def kept(view):
        made.append(real(view))
        return made[-1]

    workflow._json_escaped = kept
    a = workflow._arguments([*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN])
    body = workflow.signin_body(a, bytearray(USER + b":" + PASSWORD))
    assert bytes(body) == b'{"user":"alice","pass":"' + PASSWORD + b'"}'
    assert len(made) == 2 and not any(made[0]) and not any(made[1])


def test_the_frame_is_zeroed_before_the_post_is_sent_and_the_reply_disposed(workflow, fake, monkeypatch):
    # 373 and 382.
    held = []
    real = workflow.read_frames

    def kept(stream):
        account, key = real(stream)
        held.append(account)
        return account, key

    seen = []
    real_post = ApiContext.post

    def post(self, url, **kw):
        seen.append(bytes(held[0]))
        return real_post(self, url, **kw)

    monkeypatch.setattr(workflow, "read_frames", kept)
    monkeypatch.setattr(ApiContext, "post", post)
    code, _, _ = run(workflow, fake, monkeypatch)
    assert code == 0 and not any(seen[0])
    assert all(reply.disposed for reply in fake.requests.contexts[0].replies)


def test_each_step_runs_as_typed_and_the_record_says_which_reached_the_target(workflow, fake, monkeypatch):
    # 245, 253, 273 and 309: the click is sent by role and exact name, sign_in and the open reached the target, the
    # fill and the click got no reply of the target's own.
    code, out, _ = run(workflow, fake, monkeypatch)
    assert code == 0
    calls = fake.chromium.browser.contexts[0].pages[0].calls
    assert ("click", "button", "Pay", True, 30000) in calls
    assert [(s["ran"], s["reached"]) for s in json.loads(out)["steps"]] == [(True, True), (True, True), (True, False),
                                                                            (True, False)]


def test_a_step_that_fails_ends_the_run_there_and_marker_seen_stays_false(workflow, fake, monkeypatch):
    # 230, 279 and 280: the failed click is named, no step after it runs, and a marker given is false, not true.
    real_wire = workflow.Flow.wire

    def wire(self, context):
        real_wire(self, context)
        self.page.browser.fail_on = ("click", "Pay")

    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, out, lines = run(workflow, fake, monkeypatch, steps=[*STEPS, {"type": "capture"}],
                           extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0
    summary = lines[-1]["summary"]
    assert summary["failed_step"] == {"step": 4, "error": "RuntimeError"} and summary["steps_run"] == 3
    steps = json.loads(out)["steps"]
    assert [s["ran"] for s in steps] == [True, True, True, False, False] and steps[-1]["marker_seen"] is False
    assert not any(call[0] == "screenshot" for call in fake.chromium.browser.contexts[0].pages[0].calls)


def test_a_page_whose_content_cannot_be_read_has_not_seen_the_marker(workflow, fake, monkeypatch):
    # 286.
    def unreadable(self):
        raise RuntimeError("the page is gone")

    monkeypatch.setattr(tb.Page, "content", unreadable)
    code, out, _ = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0 and json.loads(out)["steps"][-1]["marker_seen"] is False


def test_a_run_past_its_deadline_stops_there(workflow, fake, monkeypatch):
    # 258 and 259: the open takes the job past its deadline, so the fill and the click never run.
    monkeypatch.setattr(tb.Browser, "__init__", _slow(tb.Browser.__init__))
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 0
    assert lines[-1]["summary"]["stopped"] == "deadline" and lines[-1]["summary"]["steps_run"] == 2
    assert [s["ran"] for s in json.loads(out)["steps"]] == [True, True, False, False]


def _slow(init):
    def slow(self, chromium):
        init(self, chromium)
        self.step_seconds = 1000.0

    return slow


def test_a_relay_answer_is_no_reply_of_the_target(workflow, fake, monkeypatch):
    # 241, 243, 270 and 271: the relay's own 403 to every navigation reaches nothing.
    monkeypatch.setattr(tb.Response, "status_text", "Forbidden")
    monkeypatch.setattr(tb.Response, "headers", {"content-length": "0", "connection": "close"})
    real_init = tb.Browser.__init__

    def init(self, chromium):
        real_init(self, chromium)
        self.reply = 403

    monkeypatch.setattr(tb.Browser, "__init__", init)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 4 and lines[-1]["summary"]["refusal"] == "target_unreached"
    assert [s["reached"] for s in json.loads(out)["steps"]] == [True, False, False, False]


def test_a_reply_whose_fields_cannot_be_read_counts_as_the_relays(workflow):
    # 320 and 322: claims less.
    assert workflow._answered_by_relay(types.SimpleNamespace(status=200)) is True
    answer = types.SimpleNamespace(status=403, status_text="Forbidden", headers={"content-length": "0", "connection": "close"})
    assert workflow._answered_by_relay(answer) is True
    assert workflow._answered_by_relay(types.SimpleNamespace(status=200, status_text="OK", headers={})) is False


def test_a_reply_to_a_navigation_that_then_failed_still_reached_the_target(workflow, fake, monkeypatch):
    # 265 and 269: the reply is counted while the open runs, though goto then raised.
    real_init = tb.Browser.__init__

    def init(self, chromium):
        real_init(self, chromium)
        self.nav_error = TimeoutError("load never fired")

    monkeypatch.setattr(tb.Browser, "__init__", init)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 0 and lines[-1]["summary"]["failed_step"] == {"step": 2, "error": "TimeoutError"}
    assert [s["ran"] for s in json.loads(out)["steps"]] == [True, False, False, False]


def test_the_record_helpers_keep_their_shapes(workflow):
    # 327, 335, 340, 346, 352, 353, 358, 360, 363 and 365.
    assert workflow._status({"status": True}) is None and workflow._status({"status": 302}) == 302
    assert workflow._status({"status": "200"}) is None
    relay = {"status": 403, "statusText": "Forbidden",
             "headers": [{"name": "Content-Length", "value": "0"}, {"name": "Connection", "value": "close"}]}
    assert workflow._relay_answer(relay) is True
    assert workflow._relay_answer({**relay, "statusText": "Forbidden by the app"}) is False
    assert workflow._relay_answer({**relay, "headers": [{"name": "Content-Length", "value": "0"}]}) is False
    assert workflow._names({"headers": [{"name": "A"}, "B", {"name": 7}, {"value": "x"}]}) == ["A"]
    assert workflow._request_bytes({}) == b"" and workflow._request_bytes({"postData": "x"}) is None
    assert workflow._request_bytes({"postData": {"text": "ab"}}) == b"ab"
    assert workflow._reply_bytes({}) == b"" and workflow._reply_bytes({"content": {"text": 3}}) is None
    assert workflow._reply_bytes({"content": {"text": "aGk=", "encoding": "base64"}}) == b"hi"
    assert workflow._reply_bytes({"content": {"text": "a$k=", "encoding": "base64"}}) is None
    assert workflow._reply_bytes({"content": {"text": "aGk="}}) == b"aGk="


# --- faults that probes of the browser showed ------------------------------
# Each test below failed before its fix, with the gap tests above in place.


class Yielding:
    """A DevTools session whose send, as the sync client's does, lets the next queued event run before it returns."""

    def __init__(self):
        self.sent, self.next = [], None

    def send(self, method, params=None):
        self.sent.append(method)
        if self.next is not None:
            run_next, self.next = self.next, None
            run_next()


def bare_flow(workflow, marker=None):
    origin = workflow.browse.Origin("http", "shop.lab.test", "10.20.30.40", 3000)
    return workflow.Flow(origin, workflow.browse.clock() + 500, bytearray(KEY), marker)


def pause(n, url, method="GET"):
    return {"requestId": f"r{n}", "request": {"method": method, "url": url}}


def test_b1_a_failed_request_beside_a_continued_one_writes_one_step_for_one_ledger_row(workflow):
    job = bare_flow(workflow)
    session = Yielding()
    job.step = 2
    session.next = lambda: job.paused(session, pause("b", f"{tb.ORIGIN}/app.js"))
    job.paused(session, pause("a", "https://cdn.example/lib.js"))  # failed off the origin; b arrives while it waits
    assert session.sent == ["Fetch.failRequest", "Fetch.continueRequest"]
    assert len(job.ledger) == 1 and job.ledger_steps == [2]
    har = {"log": {"entries": []}}
    assert job.record(har, [{"type": "sign_in"}, {"type": "open", "path": "/"}], 2)["requests"] == []


def test_b1_a_request_is_named_under_the_step_that_made_it_though_the_next_began_while_it_waited(workflow):
    job = bare_flow(workflow)
    session = Yielding()
    job.step = 3
    session.next = lambda: setattr(job, "step", 4)
    job.paused(session, pause("p", f"{tb.ORIGIN}/pay", "POST"))
    assert job.ledger_steps == [3]


def test_b1_a_request_past_the_cap_writes_no_step(workflow):
    job = bare_flow(workflow)
    session = Yielding()
    job.step = 2
    job.ledger_count = workflow.browse.MAX_REQUESTS
    job.paused(session, pause("c", f"{tb.ORIGIN}/late"))
    assert session.sent == ["Fetch.failRequest"] and job.ledger_steps == [] and job.ledger == []


def test_b2_a_blocked_request_off_the_origin_keeps_no_path_and_says_it_was_blocked(workflow):
    job = bare_flow(workflow)
    blocked = {"status": -1, "headers": [], "content": {}, "_failureText": "net::ERR_BLOCKED_BY_CLIENT"}
    har = {"log": {"entries": [
        {"request": {"method": "POST", "url": "https://tracker.example/checkout/confirm?sid=1", "headers": []},
         "response": blocked},
        {"request": {"method": "GET", "url": f"{tb.ORIGIN}/late", "headers": []}, "response": blocked},
        {"request": {"method": "GET", "url": f"{tb.ORIGIN}/cart", "headers": []},
         "response": {"status": 200, "headers": [], "content": {}}}]}}
    first, second, third = job.record(har, [{"type": "sign_in"}, {"type": "open", "path": "/"}], 2)["requests"]
    assert (first["path"], first["blocked"]) == (None, True) and "tracker.example" not in json.dumps(first)
    assert "/checkout/confirm" not in json.dumps(first)
    assert (second["path"], second["blocked"]) == ("/late", True)
    assert (third["path"], third["blocked"]) == ("/cart", False)


@pytest.mark.parametrize("where", ["value", "name", "path"])
def test_b3_a_marker_any_step_types_or_opens_is_refused_before_launch(workflow, fake, monkeypatch, where):
    marker = "ORDER-OK-12345"
    steps = [{"type": "sign_in"}, {"type": "open", "path": "/checkout"},
             {"type": "fill", "role": "textbox", "name": "Note", "value": "leave it"}]
    if where == "path":
        steps[1]["path"] = f"/checkout/{marker}"
    else:
        steps[2][where] = f"x {marker} x"
    code, out, lines = run(workflow, fake, monkeypatch, steps=steps, extra=("--marker", marker))
    assert (code, out) == (2, "") and lines == [{"refused": "--marker is text a step types or opens, so a page could "
                                                            "echo it back"}]
    assert fake.chromium.launches == []


def test_b4_main_reads_standard_inputs_raw_stream_as_signin_py_does(workflow, fake, monkeypatch):
    class Buffered:
        raw = stdin_of()

        def read(self, *a):
            raise AssertionError("the buffered reader would keep the frames past their zeroing")

        readinto = peek = read1 = read

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=Buffered()))
    monkeypatch.setattr(workflow.browse, "clock", lambda: fake.chromium.clock[0])
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    assert workflow.main([*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]) == 0, err.getvalue()


def test_b4_the_body_is_zeroed_when_the_request_context_cannot_be_made(workflow, fake, monkeypatch):
    held = []
    real = workflow.signin_body

    def kept(a, frame):
        held.append(real(a, frame))
        return held[-1]

    def refused(self, **options):
        raise RuntimeError("the driver is gone")

    monkeypatch.setattr(workflow, "signin_body", kept)
    monkeypatch.setattr(Requests, "new_context", refused)
    code, _, lines = run(workflow, fake, monkeypatch)
    assert (code, lines[-1]["summary"]["refusal"]) == (4, "signin_failed")
    assert held and not any(held[0])


def load_signin():
    spec = importlib.util.spec_from_file_location("signin_for_parity", ROOT / "containers/signin" / "signin.py")
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.mark.parametrize("kind", ["json", "form"])
@pytest.mark.parametrize("frame", [b"alice:" + PASSWORD, b'a"b\\c:p"w\\x', b"al%ice:p&w=1/~._-", b"u:" + bytes(range(0x21, 0x7f))])
def test_b4_the_body_is_signin_pys_built_the_same_way(workflow, kind, frame):
    signin = load_signin()
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN]
    words[words.index("json")] = kind
    a = workflow._arguments(words)
    theirs = signin.signin_body({"kind": kind, "username_field": "user", "password_field": "pass"}, bytearray(frame))
    assert workflow.signin_body(a, bytearray(frame)) == theirs
    # Each helper gives signin.py's own bytes too, in a buffer the caller can zero (the line that
    # stood here asked only that each had a docstring, which nothing could fail).
    view = memoryview(frame)
    for name in ("_json_escaped", "_form_escaped"):
        ours = getattr(workflow, name)(view)
        assert type(ours) is bytearray and ours == getattr(signin, name)(view), name
    parts = [b'{"', bytearray(frame), view]
    ours = workflow._joined(parts)
    assert type(ours) is bytearray and ours == signin._joined(parts) == b'{"' + frame + frame


@pytest.mark.parametrize("cookies, why", [
    ([{"name": "shop_checkout", "value": SESSION_VALUE}, {"name": "shop_checkout", "value": "other"}], "two of the name"),
    ([{"name": "shop_checkout", "value": ""}], "empty"),
    # Under SESSION_MIN the record's own search would find it in any path. Failed before: signed in.
    ([{"name": "shop_checkout", "value": "a"}], "one character"), ([{"name": "shop_checkout", "value": "abcdefg"}], "seven"),
    ([{"name": "shop_checkout", "value": '"abcdefg"'}], "seven and its quotes"),
    ([{"name": "shop_checkout", "value": "a b"}], "a space"),
    ([{"name": "shop_checkout", "value": "a;b"}], "a semicolon"),
    ([{"name": "shop_checkout", "value": "a,b"}], "a comma"),
    ([{"name": "shop_checkout", "value": "é"}], "past ASCII"),
    ([{"name": "shop_checkout", "value": "a" * 4097}], "over MAX_SESSION"),
    ([{"name": "shop_checkout", "value": 7}], "not text"),
])
def test_b7_a_session_cookie_is_held_to_signin_pys_rules(workflow, fake, monkeypatch, cookies, why):
    # Each names the host and a path the first open is under, so the value or the count alone is what refuses it.
    held = [{"domain": "shop.lab.test", "path": "/shop", **c} for c in cookies]
    monkeypatch.setattr(ApiContext, "storage_state", lambda self: {"cookies": held, "origins": []})
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed"), why


def test_b7_a_quoted_cookie_value_of_cookie_octets_signs_in(workflow, fake, monkeypatch):
    monkeypatch.setattr(ApiContext, "storage_state",
                        lambda self: {"cookies": [{"name": "shop_checkout", "value": '"abcdefgh"', "domain": "shop.lab.test",
                                                   "path": "/"}], "origins": []})
    code, _, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines


def test_b8_each_path_segment_is_cut_at_its_semicolon(workflow):
    job = bare_flow(workflow)
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": f"{tb.ORIGIN}/cart;jsessionid=4F2A9C/items;v=2?x=1", "headers": []},
         "response": {"status": 200, "headers": [], "content": {}}}]}}
    [request] = job.record(har, [{"type": "sign_in"}, {"type": "open", "path": "/"}], 2)["requests"]
    assert request["path"] == "/cart/items"


def test_b8_the_workflow_relay_cuts_each_segment_at_its_semicolon(relay_mod):
    assert relay_mod.path_alone("http://shop.lab.test:3000/cart;jsessionid=4F2A9C/items;v=2?x=1#f") == \
        "http://shop.lab.test:3000/cart/items"
    assert relay_mod.path_alone("/a;b") == "/a"


def test_b5_a_byte_after_the_key_frame_fails_the_relay(relay_mod, tmp_path):
    upstream = Upstream()
    try:
        proc, port = program(tmp_path, upstream, (32).to_bytes(4, "big") + KEY)
        first = proc.stdout.read(5)
        proc.stdout.read(int.from_bytes(first[:4], "big") - 1)
        proc.stdin.write(b"x")
        proc.stdin.flush()
        proc.stdin.close()
        rest = proc.stdout.read()
        proc.wait(timeout=10)
    finally:
        upstream.close()
    assert proc.returncode == 1 and events(rest)[-1] == {"error": "call_failed"}


def test_b6_the_signin_body_is_left_out_of_bytes_to_target(relay_mod):
    counted = []
    for body in (b"user=alice&pass=" + b"p" * 3, b"user=alice&pass=" + b"p" * 89):
        upstream = Upstream([reply(b"ok"), reply(b"ok")])
        try:
            relay, out = keyed_relay(relay_mod, upstream)
            assert status(ask(relay, upstream, b"POST", b"/shop/login", body=body)) == 200
            har = capture(relay, out)
        finally:
            upstream.close()
        counted.append(har["log"]["_proxy"]["counts"]["bytes_to_target"])
    # Bodies of 19 and 105 bytes; the heads differ by the one more digit of the longer Content-Length alone.
    assert counted[1] - counted[0] == 1


# --- more cases ------------------------------------------------------------
# Failed before the fix: the summary's first unrecorded requests kept a ;jsessionid= path parameter and a method of any
# length, a step the deadline stopped was named as the one a late request came from, and a step that failed read as
# reached.


def test_an_unrecorded_requests_method_and_path_are_cut_as_the_records_are(workflow, fake, monkeypatch):
    real_wire = workflow.Flow.wire

    def wire(self, context):
        real_wire(self, context)
        self.ledger.append(("M" * 40, "k", workflow.browse.EMPTY, f"{tb.ORIGIN}/beacon;jsessionid={SESSION_VALUE}/x?t=1"))
        self.ledger_steps.append(2)

    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "request_unrecorded")
    assert lines[-1]["summary"]["ledger"]["first"] == [["M" * 16, "/beacon/x"]]
    assert SESSION_VALUE not in json.dumps(lines)


def test_a_step_the_deadline_stops_is_never_the_step_running(workflow, monkeypatch):
    job = bare_flow(workflow)
    job.deadline = workflow.browse.clock() + 0.5
    summary = job.run([{"type": "sign_in"}, {"type": "open", "path": "/"}])
    assert (summary["stopped"], summary["steps_run"], job.step) == ("deadline", 1, 1)


def test_a_step_that_failed_after_a_reply_is_not_reached(workflow):
    job = bare_flow(workflow)
    job.step_reached = {1: True, 2: True, 3: True}
    steps = [{"type": "sign_in"}, {"type": "open", "path": "/"}, {"type": "click", "role": "button", "name": "Pay"}]
    made = job.record({"log": {"entries": []}}, steps, 2)["steps"]
    assert [(s["ran"], s["reached"]) for s in made] == [(True, True), (True, True), (False, False)]


# --- A marker the call sends in any spelling ---------------------------------------
# Failed before the fix: the marker was looked for in the steps' text alone, as written, so one that differed by letter
# case or by a percent-encoded letter, or that the host, a sign-in path or a field or session name held, went through.


@pytest.mark.parametrize("path", ["/search?q=ORDER%2DOK-12345", "/search/%4FRDER-OK-12345", "/search?q=order-ok-12345"])
def test_a_marker_a_step_holds_in_another_spelling_is_refused_before_launch(workflow, fake, monkeypatch, path):
    steps = [STEPS[0], {"type": "open", "path": path}]
    code, out, lines = run(workflow, fake, monkeypatch, steps=steps, extra=("--marker", "ORDER-OK-12345"))
    assert (code, out) == (2, "")
    assert lines == [{"refused": "--marker is text a step types or opens, so a page could echo it back"}]
    assert fake.chromium.launches == [] and fake.requests.contexts == []


@pytest.mark.parametrize("flag, value", [
    ("--host", "order-ok-12345.lab.test"), ("--signin-path", "/shop/Order-OK-12345"), ("--check-path", "/shop/order-ok-12345"),
    ("--username-field", "x_ORDER-OK-12345"), ("--password-field", "order-ok-12345"), ("--session-name", "ORDER-ok-12345"),
])
def test_a_marker_the_sign_in_or_the_host_holds_is_refused_before_launch(workflow, fake, monkeypatch, flag, value):
    words = [*tb.ARGV, "--steps", tb.word(STEPS), *SIGNIN, "--marker", "ORDER-OK-12345"]
    words[words.index(flag) + 1] = value
    code, out, lines = run(workflow, fake, monkeypatch, argv=words)
    assert (code, out) == (2, "")
    assert lines == [{"refused": "--marker is text the sign-in or a request sends, so a page could echo it back"}]
    assert fake.chromium.launches == [] and fake.requests.contexts == []


def test_a_marker_no_text_of_the_call_holds_still_runs(workflow, fake, monkeypatch):
    code, out, lines = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0, lines
    assert json.loads(out)["steps"][-1]["marker_seen"] is True


# --- the marker is read once the last step's page has loaded --------------------------------------
# Failed before the fix: the page was read straight after the last step, while a slow reply to it was still arriving.


@pytest.mark.parametrize("late", [False, True], ids=["loaded", "never-loads"])
def test_the_marker_is_read_after_the_last_page_loaded_or_its_wait_ended(workflow, fake, monkeypatch, late):
    asked = []
    fake.chromium.content = "<html>loading</html>"

    def wait_for_load_state(self, state, timeout=None):
        asked.append((state, timeout))
        if late:
            raise TimeoutError("still loading")
        fake.chromium.content = "<html>knight-lab-order-confirmed</html>"

    monkeypatch.setattr(tb.Page, "wait_for_load_state", wait_for_load_state, raising=False)
    code, out, lines = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0, lines
    assert asked == [("load", 30000)] and json.loads(out)["steps"][-1]["marker_seen"] is (not late)
    # With no marker to read, nothing is waited for.
    asked.clear()
    assert run(workflow, fake, monkeypatch)[0] == 0 and asked == []


# --- The variant, one signed step list run in full and then with one step left out ------------------------------
# Each test below failed before it: workflow.py took no --skip and ran a list once.

VARIANT = ("--marker", "knight-lab-order-confirmed", "--skip", "3")


def test_a_variant_signs_in_twice_in_two_browsers_and_leaves_out_the_one_step(workflow, fake, monkeypatch):
    made, real_wire = [], workflow.Flow.wire

    def wire(self, context):
        real_wire(self, context)
        made.append((self, context, fake.chromium.browser))

    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    record = json.loads(out)
    assert list(record) == ["workflow_variant", "skip", "full", "skipped"] and record["skip"] == 3
    assert [[s["type"] for s in record[name]["steps"]] for name in ("full", "skipped")] == [
        ["sign_in", "open", "fill", "click"], ["sign_in", "open", "click"]]
    assert [record[name]["final_status"] for name in ("full", "skipped")] == [200, 200]
    # A browser, a context and a request context of its own for each run, both signed in with the one password.
    (one, first, browser), (two, second, other) = made
    assert browser is not other and first is not second and one is not two and len(fake.chromium.launches) == 2
    assert [api.posts[0][1]["data"] for api in fake.requests.contexts] == [b'{"user":"alice","pass":"' + PASSWORD + b'"}'] * 2
    assert [len(api.gets) for api in fake.requests.contexts] == [1, 1] and all(api.disposed for api in fake.requests.contexts)
    assert any(call[0] == "fill" for call in first.pages[0].calls) and not any(call[0] == "fill" for call in second.pages[0].calls)
    # The first run is held to half the time, the second to the call's own deadline.
    assert (one.deadline, two.deadline) == (1000.0 + (300 - 30) / 2, 1000.0 + 300 - 30)
    assert [line["summary"]["run"] for line in lines if "summary" in line] == ["full", "skipped"]


def test_a_variants_password_outlives_the_first_sign_in_and_is_zeroed_by_the_second(workflow, fake, monkeypatch):
    held, seen = [], []
    real_frames, real_post = workflow.read_frames, ApiContext.post

    def kept(stream):
        held.extend(real_frames(stream))
        return tuple(held)

    def post(self, url, **kw):
        seen.append(any(held[0]))
        return real_post(self, url, **kw)

    monkeypatch.setattr(workflow, "read_frames", kept)
    monkeypatch.setattr(ApiContext, "post", post)
    code, _, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    assert seen == [True, False] and not any(held[0]) and not any(held[1])


def test_a_full_run_that_does_not_see_its_marker_sends_no_second_run(workflow, fake, monkeypatch):
    fake.chromium.content = "<html>payment required</html>"
    held, real = [], workflow.read_frames

    def kept(stream):
        held.extend(real(stream))
        return tuple(held)

    monkeypatch.setattr(workflow, "read_frames", kept)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    record = json.loads(out)
    assert record["skipped"] is None and record["full"]["steps"][-1]["marker_seen"] is False
    assert len(fake.chromium.launches) == 1 and len(fake.requests.contexts) == 1
    # The frame the second sign-in would have zeroed is zeroed all the same.
    assert not any(held[0])


@pytest.mark.parametrize("skip", ["0", "1", "2", "4", "9", "-1", "3.0", "03", "", "x", "\u0663"])
def test_a_skip_that_names_no_step_that_may_be_left_out_is_refused_before_launch(workflow, fake, monkeypatch, skip):
    # The list has four steps: the sign-in, the open after it and the last are never left out.
    code, out, lines = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed", f"--skip={skip}"))
    assert (code, out) == (2, "") and lines == [{"refused": "--skip is not a step from 3 to one before the last"}]
    assert fake.chromium.launches == [] and fake.requests.contexts == []


def test_a_skip_with_no_marker_is_refused_before_launch(workflow, fake, monkeypatch):
    code, _, lines = run(workflow, fake, monkeypatch, extra=("--skip", "3"))
    assert code == 2 and lines[0]["refused"].startswith("--skip is taken only with --marker")
    assert fake.chromium.launches == []


# --- whether the session held through the second run ----------------------------------------
# Failed before: nothing asked once the last step ran, so a target that ended the session on the way showed its sign-in page
# and the record could not tell it from an answer to the step left out.


def second_run_without_marker(fake, monkeypatch):
    """The marker comes in the full run and not in the second."""
    real = page_content(fake.chromium)
    monkeypatch.setattr(tb.Page, "content", lambda self: real(self) if len(fake.chromium.launches) == 1 else "<html>Sign in</html>")


def checks(record):
    return [record[name]["check_status"] for name in ("full", "skipped")]


def test_a_second_run_without_the_marker_asks_the_check_path_with_the_session_the_browser_holds(workflow, fake, monkeypatch):
    second_run_without_marker(fake, monkeypatch)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    record = json.loads(out)
    assert checks(record) == [None, 200] and record["skipped"]["steps"][-1]["marker_seen"] is False
    first, second, again = fake.requests.contexts
    # A context of its own, through the relay, with the browser's cookies and nothing else of theirs or of the page's.
    held = {k: v for k, v in cookies(types.SimpleNamespace(closed=False))[0].items() if k != "partitionKey"}
    assert again.options == {"proxy": first.options["proxy"], "storage_state": {"cookies": [held], "origins": []}}
    [(url, asked)] = again.gets
    assert url == second.gets[0][0] and asked["max_redirects"] == 0 and asked["fail_on_status_code"] is False
    assert again.posts == [] and again.disposed and all(reply.disposed for reply in again.replies)
    # The record holds the status alone: no request of it, and not the value the page renewed.
    assert "/shop/whoami" not in out and "renewed-in-the-page" not in out


@pytest.mark.parametrize("status", [302, 401, 403, 500])
def test_what_the_check_path_answers_after_the_second_run_is_kept_as_it_is(workflow, fake, monkeypatch, status):
    second_run_without_marker(fake, monkeypatch)
    real = ApiContext.get

    def get(self, url, **kw):
        self.factory.check_status = status if len(self.factory.contexts) == 3 else 200
        return real(self, url, **kw)

    monkeypatch.setattr(ApiContext, "get", get)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and checks(json.loads(out)) == [None, status], lines


@pytest.mark.parametrize("status", [999, 600, 99, 0, -1])
def test_a_check_path_answered_with_a_number_no_http_status_has_is_null_and_the_call_is_still_read(workflow, fake, monkeypatch, status):
    # the browser handed 999 on, and the parser, which takes 100 to 599, refused the whole call.
    second_run_without_marker(fake, monkeypatch)
    real = ApiContext.get

    def get(self, url, **kw):
        self.factory.check_status = status if len(self.factory.contexts) == 3 else 200
        return real(self, url, **kw)

    monkeypatch.setattr(ApiContext, "get", get)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and checks(json.loads(out)) == [None, None], lines
    assert [r["check_status"] for r in parse.workflow_variant_v1(out.encode()) if r["kind"] == "run"] == [None, None]


@pytest.mark.parametrize("status, page, sent", [(200, 200, 200), (100, 100, 100), (599, 599, 599), (600, None, None), (999, None, None),
                                                (99, None, 99), (0, None, 0), (-1, None, -1), (-2, None, None), (True, None, None), ("200", None, None)])
def test_a_status_is_kept_only_in_the_range_the_parser_takes_it_in(workflow, status, page, sent):
    # The same shape in the last page's status and in each request's, whose -1 is a request that got no answer.
    assert workflow._status({"status": status}) == page and workflow._status({"status": status}, workflow.NO_ANSWER) == sent


@pytest.mark.parametrize("how", ["raises", "the-relay", "no-cookies"])
def test_a_check_after_the_second_run_that_got_no_answer_of_the_targets_is_null(workflow, fake, monkeypatch, how):
    second_run_without_marker(fake, monkeypatch)
    real = ApiContext.get

    def get(self, url, **kw):
        reply = real(self, url, **kw)
        if len(self.factory.contexts) == 3 and how == "raises":
            raise TimeoutError("no answer")
        if len(self.factory.contexts) == 3 and how == "the-relay":
            reply.status, reply.status_text = next(iter(workflow.apimap.RELAY_ANSWERS.items()))
            reply.headers = dict(workflow.apimap.RELAY_ANSWER_HEADERS)
        return reply

    def gone(self):
        raise RuntimeError("the context is gone")

    monkeypatch.setattr(ApiContext, "get", get)
    if how == "no-cookies":
        monkeypatch.setattr(tb.Context, "cookies", gone)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and checks(json.loads(out)) == [None, None], lines
    assert all(api.disposed for api in fake.requests.contexts)


def test_the_check_path_is_asked_again_only_after_a_whole_second_run_whose_page_lacks_the_marker(workflow, fake, monkeypatch):
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and checks(json.loads(out)) == [None, None] and len(fake.requests.contexts) == 2, lines
    # A second run that stopped before its last step was done is judged on that alone.
    second_run_without_marker(fake, monkeypatch)
    fake.requests.contexts.clear()
    fake.chromium.launches.clear()
    real_click = tb.Locator.click

    def click(self, timeout=None):
        if len(fake.chromium.launches) == 2:
            raise TimeoutError("no such button")
        real_click(self, timeout)

    monkeypatch.setattr(tb.Locator, "click", click)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and checks(json.loads(out)) == [None, None] and len(fake.requests.contexts) == 2, lines


def test_no_check_is_sent_with_no_second_left(workflow, fake, monkeypatch):
    monkeypatch.setattr(workflow.browse, "clock", lambda: 1000.0)
    job = bare_flow(workflow)
    playwright = types.SimpleNamespace(request=fake.requests)
    for left, asked in ((0.9, 0), (1.5, 1)):
        job.deadline = 1000.0 + left
        got = workflow.check_again(playwright, types.SimpleNamespace(cookies=lambda: []), job, "/shop/whoami")
        assert (got, len(fake.requests.contexts)) == ((200, 1) if asked else (None, 0))


# --- a last step whose request a script sends -----------------------------------
# Each test failed before the fix: the record did not say whether the last step loaded a page, nor whether the marker
# stood in the page before it, and the page was read once, before the reply to a script's request could change it.


def test_a_marker_that_stood_in_the_page_before_the_last_step_is_said_and_sends_no_second_run(workflow, fake, monkeypatch):
    fake.chromium.before = fake.chromium.content  # the success text in a template or an inline script
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    record = json.loads(out)
    assert record["full"]["marker_before"] is True and record["full"]["steps"][-1]["marker_seen"] is True
    assert record["skipped"] is None and len(fake.chromium.launches) == 1


def test_a_page_that_cannot_be_read_before_the_last_step_counts_as_one_that_held_the_marker(workflow, fake, monkeypatch):
    def content(self):
        if not any(c[0] == "click" for c in self.calls):
            raise RuntimeError("the page is gone")
        return fake.chromium.content

    monkeypatch.setattr(tb.Page, "content", content)
    code, out, _ = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0 and json.loads(out)["full"]["marker_before"] is True and json.loads(out)["skipped"] is None


def test_a_marker_a_script_writes_late_into_the_page_before_the_last_step_is_said_too(workflow, fake, monkeypatch):
    """The page before the last step was read once, at its load, and the page after it for 5 seconds, 20 in
    a second run, so a panel of recent orders that a script fills late read as the last step's answer. Failed before: False."""
    waits = []
    fake.chromium.before = "<html>loading your orders</html>"

    def wait_for_timeout(self, ms):
        if ms == workflow.browse.ANSWER_LOOK_MS:  # a click's own wait, which reads no marker
            return
        waits.append(ms)
        if len(waits) == 3:
            fake.chromium.before = fake.chromium.content

    monkeypatch.setattr(tb.Page, "wait_for_timeout", wait_for_timeout, raising=False)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    record = json.loads(out)
    assert code == 0 and record["full"]["marker_before"] is True and record["skipped"] is None, lines
    assert waits == [workflow.MARKER_PAUSE] * 3


def test_the_record_says_whether_the_last_step_loaded_a_page_of_the_targets(workflow, fake, monkeypatch):
    real_click, answered = tb.Locator.click, []

    def click(self, timeout=None):
        real_click(self, timeout)
        if answered:
            self.page.emit("response", tb.Response(f"{tb.ORIGIN}/shop/done", 200, self.page.main_frame, answered[0]))

    monkeypatch.setattr(tb.Locator, "click", click)
    # No reply, then a script's own request, then a page: only the last is one.
    for navigation, want in ((None, False), (False, False), (True, True)):
        answered[:] = [] if navigation is None else [navigation]
        code, out, _ = run(workflow, fake, monkeypatch, extra=VARIANT)
        assert code == 0 and [json.loads(out)[name]["final_page"] for name in ("full", "skipped")] == [want] * 2, navigation


def test_a_page_an_earlier_step_loaded_is_not_the_last_steps(workflow):
    job = bare_flow(workflow)
    main = object()
    job.page, job.last = types.SimpleNamespace(main_frame=main), 4
    answer = types.SimpleNamespace(status=200, status_text="Any", headers={"x": "1"}, url=f"{tb.ORIGIN}/x", frame=main,
                                   request=types.SimpleNamespace(is_navigation_request=lambda: True))
    job.step = 3
    job.response(answer)
    assert (job.final_status, job.final_page) == (200, False)
    job.step = 4
    job.response(answer)
    assert job.final_page is True


def test_the_marker_a_script_writes_after_its_reply_is_waited_for_and_the_wait_ends(workflow, fake, monkeypatch):
    waits = []
    fake.chromium.content = "<html>sending</html>"

    def wait_for_timeout(self, ms):
        if ms == workflow.browse.ANSWER_LOOK_MS:  # a click's own wait, which reads no marker
            return
        waits.append(ms)
        if len(waits) == 3:
            fake.chromium.content = "<html>knight-lab-order-confirmed</html>"

    monkeypatch.setattr(tb.Page, "wait_for_timeout", wait_for_timeout, raising=False)
    code, out, _ = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0 and json.loads(out)["steps"][-1]["marker_seen"] is True and waits == [workflow.MARKER_PAUSE] * 3
    # One that never comes is not waited for past the bound.
    waits[:] = [0] * 3
    fake.chromium.content = "<html>payment required</html>"
    code, out, _ = run(workflow, fake, monkeypatch, extra=("--marker", "knight-lab-order-confirmed"))
    assert code == 0 and json.loads(out)["steps"][-1]["marker_seen"] is False and len(waits) - 3 == workflow.MARKER_READS


def test_a_second_run_waits_four_times_as_long_for_its_marker(workflow, fake, monkeypatch):
    """Failed before: the second run was read for 5 seconds as the first is, so a marker only slow there
    read as one that is not there. The page before the last step is read as long as the one after it."""
    waits: list[tuple[int, bool, int]] = []

    def wait_for_timeout(self, ms):
        if ms == workflow.browse.ANSWER_LOOK_MS:  # a click's own wait, which reads no marker
            return
        after = (len(fake.chromium.launches), any(c[0] == "click" for c in self.calls))
        waits.append((*after, ms))
        if after == (2, True) and len([w for w in waits if w[:2] == after]) == workflow.SECOND_WAITS * workflow.MARKER_READS:
            fake.chromium.content = "<html>knight-lab-order-confirmed</html>"

    monkeypatch.setattr(tb.Page, "wait_for_timeout", wait_for_timeout, raising=False)
    second_run_without_marker(fake, monkeypatch)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert code == 0, lines
    long = workflow.SECOND_WAITS * workflow.MARKER_READS
    assert waits == [(n, after, workflow.MARKER_PAUSE) for n, after, reads in ((1, False, workflow.MARKER_READS), (2, False, long), (2, True, long))
                     for _ in range(reads)] and workflow.SECOND_WAITS == 4


CHANGED = [(3, "POST", "/add", 303), (5, "POST", "/pay", 303), (7, "POST", "/confirm", 303)]


def weighed(workflow, changes, skip=5, types=("sign_in", "open", "click", "open", "click", "open", "click"), final=200, **more):
    record = {"steps": [{"type": kind} for kind in types],
              "requests": [{"step": n, "method": m, "path": p, "status": s, "relay_answer": False, "blocked": False, **more} for n, m, p, s in changes]}
    return workflow.worth_a_second(types_job(final), record, skip)


def types_job(final):
    return types.SimpleNamespace(final_status=final)


def test_a_second_run_is_sent_only_where_it_can_show_something(workflow):
    """Failed before: it was sent, and changed the target again, though the full run's own record
    already said nothing could be judged."""
    track = [(n, "POST", "/track", 204) for n in range(2, 8)]
    assert weighed(workflow, [(n, "POST", "/checkout", 303) for n in (3, 5, 7)])  # failed before the fix
    assert weighed(workflow, CHANGED) and weighed(workflow, [*CHANGED, *track]) and weighed(workflow, CHANGED, skip=3)
    for changes, skip in ((CHANGED[:2], 5), (CHANGED[::2], 5), (CHANGED, 4), ([*CHANGED, *track], 4), ([*CHANGED[:2], *track], 5), ([], 5),
                          ([*CHANGED[:2], (7, "POST", "/confirm", 402)], 5), ([*CHANGED[:2], (7, "GET", "/confirm", 200)], 5),
                          ([*CHANGED[:2], (7, "POST", "/confirm", None)], 5), ([*CHANGED[:2], (None, "POST", "/confirm", 200)], 5)):
        assert not weighed(workflow, changes, skip), (changes, skip)
    for final in (None, 199, 303, 409, 500):
        assert not weighed(workflow, CHANGED, final=final), final
    assert not weighed(workflow, CHANGED, blocked=True) and not weighed(workflow, CHANGED, relay_answer=True)
    for last in ("open", "capture"):
        assert not weighed(workflow, CHANGED, types=("sign_in", "open", "click", "open", "click", "open", last))
        assert not weighed(workflow, CHANGED, types=("sign_in", "open", "click", "open", last, "open", "click"))


def test_the_browser_the_parser_and_the_judge_agree_on_what_a_full_run_can_show(workflow):
    """What the browser holds back the parser must take, and the judge would call inconclusive."""
    from knight import parse
    from knight.verify import workflow as judge

    assert (workflow.READS, workflow.SAFE_METHODS) == (judge.READS, parse.SAFE_METHODS) == (parse.WORKFLOW_READS, parse.SAFE_METHODS)
    kinds = ("sign_in", "open", "click", "open", "click", "open", "click")
    track = [(n, "POST", "/track", 204) for n in range(2, 8)]
    seen = set()
    for changes in (CHANGED, CHANGED[:2], CHANGED[::2], [*CHANGED, *track], [*CHANGED[:2], *track], [], [*CHANGED[:2], (7, "POST", "/confirm", 402)],
                    # Forms that share a path are judged; a page only opened that posts there too ends that.
                    [(n, "POST", "/checkout", 200) for n in (3, 5, 7)], [(n, "POST", "/graphql", 200) for n in range(2, 8)],
                    [*CHANGED, (4, "POST", "/pay", 200)], [*CHANGED, (4, "POST", "/pay", 402)], [*CHANGED, (5, "POST", "/confirm", 200)]):
        for skip, last, final in ((3, "click", 200), (4, "click", 200), (5, "click", 200), (5, "open", 200), (5, "capture", 200), (5, "click", 409)):
            shape = (*kinds[:-1], last)
            rows = [{"kind": "run", "run": "full", "final_status": final, "final_page": True, "marker_before": False, "check_status": None},
                    *({"kind": "step", "run": "full", "step": n, "type": kind, "ran": True, "reached": True, "marker_seen": True if n == 7 else None}
                      for n, kind in enumerate(shape, 1)),
                    *({"kind": "request", "run": "full", "step": n, "method": m, "path_template": p, "status": s, "state_changing": m != "GET"} for n, m, p, s in changes)]
            shows = parse._workflow_shows(rows, skip)
            assert shows == weighed(workflow, changes, skip, shape, final) == (judge._baseline(*judge._run(rows, "full"), skip) is None), (changes, skip, last, final)
            seen.add(shows)
    assert seen == {True, False}


def test_a_full_run_that_leaves_nothing_to_show_sends_no_second_run_and_the_record_is_read(workflow, fake, monkeypatch):
    from knight import parse

    fake.weigh = True  # the real weighing: the step left out is a fill, which sent nothing
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    record = json.loads(out)
    assert code == 0 and record["full"]["steps"][-1]["marker_seen"] is True and record["skipped"] is None, lines
    assert len(fake.chromium.launches) == 1 and len(fake.requests.contexts) == 1
    assert {r.get("run") for r in parse.workflow_variant_v1(out.encode())} == {None, "full"}


@pytest.mark.parametrize("gone", [1, 2])
def test_a_variant_that_never_reached_its_target_keeps_what_it_had_as_evidence(workflow, fake, monkeypatch, gone):
    """Failed before: the record was thrown away, though the docstring said it is kept."""
    real = workflow._run

    def _run(job, *a, **k):
        code, made = real(job, *a, **k)
        return (workflow.browse.REFUSED, made) if len(fake.chromium.launches) == gone else (code, made)

    monkeypatch.setattr(workflow, "_run", _run)
    code, out, _ = run(workflow, fake, monkeypatch, extra=VARIANT)
    record = json.loads(out)
    assert code == workflow.browse.REFUSED and record["full"]["steps"] and (record["skipped"] is None) == (gone == 1)


def test_the_wait_for_the_marker_stops_at_the_deadline(workflow, monkeypatch):
    # no test moved the clock, so the wait's own deadline check could go unnoticed.
    now, waits = [1000.0], []
    monkeypatch.setattr(workflow.browse, "clock", lambda: now[0])
    job = bare_flow(workflow, "knight-lab-order-confirmed")
    job.deadline = 1010.0

    def wait_for_timeout(ms):
        waits.append(ms)
        now[0] += 4

    job.page = types.SimpleNamespace(content=lambda: "<html>sending</html>", wait_for_timeout=wait_for_timeout)
    assert job.marker_came() is False
    # 10, 6 and 2 seconds left are each waited in, and none once the deadline is under a second away.
    assert len(waits) == 3 < workflow.MARKER_READS
    # The page before the last step is read by the same clock, and one that cannot be read at the end counts as holding it.
    now[0], waits[:] = 1000.0, []
    assert job.marker_came(unread=True) is False and len(waits) == 3
    job.page.content = None
    assert job.marker_came(unread=True) is True


@pytest.mark.parametrize("left, waited", [(8, 0), (29, 0), (38, 3)])
def test_the_wait_before_the_last_step_takes_none_of_that_steps_time(workflow, monkeypatch, left, waited):
    """Failed before: the wait went on until under a second was left, and the last step was stopped as
    `deadline`, with the steps before it done at the target for nothing."""
    now, waits, clicks = [1000.0], [], []
    monkeypatch.setattr(workflow.browse, "clock", lambda: now[0])
    job = bare_flow(workflow, "knight-lab-order-confirmed")
    job.deadline, job.compares, job.reads = 1000.0 + left, True, 80

    def wait_for_timeout(ms):
        waits.append(ms)
        now[0] += 3

    button = types.SimpleNamespace(click=lambda timeout: clicks.append(timeout))
    job.page = types.SimpleNamespace(content=lambda: "<html>your cart</html>", wait_for_timeout=wait_for_timeout,
                                     wait_for_load_state=lambda state, timeout: None, get_by_role=lambda *a, **k: button)
    summary = job.run([{"type": "click", "role": "button", "name": "Confirm order"}])
    assert (len(clicks), summary["stopped"], summary["steps_run"]) == (1, None, 1)
    assert job.marker_before is False and len(waits) >= waited and (left > 30 or clicks[0] == left * 1000)


def test_a_session_the_check_replaced_is_the_one_the_flow_rides_and_both_are_kept_out_of_the_record(workflow, fake, monkeypatch):
    # Failed before: the cookie jar was read before the check, so the flow ran with the old session.
    held, kept = [], []

    def storage_state(self):
        value = "rotated-session-5a6b" if self.gets else "first-session-1f2e"
        return {"cookies": [{"name": "shop_checkout", "value": value, "domain": "shop.lab.test", "path": "/shop"}], "origins": []}

    real_wire = workflow.Flow.wire

    def wire(self, context):
        held.append(context.options["storage_state"]["cookies"][0]["value"])
        kept.append(list(self.sessions))
        real_wire(self, context)

    monkeypatch.setattr(ApiContext, "storage_state", storage_state)
    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, _, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines
    assert held == ["rotated-session-5a6b"] and sorted(kept[0]) == ["first-session-1f2e", "rotated-session-5a6b"]


def test_a_check_that_ends_the_session_is_signin_failed(workflow, fake, monkeypatch):
    monkeypatch.setattr(ApiContext, "storage_state", lambda self: {"cookies": [] if self.gets else [
        {"name": "shop_checkout", "value": SESSION_VALUE, "domain": "shop.lab.test", "path": "/shop"}], "origins": []})
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")


def test_a_second_sign_in_that_fails_refuses_the_call_and_writes_no_record(workflow, fake, monkeypatch):
    real = Requests.new_context

    def new_context(self, **options):
        self.status = 200 if not self.contexts else 401
        return real(self, **options)

    monkeypatch.setattr(Requests, "new_context", new_context)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert (code, out) == (4, "")
    assert (lines[-1]["summary"]["run"], lines[-1]["summary"]["refusal"]) == ("skipped", "signin_failed")


def test_a_first_run_that_is_refused_ends_the_call_there(workflow, fake, monkeypatch):
    fake.requests.status = 401
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert (code, out, lines[-1]["summary"]["run"]) == (4, "", "full") and len(fake.requests.contexts) == 1


def test_the_second_runs_record_holds_neither_runs_session(workflow, fake, monkeypatch):
    # One value for each sign-in, whose context reads its jar twice: before the check and after it.
    values = ["first-session-1f2e", "second-session-3d4c"]
    monkeypatch.setattr(ApiContext, "storage_state", lambda self: {"cookies": [
        {"name": "shop_checkout", "value": values[self.factory.contexts.index(self)], "domain": "shop.lab.test", "path": "/shop"}], "origins": []})
    real_close, closed = tb.Context.close, []

    def close(self):
        closed.append(1)
        if len(closed) == 2:
            self.browser.recorded = [entry_with("response", "first-session-1f2e")]
        real_close(self)

    monkeypatch.setattr(tb.Context, "close", close)
    code, out, lines = run(workflow, fake, monkeypatch, extra=VARIANT)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "session_in_record")


def test_the_final_status_is_the_last_page_the_main_frame_loaded_from_the_origin(workflow):
    job = bare_flow(workflow)
    main, child = object(), object()
    job.page = types.SimpleNamespace(main_frame=main)

    def answer(status, frame=main, url=f"{tb.ORIGIN}/x", navigation=True, relayed=False):
        words = ("Forbidden", {"content-length": "0", "connection": "close"}) if relayed else ("Any", {"x": "1"})
        job.response(types.SimpleNamespace(status=status, status_text=words[0], headers=words[1], url=url, frame=frame,
                                           request=types.SimpleNamespace(is_navigation_request=lambda: navigation)))
        return job.final_status

    assert job.final_status is None
    # A redirect's hops each answer, and the last page is the one kept; a frame's, a file's and another site's are not.
    assert [answer(303), answer(409)] == [303, 409]
    assert [answer(200, frame=child), answer(200, navigation=False), answer(200, url="http://other.lab.test/")] == [409] * 3
    # The relay's own answer to a navigation is no page of the target's.
    assert answer(403, relayed=True) is None


# --- A sign-in POST inside a `CONNECT` tunnel -------------------------------------------------------
# No test asked it before. A tunnelled request names its path alone, so the sign-in path must be known by that spelling
# too: were it not, the entry would keep the body's length, and bytes_to_target would count it.


def tunnelled(relay, upstream, data: bytes) -> bytes:
    """`data` sent inside one tunnel to the origin, and everything the relay answered in it."""
    authority = f"{NAME}:{upstream.port}".encode()
    with connect(relay.port) as s:
        s.sendall(b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\n\r\n")
        assert status(read_head(s)) == 200
        s.sendall(data)
        return read_all(s)


def test_a_signin_post_inside_a_tunnel_keeps_no_length_and_is_left_out_of_bytes_to_target(relay_mod):
    counted = []
    for body in (b"user=alice&pass=" + b"p" * 3, b"user=alice&pass=" + b"p" * 83):
        upstream = Upstream([reply(b"ok")])
        try:
            relay, out = keyed_relay(relay_mod, upstream)
            host = f"{NAME}:{upstream.port}".encode()
            head = b"POST /shop/login HTTP/1.1\r\nHost: " + host + b"\r\nContent-Length: " + str(len(body)).encode()
            assert status(tunnelled(relay, upstream, head + b"\r\n\r\n" + body)) == 200
            har = capture(relay, out)
        finally:
            upstream.close()
        [entry] = har["log"]["entries"]
        assert entry["_tunnel"] is True and entry["request"]["url"] == f"http://{NAME}:{upstream.port}/shop/login"
        assert (entry["request"]["bodySize"], entry["request"]["postData"]["_size"]) == (None, None)
        assert entry["request"]["postData"]["_sha256"] == keyed_hex(KEY, body)
        # The target got the body whole.
        assert upstream.requests[0][1] == body
        counted.append(har["log"]["_proxy"]["counts"]["bytes_to_target"])
    # Bodies of 19 and 99 bytes, both of two digits, so the counts are equal.
    assert counted[0] == counted[1]


def test_another_post_inside_a_tunnel_keeps_its_length(relay_mod):
    upstream = Upstream([reply(b"ok")])
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        host = f"{NAME}:{upstream.port}".encode()
        head = b"POST /shop/loginx HTTP/1.1\r\nHost: " + host + b"\r\nContent-Length: 4\r\n\r\nbody"
        assert status(tunnelled(relay, upstream, head)) == 200
        har = capture(relay, out)
    finally:
        upstream.close()
    [entry] = har["log"]["entries"]
    assert entry["_tunnel"] is True and (entry["request"]["bodySize"], entry["request"]["postData"]["_size"]) == (4, 4)


# --- more cases ------------------------------------------------------------
# Failed before the fix: a header name, a path segment, a method or a Content-Type's parameter the page or the target
# chose was kept whole, the session's value in it included.


def entry_with(where: str, word: str) -> dict:
    """A HAR entry of the origin with `word` in the place `where` names."""
    entry = {"request": {"method": "GET", "url": f"{tb.ORIGIN}/shop/cart", "headers": []},
             "response": {"status": 200, "statusText": "OK", "headers": [], "content": {"text": "x"}}}
    if where == "path":
        entry["request"]["url"] = f"{tb.ORIGIN}/reset/{word}/done"
    elif where == "method":
        entry["request"]["method"] = word
    else:
        entry[where]["headers"] = [{"name": f"X-{word}", "value": "1"}]
    return entry


ENCODED = "".join(f"%{ord(c):02X}" for c in SESSION_VALUE)


@pytest.mark.parametrize("where, word", [
    ("response", SESSION_VALUE), ("request", SESSION_VALUE), ("path", SESSION_VALUE), ("path", ENCODED),
    ("response", SESSION_VALUE.upper()), ("method", SESSION_VALUE),
    # Cut at MAX_NAME characters, the name ends in the value's first ten.
    ("response", "a" * (256 - 2 - 10) + SESSION_VALUE),
], ids=["reply-header", "request-header", "path", "path-encoded", "another-case", "method", "cut-short"])
def test_a_record_that_would_hold_the_session_is_refused_and_not_written(workflow, fake, monkeypatch, where, word):
    real_close = tb.Context.close

    def close(self):
        self.browser.recorded = [entry_with(where, word)]
        real_close(self)

    monkeypatch.setattr(tb.Context, "close", close)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "session_in_record")
    assert SESSION_VALUE.lower() not in json.dumps(lines).lower()


def test_a_name_that_only_ends_like_the_session_is_kept_when_nothing_was_cut(workflow, fake, monkeypatch):
    real_close = tb.Context.close

    def close(self):
        self.browser.recorded = [entry_with("response", SESSION_VALUE[:10])]
        real_close(self)

    monkeypatch.setattr(tb.Context, "close", close)
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines
    assert json.loads(out)["requests"][-1]["response_headers"] == [f"X-{SESSION_VALUE[:10]}"]


@pytest.mark.parametrize("path", [f"/reset/{SESSION_VALUE}", f"/reset/{ENCODED}", "/reset/" + SESSION_VALUE[:10]],
                         ids=["whole", "encoded", "cut-short"])
def test_an_unrecorded_request_that_holds_the_session_is_not_shown(workflow, fake, monkeypatch, path):
    real_wire = workflow.Flow.wire

    def wire(self, context):
        real_wire(self, context)
        self.ledger.append(("GET", "k", workflow.browse.EMPTY, f"{tb.ORIGIN}{path}"))
        self.ledger_steps.append(2)

    monkeypatch.setattr(workflow.Flow, "wire", wire)
    code, out, lines = run(workflow, fake, monkeypatch)
    summary = lines[-1]["summary"]
    # The first refusal is the one named; the request is counted and never shown.
    assert (code, out, summary["refusal"]) == (4, "", "request_unrecorded")
    assert summary["ledger"]["unrecorded"] == 1 and summary["ledger"]["first"] == []


@pytest.mark.parametrize("where", ["reply type", "request type", "method"])
def test_the_workflow_capture_keeps_no_session_from_a_type_or_a_method(relay_mod, where):
    session = SESSION_VALUE.encode()
    extra = b"Content-Type: Text/HTML; x=" + session + b"\r\n"
    # Its own bytes for the reply's type: reply() writes a Content-Type first, and the relay keeps the first.
    typed = b"HTTP/1.1 200 OK\r\n" + extra + b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
    upstream = Upstream([typed if where == "reply type" else reply(b"ok")])
    try:
        relay, out = keyed_relay(relay_mod, upstream)
        method = b"M" + session if where == "method" else b"POST"
        assert status(ask(relay, upstream, method, b"/shop/pay", extra if where == "request type" else b"", b"PAY")) == 200
        har = capture(relay, out)
    finally:
        upstream.close()
    assert SESSION_VALUE not in json.dumps(har), where
    [entry] = har["log"]["entries"]
    assert entry["request"]["method"] == ("OTHER" if where == "method" else "POST")
    assert entry["request"]["postData"]["mimeType"] == ("text/html" if where == "request type" else "")
    assert entry["response"]["content"]["mimeType"] == ("text/html" if where == "reply type" else "text/plain")
    # The target got the method and the type as the browser sent them.
    head, _ = upstream.requests[0]
    assert head.startswith(method + b" /shop/pay ") and (where != "request type" or session in head)


def test_a_content_type_out_of_form_is_kept_as_nothing(relay_mod):
    assert relay_mod.type_alone("application/problem+json; charset=utf-8") == "application/problem+json"
    for kind in ("", "text", "text/", "a b/c", "text/html,text/plain", "x/" + "a" * 65, "text/\u00e9"):
        assert relay_mod.type_alone(kind) == "", kind


# M3 failed before the fix: the session cookie was read by its name and value alone, so one the browser never sends with
# the flow's requests read as signed in, and the flow ran as a visitor under the account's name.


@pytest.mark.parametrize("change", [{"secure": True}, {"path": "/admin"}, {"path": "/sho"}, {"domain": "other.lab.test"},
                                    {"domain": ".other.lab.test"}, {"domain": "lab.test"}, {"domain": None}, {"path": None}],
                         ids=["secure-over-http", "another-path", "a-path-prefix-of-a-segment", "another-host",
                              "another-hosts-domain", "a-parent-host-only", "no-domain", "no-path"])
def test_a_session_cookie_the_browser_would_not_send_is_not_signed_in(workflow, fake, monkeypatch, change):
    cookie = {"name": "shop_checkout", "value": SESSION_VALUE, "domain": "shop.lab.test", "path": "/shop", **change}
    monkeypatch.setattr(ApiContext, "storage_state", lambda self: {"cookies": [cookie], "origins": []})
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out, lines[-1]["summary"]["refusal"]) == (4, "", "signin_failed")
    assert fake.chromium.browser.contexts == [] and fake.requests.contexts[0].gets == []


@pytest.mark.parametrize("change", [{"domain": ".lab.test"}, {"domain": ".shop.lab.test"}, {"domain": "Shop.Lab.Test"}, {"path": "/"},
                                    {"path": "/shop/"}, {"path": "/shop/weak/cart"}, {"secure": False}])
def test_a_session_cookie_the_browser_sends_signs_in(workflow, fake, monkeypatch, change):
    cookie = {"name": "shop_checkout", "value": SESSION_VALUE, "domain": "shop.lab.test", "path": "/shop", **change}
    monkeypatch.setattr(ApiContext, "storage_state", lambda self: {"cookies": [cookie], "origins": []})
    code, _, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines


def test_rb2_l1_a_failed_sign_in_after_another_refusal_still_writes_its_summary(workflow, fake, monkeypatch):
    # Failed before the fix: the call went on to read an archive that was never written, and ended in FileNotFoundError.
    real_watch = workflow.Flow.watch

    def watch(self, browser):
        real_watch(self, browser)
        self.refuse("target_tab")

    monkeypatch.setattr(workflow.Flow, "watch", watch)
    fake.requests.status = 401
    code, out, lines = run(workflow, fake, monkeypatch)
    assert (code, out) == (4, "") and lines[-1]["summary"]["refusal"] == "target_tab"


def test_the_images_marker_shape_is_the_leafs_own():
    # The image imports nothing of Knight's, so workflow.py holds a copy: were the two to part, the harness could pass a marker
    # the image refuses, after a person signed for the call.
    import ast

    from knight import accountsource

    tree = ast.parse(WORKFLOW.read_text(encoding="utf-8"))
    (held,) = [n.value for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "MARKER" for t in n.targets)]
    assert ast.literal_eval(held) == accountsource.MARKER


@pytest.mark.parametrize("seconds, status, left", [(0.3, 200, 0), ((0.3, 0.3), 200, 0), (None, -1, 1), ("head", 200, 1)],
                         ids=["answered", "sent a moment later", "never answered", "a body that never ends"])
def test_a_click_of_a_signed_in_flow_waits_for_the_answers_to_what_it_began(workflow, fake, monkeypatch, seconds, status, left):
    # The browser's own mend (tests/test_browser.py), in the loop this file has of its own: the map held the answer to a
    # request a script sent, or none (the tool writes -1), by how fast the machine was. The wait is bounded.
    tb._clicks(monkeypatch, fake.chromium, [seconds])
    code, out, lines = run(workflow, fake, monkeypatch)
    assert code == 0, lines[-1]
    assert [r["status"] for r in json.loads(out)["requests"] if r["path"] == "/api/0"] == [status]
    # Its record says how many were still open, and the parser hands that on: before, nothing did.
    assert json.loads(out)["pending"] == left and parse.workflow_summarized_v1(out.encode())["summary"] == {"pending": left}
    assert fake.chromium.clock[0] <= 1002 + 2 * workflow.browse.ANSWER_SECONDS + 1
